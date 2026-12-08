package tunnel

// @feature:tasks
// Device tasks over the tunnel (ADR-0007): the `task <run-id>` control line
// and the `<device>+task` login. Most tests here are denied paths: this is
// the change that lets the server ask a device to run something.

import (
	"bufio"
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/model"
)

type fakeTasks struct {
	mu      sync.Mutex
	runs    map[string]string // run ID -> owning device
	fetched []string
	results []TaskResult
	calls   int
}

func (f *fakeTasks) Fetch(dev, run string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.runs[run] != dev {
		return nil, ErrTaskNotFound
	}
	f.fetched = append(f.fetched, run)
	return []byte(`{"run_id":"` + run + `","task":"power.set","params":{"on":"ac","sleep_minutes":"10"}}`), nil
}

func (f *fakeTasks) Result(dev, run string, r TaskResult) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.runs[run] != dev {
		return ErrTaskNotFound
	}
	f.results = append(f.results, r)
	return nil
}

func (f *fakeTasks) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.calls }

// taskSetup: a script device, a task broker with one run of this device and
// one of another device.
func taskSetup(t *testing.T) (*Server, ssh.Signer, *fakeHooks, *fakeTasks) {
	t.Helper()
	srv, signer, h := setup(t)
	h.mu.Lock()
	h.dev.Transport = model.TransportScript
	h.mu.Unlock()
	ft := &fakeTasks{runs: map[string]string{"run_mine0001": "dev_test01", "run_other001": "dev_other1"}}
	srv.SetTasks(ft)
	return srv, signer, h, ft
}

// agentTunnel logs the device in with cmd and returns the client and a
// channel of its stdout control lines.
func agentTunnel(t *testing.T, srv *Server, signer ssh.Signer, cmd string) (*ssh.Client, <-chan string) {
	t.Helper()
	c, err := dial(t, srv, "dev_test01", signer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	sess, _ := c.NewSession()
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Start(cmd); err != nil {
		t.Fatal(err)
	}
	stdin.Close()
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	select {
	case l := <-lines:
		if !strings.HasPrefix(l, "ok dev_test01") {
			t.Fatalf("first line %q", l)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no ok line")
	}
	return c, lines
}

// taskCmd runs one command on a fresh task login.
func taskCmd(t *testing.T, srv *Server, signer ssh.Signer, cmd string, stdin []byte) (string, string, error) {
	t.Helper()
	c, err := dial(t, srv, "dev_test01+task", signer)
	if err != nil {
		return "", "", err
	}
	defer c.Close()
	sess, err := c.NewSession()
	if err != nil {
		return "", "", err
	}
	var out, errb bytes.Buffer
	sess.Stdout, sess.Stderr = &out, &errb
	if stdin != nil {
		sess.Stdin = bytes.NewReader(stdin)
	}
	err = sess.Run(cmd)
	return out.String(), errb.String(), err
}

func TestParseAgentV2TaskLevel(t *testing.T) {
	cases := []struct {
		cmd   string
		proto int
		level string
	}{
		{"agent v2 os=linux tasks=catalog", 2, "catalog"},
		{"agent v2 os=linux tasks=custom", 2, "custom"},
		{"agent v2 os=linux tasks=root", 2, "off"},
		{"agent v2 os=linux", 2, "off"},
		{"agent v1 os=linux tasks=custom", 1, "off"}, // only v2 may report a level
	}
	for _, c := range cases {
		f, err := ParseAgentCommand(c.cmd)
		if err != nil || f.Protocol != c.proto || f.TaskLevel != c.level {
			t.Errorf("%q: %+v %v", c.cmd, f, err)
		}
	}
	if f, err := ParseHello("hello v1 os=linux tasks=custom"); err != nil || f.Protocol != 0 || f.TaskLevel != "off" {
		t.Errorf("hello reported a level: %+v %v", f, err)
	}
	if _, err := ParseHello("hello v2 os=linux"); err == nil {
		t.Error("hello v2 accepted")
	}
}

// Keepalive's `ping` control line has the same bound: while one ping write is
// in flight (a client that stopped reading), no other is started, so a stuck
// tunnel holds at most one ping goroutine however long it stays up.
func TestKeepalivePingBoundsInFlightWrites(t *testing.T) {
	srv, signer, _, _ := taskSetup(t)
	agentTunnel(t, srv, signer, "agent v2 os=linux ver=1 host=box tasks=catalog services=ssh:22")
	srv.mu.RLock()
	dc := srv.conns["dev_test01"]
	srv.mu.RUnlock()
	if dc == nil {
		t.Fatal("no live connection")
	}
	dc.pingWrite.Store(true) // as if a ping were stuck
	for range 5 {
		if dc.ping() {
			t.Fatal("a ping was started while one was in flight")
		}
	}
	dc.pingWrite.Store(false)
	if !dc.ping() {
		t.Fatal("ping refused with none in flight")
	}
	deadline := time.Now().Add(5 * time.Second)
	for dc.pingWrite.Load() {
		if time.Now().After(deadline) {
			t.Fatal("a finished ping write kept its slot")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A device that stops reading its tunnel cannot make the server pile up
// goroutines: at most maxTaskWrites `task` writes may be in flight; beyond
// that NotifyTask refuses (the run stays pending for the next tick).
func TestNotifyTaskBoundsInFlightWrites(t *testing.T) {
	srv, signer, _, _ := taskSetup(t)
	agentTunnel(t, srv, signer, "agent v2 os=linux ver=1 host=box tasks=catalog services=ssh:22")
	srv.mu.RLock()
	dc := srv.conns["dev_test01"]
	srv.mu.RUnlock()
	if dc == nil {
		t.Fatal("no live connection")
	}
	dc.taskWrites.Store(maxTaskWrites) // as if maxTaskWrites writes were stuck
	if srv.NotifyTask("dev_test01", "run_mine0001") {
		t.Fatal("NotifyTask accepted a write beyond the in-flight bound")
	}
	if got := dc.taskWrites.Load(); got != maxTaskWrites {
		t.Fatalf("refused write leaked a slot: %d", got)
	}
	dc.taskWrites.Store(0)
	if !srv.NotifyTask("dev_test01", "run_mine0001") {
		t.Fatal("NotifyTask refused with free slots")
	}
}

func TestTaskFetchAndResultHappyPath(t *testing.T) {
	srv, signer, _, ft := taskSetup(t)
	_, lines := agentTunnel(t, srv, signer, "agent v2 os=linux ver=1 host=box tasks=catalog services=ssh:22")
	if !srv.NotifyTask("dev_test01", "run_mine0001") {
		t.Fatal("NotifyTask refused a v2 catalog tunnel")
	}
	select {
	case l := <-lines:
		if l != "task run_mine0001" {
			t.Fatalf("control line %q", l)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no task line")
	}
	out, _, err := taskCmd(t, srv, signer, "task-fetch v1 run_mine0001", nil)
	if err != nil || !strings.Contains(out, `"run_id":"run_mine0001"`) {
		t.Fatalf("fetch: %q %v", out, err)
	}
	out, _, err = taskCmd(t, srv, signer, "task-result v1 run_mine0001 done 0", []byte("applied sleep 10\n"))
	if err != nil || out != "ok\n" {
		t.Fatalf("result: %q %v", out, err)
	}
	if len(ft.results) != 1 || ft.results[0].Status != "done" || string(ft.results[0].Output) != "applied sleep 10\n" {
		t.Fatalf("stored %+v", ft.results)
	}
}

func TestTaskLoginDeniedPaths(t *testing.T) {
	srv, signer, h, ft := taskSetup(t)
	agentTunnel(t, srv, signer, "agent v2 os=linux tasks=catalog services=ssh:22")

	// Another device's run: the same answer as an unknown one.
	for _, run := range []string{"run_other001", "run_nosuch01"} {
		_, stderr, err := taskCmd(t, srv, signer, "task-fetch v1 "+run, nil)
		if err == nil || stderr != "not-found\n" {
			t.Errorf("fetch %s: %q %v", run, stderr, err)
		}
		_, stderr, err = taskCmd(t, srv, signer, "task-result v1 "+run+" done 0", []byte("x"))
		if err == nil || stderr != "not-found\n" {
			t.Errorf("result %s: %q %v", run, stderr, err)
		}
	}
	// Unknown or malformed commands never reach the broker.
	before := ft.count()
	for _, cmd := range []string{"ls", "agent v2 os=linux", "install v1", "task-fetch v1 run_mine0001; reboot",
		"task-fetch v2 run_mine0001", "task-result v1 run_mine0001 rooted 0", "task-result v1 run_mine0001 done 999x",
		"task-fetch v1 ../run_mine0001", "task-fetch v1 RUN_MINE0001"} {
		if _, _, err := taskCmd(t, srv, signer, cmd, nil); err == nil {
			t.Errorf("accepted %q", cmd)
		}
	}
	if _, stderr, err := taskCmd(t, srv, signer, "task-result v1 run_mine0001 done 256", nil); err == nil || !strings.Contains(stderr, "out of range") {
		t.Errorf("exit 256 accepted: %q %v", stderr, err)
	}
	if ft.count() != before {
		t.Fatal("a refused command reached the broker")
	}
	// pty, shell, env, subsystem: refused; one session only; no forwards.
	c, err := dial(t, srv, "dev_test01+task", signer)
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := c.NewSession()
	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
		t.Error("pty granted on a task login")
	}
	if err := sess.Setenv("LD_PRELOAD", "/tmp/x"); err == nil {
		t.Error("env accepted")
	}
	if err := sess.RequestSubsystem("sftp"); err == nil {
		t.Error("subsystem accepted")
	}
	if err := sess.Shell(); err == nil {
		t.Error("shell granted on a task login")
	}
	if _, err := c.NewSession(); err == nil {
		t.Error("second session on a task login")
	}
	if _, err := c.Listen("tcp", "localhost:22"); err == nil {
		t.Error("forward accepted on a task login")
	}
	if _, err := c.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Error("direct-tcpip accepted on a task login")
	}
	c.Close()

	// A typed device has no runner: refused at authentication.
	h.mu.Lock()
	h.dev.Transport = model.TransportManual
	h.mu.Unlock()
	if _, err := dial(t, srv, "dev_test01+task", signer); err == nil {
		t.Error("task login for a typed device")
	}
}

func TestTaskLoginNeedsLiveV2Tunnel(t *testing.T) {
	srv, signer, _, ft := taskSetup(t)
	// No tunnel at all.
	if _, stderr, err := taskCmd(t, srv, signer, "task-fetch v1 run_mine0001", nil); err == nil || !strings.Contains(stderr, "agent v2") {
		t.Fatalf("no tunnel: %q %v", stderr, err)
	}
	// A v1 device asking for tasks.
	c, _ := agentTunnel(t, srv, signer, "agent v1 os=linux tasks=custom services=ssh:22")
	if srv.NotifyTask("dev_test01", "run_mine0001") {
		t.Error("task line sent to a v1 tunnel")
	}
	for _, cmd := range []string{"task-fetch v1 run_mine0001", "task-result v1 run_mine0001 done 0"} {
		if _, stderr, err := taskCmd(t, srv, signer, cmd, []byte("x")); err == nil || !strings.Contains(stderr, "agent v2") {
			t.Errorf("v1 device %q: %q %v", cmd, stderr, err)
		}
	}
	if ft.count() != 0 {
		t.Fatal("a v1 device reached the broker")
	}
	c.Close()
}

func TestLevelOffDeviceIsSentNothing(t *testing.T) {
	srv, signer, _, ft := taskSetup(t)
	_, lines := agentTunnel(t, srv, signer, "agent v2 os=linux tasks=off services=ssh:22")
	if p, l := srv.LiveAgent("dev_test01"); p != 2 || l != "off" {
		t.Fatalf("live agent %d %q", p, l)
	}
	if srv.NotifyTask("dev_test01", "run_mine0001") {
		t.Fatal("task line for a level-off device")
	}
	select {
	case l := <-lines:
		t.Fatalf("level-off device got %q", l)
	case <-time.After(300 * time.Millisecond):
	}
	if _, stderr, err := taskCmd(t, srv, signer, "task-fetch v1 run_mine0001", nil); err == nil || !strings.Contains(stderr, "tasks are off") {
		t.Fatalf("fetch at level off: %q %v", stderr, err)
	}
	if ft.count() != 0 {
		t.Fatal("level-off fetch reached the broker")
	}
	// A result (queued before the device lowered its level) is still taken.
	if out, _, err := taskCmd(t, srv, signer, "task-result v1 run_mine0001 refused -1", []byte("tasks are off on this device\n")); err != nil || out != "ok\n" {
		t.Fatalf("result at level off: %q %v", out, err)
	}
}

func TestTaskResultOutputIsCapped(t *testing.T) {
	srv, signer, _, ft := taskSetup(t)
	agentTunnel(t, srv, signer, "agent v2 os=linux tasks=catalog services=ssh:22")
	big := bytes.Repeat([]byte("y"), maxTaskOutput+50000)
	if _, _, err := taskCmd(t, srv, signer, "task-result v1 run_mine0001 failed 2", big); err != nil {
		t.Fatal(err)
	}
	if len(ft.results) != 1 || len(ft.results[0].Output) != maxTaskOutput || !ft.results[0].Truncated || ft.results[0].Exit != 2 {
		t.Fatalf("stored %d bytes truncated=%v", len(ft.results[0].Output), ft.results[0].Truncated)
	}
}

func TestTaskLoginNeverReplacesTunnelAndIsSingle(t *testing.T) {
	srv, signer, _, _ := taskSetup(t)
	agentTunnel(t, srv, signer, "agent v2 os=linux tasks=catalog services=ssh:22")
	since := srv.ConnectedSince("dev_test01")
	c1, err := dial(t, srv, "dev_test01+task", signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	if c2, err := dial(t, srv, "dev_test01+task", signer); err == nil {
		// The handshake may finish before the server closes it: no session must open.
		if _, err := c2.NewSession(); err == nil {
			t.Error("second concurrent task login served")
		}
		c2.Close()
	}
	if !srv.Online("dev_test01") || !srv.ConnectedSince("dev_test01").Equal(since) {
		t.Fatal("a task login replaced the tunnel")
	}
}

func TestTaskLoginRefusedWithoutBroker(t *testing.T) {
	srv, signer, h := setup(t)
	h.mu.Lock()
	h.dev.Transport = model.TransportScript
	h.mu.Unlock()
	agentTunnel(t, srv, signer, "agent v2 os=linux tasks=catalog services=ssh:22")
	if _, stderr, err := taskCmd(t, srv, signer, "task-fetch v1 run_mine0001", nil); err == nil || !strings.Contains(stderr, "does not run device tasks") {
		t.Fatalf("%q %v", stderr, err)
	}
}

func TestTaskLoginTimeout(t *testing.T) {
	srv, signer, _, _ := taskSetup(t)
	srv.taskTimeout = 200 * time.Millisecond
	c, err := dial(t, srv, "dev_test01+task", signer)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { c.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("idle task login not closed")
	}
}

// A device key looping task logins is held to maxTaskLoginsPerMinute.
func TestTaskLoginsAreRateLimitedPerDevice(t *testing.T) {
	srv, _, _, _ := taskSetup(t)
	for i := 0; i < maxTaskLoginsPerMinute; i++ {
		if !srv.acquireTaskLogin("dev_test01") {
			t.Fatalf("login %d refused", i+1)
		}
		srv.releaseTaskLogin("dev_test01")
	}
	if srv.acquireTaskLogin("dev_test01") {
		t.Fatal("login over the per-minute budget admitted")
	}
	if !srv.acquireTaskLogin("dev_other1") {
		t.Fatal("another device was limited too")
	}
}
