package tunnel

// @feature:devices
// Certificate sign-in setup over the tunnel (ADR-0012): the `<device>+login`
// login and the login= fact. Most tests here are denied paths.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/model"
)

type fakeLoginCA struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (f *fakeLoginCA) EnableLogin(dev, account string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "enable "+dev+" "+account)
	return "ssh-ed25519 AAAAfake", f.err
}

func (f *fakeLoginCA) DisableLogin(dev string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "disable "+dev)
	return f.err
}

func (f *fakeLoginCA) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.calls) }

func loginSetup(t *testing.T) (*Server, ssh.Signer, *fakeHooks, *fakeLoginCA) {
	t.Helper()
	srv, signer, h := setup(t)
	h.mu.Lock()
	h.dev.Transport = model.TransportScript
	h.mu.Unlock()
	f := &fakeLoginCA{}
	srv.SetLoginCA(f)
	return srv, signer, h, f
}

// loginCmd runs one command on a fresh +login connection. It forgets the
// per-minute count and waits for an earlier login to end, so a test can make
// more than a person would.
func loginCmd(t *testing.T, srv *Server, signer ssh.Signer, cmd string) (string, string, error) {
	t.Helper()
	for range 200 {
		srv.codeMu.Lock()
		clear(srv.loginStarts)
		open := srv.loginLogins["dev_test01"]
		srv.codeMu.Unlock()
		if !open {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	c, err := dial(t, srv, "dev_test01+login", signer)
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
	err = sess.Run(cmd)
	return out.String(), errb.String(), err
}

func TestLoginSetupHappyPath(t *testing.T) {
	srv, signer, _, f := loginSetup(t)
	agentTunnel(t, srv, signer, "agent v2 os=linux tasks=off services=ssh:22")
	since := srv.ConnectedSince("dev_test01")
	if out, _, err := loginCmd(t, srv, signer, "login-ca v1 enable ada"); err != nil || out != "ssh-ed25519 AAAAfake\n" {
		t.Fatalf("enable: %q %v", out, err)
	}
	if out, _, err := loginCmd(t, srv, signer, "login-ca v1 disable"); err != nil || out != "ok\n" {
		t.Fatalf("disable: %q %v", out, err)
	}
	if got := strings.Join(f.calls, ","); got != "enable dev_test01 ada,disable dev_test01" {
		t.Fatalf("calls %q", got)
	}
	if !srv.Online("dev_test01") || !srv.ConnectedSince("dev_test01").Equal(since) {
		t.Fatal("a +login connection replaced the tunnel")
	}
	// A refusal by the service is shown to the person, cleaned, with a failure status.
	f.mu.Lock()
	f.err = errors.New("no\x1b[31mt here")
	f.mu.Unlock()
	out, stderr, err := loginCmd(t, srv, signer, "login-ca v1 enable ada")
	if err == nil || out != "" || stderr != "RemoteHound: no[31mt here\n" {
		t.Fatalf("refused enable: %q %q %v", out, stderr, err)
	}
}

func TestLoginSetupRefusesOtherCommands(t *testing.T) {
	srv, signer, _, f := loginSetup(t)
	for _, cmd := range []string{"ls", "agent v2 os=linux", "install v1", "task-fetch v1 run_mine0001", "login-ca v1", "login-ca v2 enable ada",
		"login-ca v1 enable", "login-ca v1 enable ada; reboot", "login-ca v1 enable ada bob", "login-ca v1 enable ../ada",
		"login-ca v1 enable -ada", "login-ca v1 enable " + strings.Repeat("a", 33), "login-ca v1 disable ada", "login-ca v1 enable ada\n"} {
		if _, _, err := loginCmd(t, srv, signer, cmd); err == nil {
			t.Errorf("accepted %q", cmd)
		}
	}
	if f.count() != 0 {
		t.Fatalf("a refused command reached the service: %v", f.calls)
	}
}

func TestLoginSetupIsOneSessionAndNothingElse(t *testing.T) {
	srv, signer, _, f := loginSetup(t)
	c, err := dial(t, srv, "dev_test01+login", signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
		t.Error("pty granted")
	}
	if err := sess.Setenv("LD_PRELOAD", "/tmp/x"); err == nil {
		t.Error("env accepted")
	}
	if err := sess.RequestSubsystem("sftp"); err == nil {
		t.Error("subsystem accepted")
	}
	if err := sess.Shell(); err == nil {
		t.Error("shell granted")
	}
	if _, err := c.NewSession(); err == nil {
		t.Error("second session opened")
	}
	if _, err := c.Listen("tcp", "localhost:22"); err == nil {
		t.Error("forward accepted")
	}
	if _, err := c.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Error("direct-tcpip accepted")
	}
	if c2, err := dial(t, srv, "dev_test01+login", signer); err == nil {
		if _, err := c2.NewSession(); err == nil {
			t.Error("second connection at the same time served")
		}
		c2.Close()
	}
	if f.count() != 0 || srv.Online("dev_test01") {
		t.Fatal("a +login connection reached the service or became the tunnel")
	}
}

func TestLoginSetupRefusedAtAuthentication(t *testing.T) {
	srv, signer, h, _ := loginSetup(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(priv)
	refused := func(name, user string, s ssh.Signer) {
		t.Helper()
		if c, err := dial(t, srv, user, s); err == nil {
			c.Close()
			t.Errorf("%s: logged in", name)
		}
	}
	refused("another key", "dev_test01+login", other)
	refused("unknown device", "dev_nosuch01+login", signer)
	refused("malformed device ID", "ada+login", signer)
	refused("two suffixes", "dev_test01+task+login", signer)
	for _, tr := range []string{model.TransportManual, model.TransportAttended} {
		h.mu.Lock()
		h.dev.Transport = tr
		h.mu.Unlock()
		refused(tr, "dev_test01+login", signer)
	}
	h.mu.Lock()
	h.dev.Transport, h.dev.Status = model.TransportScript, model.DeviceDisabled
	h.mu.Unlock()
	refused("disabled device", "dev_test01+login", signer)
}

func TestLoginSetupWithoutAService(t *testing.T) {
	srv, signer, h := setup(t)
	h.mu.Lock()
	h.dev.Transport = model.TransportScript
	h.mu.Unlock()
	if _, stderr, err := loginCmd(t, srv, signer, "login-ca v1 enable ada"); err == nil || !strings.Contains(stderr, "does not support") {
		t.Fatalf("%q %v", stderr, err)
	}
}

func TestLoginSetupTimeoutAndRateLimit(t *testing.T) {
	srv, signer, _, _ := loginSetup(t)
	srv.loginTimeout = 200 * time.Millisecond
	c, err := dial(t, srv, "dev_test01+login", signer)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = c.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("idle +login connection not closed")
	}
	for i := range maxLoginLoginsPerMinute {
		if !srv.acquireLoginLogin("dev_many01") {
			t.Fatalf("login %d refused", i+1)
		}
		srv.releaseLoginLogin("dev_many01")
	}
	if srv.acquireLoginLogin("dev_many01") {
		t.Fatal("login over the per-minute budget admitted")
	}
	if !srv.acquireLoginLogin("dev_other1") || !srv.acquireTaskLogin("dev_many01") {
		t.Fatal("another device, or the task runner's own budget, was limited too")
	}
}

func TestParseLoginFact(t *testing.T) {
	for cmd, want := range map[string]string{
		"agent v2 os=linux login=ada":          "ada",
		"agent v2 os=linux":                    "",
		"agent v2 os=linux login=root":         "",
		"agent v2 os=macos login=ROOT":         "",
		"agent v2 os=linux login=a,b":          "",
		"agent v2 os=linux login=0day":         "",
		"agent v1 os=linux login=ada":          "", // only v2 may report it
		"agent v2 os=linux login=ada,b:22 x=y": "",
	} {
		if f, err := ParseAgentCommand(cmd); err != nil || f.LoginAccount != want {
			t.Errorf("%q: %q %v", cmd, f.LoginAccount, err)
		}
	}
	if f, err := ParseHello("hello v1 os=linux login=ada"); err != nil || f.LoginAccount != "" {
		t.Errorf("hello reported an account: %+v %v", f, err)
	}
}
