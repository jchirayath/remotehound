package tunnel

// @feature:devices

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/model"
)

type fakeHooks struct {
	mu       sync.Mutex
	dev      *model.Device
	port     int
	sessions int
	// refuseSessions: AdmitSession says no (a device at risk, ADR-0015).
	refuseSessions bool
	closed         int
	logs           []string
	facts          Facts

	installFetched bool // set by fakeEnroller.InstallScript
	rekeyed        bool // set by fakeEnroller.RekeyInstall

	// goneOnceOnline: Device answers nil once srv lists the device's tunnel
	// as registered, as if it was deleted between auth and registration.
	goneOnceOnline bool
	// statusOnceOnline: Device answers with this status once srv lists the
	// device's tunnel as registered (disabled during the login).
	statusOnceOnline string
	srv              *Server
	// goneAtHook: srv.GoneAt as the Disconnected hook saw it (srv set).
	goneAtHook time.Time
}

func (f *fakeHooks) PromoteTyped(id, keyFP string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dev == nil || f.dev.ID != id || f.dev.Transport != model.TransportManual || !f.rekeyed {
		return errors.New("not installable")
	}
	if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(f.dev.PublicKey)); err != nil || ssh.FingerprintSHA256(k) != keyFP {
		return errors.New("not the bound key")
	}
	f.dev.Transport = model.TransportScript
	return nil
}

func (f *fakeHooks) Device(id string) *model.Device {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dev == nil || f.dev.ID != id || (f.goneOnceOnline && f.srv != nil && f.srv.Online(id)) {
		return nil
	}
	cp := *f.dev
	if f.statusOnceOnline != "" && f.srv != nil && f.srv.Online(id) {
		cp.Status = f.statusOnceOnline
	}
	return &cp
}
func (f *fakeHooks) AllocatePort(string, string, []int) (int, error) { return f.port, nil }
func (f *fakeHooks) Connected(id, ip string, fa Facts)               { f.mu.Lock(); f.facts = fa; f.mu.Unlock() }
func (f *fakeHooks) Disconnected(id, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.srv != nil {
		f.goneAtHook = f.srv.GoneAt(id)
	}
}
func (f *fakeHooks) SessionOpened(string, string, string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions++
	return "ses_" + strconv.Itoa(f.sessions)
}
func (f *fakeHooks) SessionClosed(string, int64, int64) { f.mu.Lock(); f.closed++; f.mu.Unlock() }

// AdmitSession (SessionGate): admits unless refuseSessions is set.
func (f *fakeHooks) AdmitSession(string, string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.refuseSessions
}
func (f *fakeHooks) AddService(id, kind string, port int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dev != nil && f.dev.ID == id {
		f.dev.Services = append(f.dev.Services, model.Service{Kind: kind, RemotePort: port})
	}
	return nil
}
func (f *fakeHooks) ClientLog(_ string, l []string) {
	f.mu.Lock()
	f.logs = append(f.logs, l...)
	f.mu.Unlock()
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// setup starts a tunnel server and returns it, the device signer and the hooks.
func setup(t *testing.T) (*Server, ssh.Signer, *fakeHooks) {
	t.Helper()
	return setupWith(t, nil)
}

// setupWith is setup with config hooks set before the server starts.
func setupWith(t *testing.T, opt func(*Config)) (*Server, ssh.Signer, *fakeHooks) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	sshPub, _ := ssh.NewPublicKey(pub)
	h := &fakeHooks{port: freePort(t), dev: &model.Device{Meta: model.Meta{ID: "dev_test01"}, Status: model.DeviceActive,
		PublicKey: string(ssh.MarshalAuthorizedKey(sshPub)), Services: []model.Service{{Kind: "ssh", RemotePort: 22}}}}
	cfg := Config{ListenAddr: "127.0.0.1:0", BindHost: "127.0.0.1", HostKeyPath: filepath.Join(t.TempDir(), "hk"), Hooks: h, Keepalive: time.Hour}
	if opt != nil {
		opt(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go srv.Serve(ctx) //nolint:errcheck // stops on cancel
	for srv.Addr() == nil {
		time.Sleep(5 * time.Millisecond)
	}
	return srv, signer, h
}

func dial(t *testing.T, srv *Server, user string, signer ssh.Signer) (*ssh.Client, error) {
	return ssh.Dial("tcp", srv.Addr().String(), &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: ssh.FixedHostKey(srv.HostKey()), Timeout: 3 * time.Second})
}

func TestUnknownDeviceAndWrongKeyAreRefused(t *testing.T) {
	srv, signer, _ := setup(t)
	if _, err := dial(t, srv, "dev_nosuch", signer); err == nil {
		t.Fatal("unknown device accepted")
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	otherSigner, _ := ssh.NewSignerFromKey(other)
	if _, err := dial(t, srv, "dev_test01", otherSigner); err == nil {
		t.Fatal("wrong key accepted")
	}
}

// At most maxKeyFailsPerConn keys are refused on one connection; a key after
// that is refused without a lookup, even the right one (x/crypto 0.60 alone
// would check four).
func TestRefusedKeysPerConnectionAreCapped(t *testing.T) {
	srv, signer, _ := setup(t)
	wrong := func() ssh.Signer {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		s, _ := ssh.NewSignerFromKey(k)
		return s
	}
	dialKeys := func(keys ...ssh.Signer) error {
		c, err := ssh.Dial("tcp", srv.Addr().String(), &ssh.ClientConfig{User: "dev_test01", Auth: []ssh.AuthMethod{ssh.PublicKeys(keys...)},
			HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: ssh.FixedHostKey(srv.HostKey()), Timeout: 3 * time.Second})
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := dialKeys(wrong(), signer); err != nil {
		t.Fatalf("one wrong key before the right one must still sign in: %v", err)
	}
	before := metrics.Default.Value("remotehound_tunnel_auth_total", "outcome", "too_many_keys")
	if err := dialKeys(wrong(), wrong(), signer); err == nil {
		t.Fatal("the right key was checked after two refused keys on the same connection")
	}
	if got := metrics.Default.Value("remotehound_tunnel_auth_total", "outcome", "too_many_keys") - before; got < 1 {
		t.Fatalf("too_many_keys counted %v times, want at least 1", got)
	}
	left := -1
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		srv.codeMu.Lock() // the server drops the count just after the handshake ends
		left = len(srv.keyFails)
		srv.codeMu.Unlock()
		if left == 0 {
			break
		}
	}
	if left != 0 {
		t.Fatalf("%d refused-key counts kept after their handshakes ended", left)
	}
}

func TestDisabledDeviceIsRefused(t *testing.T) {
	srv, signer, h := setup(t)
	h.dev.Status = model.DeviceDisabled
	if _, err := dial(t, srv, "dev_test01", signer); err == nil {
		t.Fatal("disabled device accepted")
	}
}

// A device deleted after its login was authenticated but before its tunnel
// was registered (a delete kicks only registered tunnels; e.g. an entry a
// provisioning code replaced, ADR-0011) does not keep a tunnel: the server
// looks the device up again right after registering it.
func TestDeviceDeletedDuringLoginKeepsNoTunnel(t *testing.T) {
	// Disabled in that window is the same: auth saw an active
	// device, so only the re-check can close it.
	for name, set := range map[string]func(h *fakeHooks){
		"deleted":  func(h *fakeHooks) { h.goneOnceOnline = true },
		"disabled": func(h *fakeHooks) { h.statusOnceOnline = model.DeviceDisabled },
	} {
		t.Run(name, func(t *testing.T) {
			srv, signer, h := setup(t)
			h.mu.Lock()
			set(h)
			h.srv = srv
			h.mu.Unlock()
			c, err := dial(t, srv, "dev_test01", signer)
			if err == nil {
				defer c.Close()
				done := make(chan error, 1)
				go func() { done <- c.Wait() }()
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Fatalf("the tunnel of a %s device stayed open", name)
				}
			}
			for i := 0; i < 100 && srv.Online("dev_test01"); i++ {
				time.Sleep(5 * time.Millisecond)
			}
			if srv.Online("dev_test01") {
				t.Fatalf("a device %s during its login is online", name)
			}
		})
	}
}

// The full path: device forwards its "SSH" service; a client (guacd's role)
// connects to the internal port and reaches the device's local service.
func TestRemoteForwardCarriesTrafficAndRecordsSession(t *testing.T) {
	srv, signer, h := setup(t)
	c, err := dial(t, srv, "dev_test01", signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// Device-side "service": the agent session, then the forward.
	sess, _ := c.NewSession()
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Start("agent v1 os=linux ver=1 host=box services=ssh:22"); err != nil {
		t.Fatal(err)
	}
	io.WriteString(stdin, "2026-11-20T00:00:00Z INFO hello from the device\n")
	stdin.Close()
	line := make([]byte, 64)
	n, _ := stdout.Read(line)
	if !strings.HasPrefix(string(line[:n]), "ok dev_test01") {
		t.Fatalf("control line %q", line[:n])
	}

	ln, err := c.Listen("tcp", "localhost:22")
	if err != nil {
		t.Fatalf("forward refused: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			io.WriteString(conn, "SSH-2.0-FakeDevice\r\n")
			conn.Close()
		}
	}()

	for !srv.Online("dev_test01") || len(srv.Forwarded("dev_test01")) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(h.port)))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(conn)
	conn.Close()
	if !strings.HasPrefix(string(b), "SSH-2.0-FakeDevice") {
		t.Fatalf("got %q through the tunnel", b)
	}

	res := srv.Probe(context.Background(), "dev_test01", "ssh", 22)
	if !res.OK {
		t.Fatalf("probe failed: %+v", res)
	}
	time.Sleep(100 * time.Millisecond)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessions != 1 {
		t.Fatalf("sessions recorded = %d (probe must not count)", h.sessions)
	}
	if h.facts.OS != "linux" || len(h.logs) != 1 || !strings.Contains(h.logs[0], "hello from the device") {
		t.Fatalf("facts/logs not received: %+v %v", h.facts, h.logs)
	}
}

// Denied path (ADR-0015): when the SessionGate refuses, a listener connection
// is closed before any channel is opened to the device, and no session is
// recorded; probes (a direct channel) are not affected.
func TestSessionGateRefusesBeforeTheDevice(t *testing.T) {
	srv, signer, h := setup(t)
	h.refuseSessions = true
	c, err := dial(t, srv, "dev_test01", signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sess, _ := c.NewSession()
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Start("agent v1 os=linux ver=1 host=box services=ssh:22"); err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	line := make([]byte, 64)
	stdout.Read(line) //nolint:errcheck // control line
	ln, err := c.Listen("tcp", "localhost:22")
	if err != nil {
		t.Fatalf("forward refused: %v", err)
	}
	var reached atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			reached.Add(1)
			io.WriteString(conn, "SSH-2.0-FakeDevice\r\n")
			conn.Close()
		}
	}()
	for !srv.Online("dev_test01") || len(srv.Forwarded("dev_test01")) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(h.port)))
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	b, _ := io.ReadAll(conn)
	conn.Close()
	if len(b) != 0 || reached.Load() != 0 {
		t.Fatalf("a refused connection reached the device: %q (%d channels)", b, reached.Load())
	}
	if res := srv.Probe(context.Background(), "dev_test01", "ssh", 22); !res.OK {
		t.Fatalf("probe failed: %+v", res)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessions != 0 {
		t.Fatalf("sessions recorded = %d", h.sessions)
	}
}

func TestUndeclaredForwardAndLocalForwardAreRefused(t *testing.T) {
	srv, signer, _ := setup(t)
	c, err := dial(t, srv, "dev_test01", signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Listen("tcp", "localhost:3389"); err == nil {
		t.Fatal("forward for an undeclared service accepted")
	}
	if _, err := c.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Fatal("local forward (direct-tcpip) accepted")
	}
	sess, _ := c.NewSession()
	if err := sess.Run("cat /etc/passwd"); err == nil {
		t.Fatal("arbitrary exec accepted")
	}
	c2, err := dial(t, srv, "dev_test01", signer) // fresh tunnel: one session channel each
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	sess2, err := c2.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess2.Shell(); err == nil {
		t.Fatal("shell accepted")
	}
}

func TestNewLoginReplacesOldAndKickRevokes(t *testing.T) {
	srv, signer, _ := setup(t)
	c1, err := dial(t, srv, "dev_test01", signer)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := dial(t, srv, "dev_test01", signer)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { c1.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("old connection was not replaced")
	}
	if !srv.Kick("dev_test01", "revoked") {
		t.Fatal("kick found no tunnel")
	}
	done2 := make(chan struct{})
	go func() { c2.Wait(); close(done2) }()
	select {
	case <-done2:
	case <-time.After(3 * time.Second):
		t.Fatal("kick did not close the tunnel")
	}
}

// GoneAt (the provisioning pool trim's recent-activity guard, ADR-0011
// addendum) is set when the live tunnel is removed — already when the
// Disconnected hook runs, before it records LastSeenAt — and cleared when the
// device connects again.
func TestGoneAtIsSetBeforeTheDisconnectedHookAndClearedOnReconnect(t *testing.T) {
	srv, signer, h := setup(t)
	h.mu.Lock()
	h.srv = srv
	h.mu.Unlock()
	c, err := dial(t, srv, "dev_test01", signer)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300 && !srv.Online("dev_test01"); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !srv.GoneAt("dev_test01").IsZero() {
		t.Fatal("GoneAt set while online")
	}
	before := time.Now().UTC()
	c.Close()
	for i := 0; i < 300 && srv.Online("dev_test01"); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	var hook time.Time
	for i := 0; i < 300 && hook.IsZero(); i++ {
		time.Sleep(10 * time.Millisecond)
		h.mu.Lock()
		hook = h.goneAtHook
		h.mu.Unlock()
	}
	if g := srv.GoneAt("dev_test01"); g.Before(before) || !hook.Equal(g) {
		t.Fatalf("GoneAt %v, as the hook saw it %v (closed after %v)", g, hook, before)
	}
	c2, err := dial(t, srv, "dev_test01", signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	for i := 0; i < 300 && !srv.Online("dev_test01"); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !srv.GoneAt("dev_test01").IsZero() {
		t.Fatal("GoneAt not cleared on reconnect")
	}
}

func TestParseAgentCommand(t *testing.T) {
	f, err := ParseAgentCommand("agent v1 os=macos ver=1.2 host=ada-mbp services=ssh:22,vnc:5900,bogus:1,rdp:99999")
	if err != nil || f.OS != "macos" || len(f.Services) != 2 {
		t.Fatalf("%+v %v", f, err)
	}
	for _, bad := range []string{"", "agent", "agent v3", "agent v0", "rm -rf /", "bash -c x"} {
		if _, err := ParseAgentCommand(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if f, _ := ParseAgentCommand("agent v1 host=$(reboot)"); f.Hostname != "" {
		t.Fatal("unsafe value accepted")
	}
}

// Hardware facts (client 9): decoded from the space-free encoding, placeholders
// and unsafe values dropped, and only on agent v2 (never a typed hello).
func TestParseHardwareFacts(t *testing.T) {
	f, _ := ParseAgentCommand("agent v2 os=macos product=Mac_Studio_~2025~ serial=C02XL0GHJGH5")
	if f.Product != "Mac Studio (2025)" || f.Serial != "C02XL0GHJGH5" {
		t.Fatalf("%q %q", f.Product, f.Serial)
	}
	f, _ = ParseAgentCommand("agent v2 os=linux product=Dell_Inc._XPS_13_9310 serial=7Q2X9K3")
	if f.Product != "Dell Inc. XPS 13 9310" || f.Serial != "7Q2X9K3" {
		t.Fatalf("%q %q", f.Product, f.Serial)
	}
	f, _ = ParseAgentCommand("agent v2 os=linux product=QEMU_Standard_PC_~Q35_ICH9,_2009~")
	if f.Product != "QEMU Standard PC (Q35 ICH9, 2009)" {
		t.Fatalf("%q", f.Product)
	}
	for _, line := range []string{
		"agent v2 product=To_be_filled_by_O.E.M. serial=To-be-filled-by-O.E.M.",
		"agent v2 product=System_Product_Name serial=System_Serial_Number",
		"agent v2 product=Default_string serial=0123456789",
		"agent v2 product=___ serial=00000000",
		"agent v2 product=System_manufacturer_System_Product_Name serial=Base_Board_Serial_Number",
		"agent v2 product=To_Be_Filled_By_O.E.M._To_Be_Filled_By_O.E.M. serial=Not_Available",
		"agent v2 product=Default_string_Default_string serial=Type1ProductConfigId",
		"agent v2 product=Mac$(reboot) serial=C02;reboot",
		"agent v2 product=" + strings.Repeat("a", 81) + " serial=" + strings.Repeat("b1", 33),
		"agent v1 product=Mac_Studio serial=C02XL0GHJGH5",
		"hello v1 product=Mac_Studio serial=C02XL0GHJGH5",
	} {
		f, _ := parseFacts(line, strings.Fields(line)[0])
		if f.Product != "" || f.Serial != "" {
			t.Errorf("%s: kept %q %q", line, f.Product, f.Serial)
		}
	}
}

func FuzzParseAgentCommand(f *testing.F) {
	f.Add("agent v1 os=linux services=ssh:22")
	f.Fuzz(func(t *testing.T, s string) { _, _ = ParseAgentCommand(s) })
}

func TestKnownHostsLine(t *testing.T) {
	srv, _, _ := setup(t)
	if l := srv.KnownHostsLine("rh.example.com", 2222); !strings.HasPrefix(l, "[rh.example.com]:2222 ssh-ed25519 ") {
		t.Fatal(l)
	}
	if l := srv.KnownHostsLine("rh.example.com", 22); !strings.HasPrefix(l, "rh.example.com ssh-ed25519 ") {
		t.Fatal(l)
	}
	if l := srv.LegacyKnownHostsLine("rh.example.com", 2222); !strings.HasPrefix(l, "[rh.example.com]:2222 ssh-rsa ") {
		t.Fatal(l)
	}
}

// Both host keys survive a restart: devices pin them.
func TestHostKeysPersist(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{ListenAddr: "127.0.0.1:0", HostKeyPath: filepath.Join(dir, "ssh_host_ed25519_key"), Hooks: &fakeHooks{}}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if a.KnownHostsLine("h", 22) != b.KnownHostsLine("h", 22) || a.LegacyKnownHostsLine("h", 22) != b.LegacyKnownHostsLine("h", 22) {
		t.Fatal("host keys changed across restarts")
	}
	if _, err := os.Stat(filepath.Join(dir, "ssh_host_rsa_key")); err != nil {
		t.Fatalf("rsa host key not stored next to the ed25519 one: %v", err)
	}
}

// A stored host key of the wrong type is refused, not served.
func TestHostKeyOfWrongTypeIsRefused(t *testing.T) {
	dir := t.TempDir()
	ed := filepath.Join(dir, "ssh_host_ed25519_key")
	if _, err := New(Config{ListenAddr: "127.0.0.1:0", HostKeyPath: ed, RSAHostKeyPath: ed, Hooks: &fakeHooks{}}); err == nil {
		t.Fatal("an ed25519 key was accepted as the RSA host key")
	}
}

// Why every typed command names its pinned host key type: a client that
// lists RSA first (OpenSSH < 8.5 with any HostKeyAlgorithms line in its
// config) gets the RSA host key and fails an ed25519-only pin.
func TestClientPreferringRSAFailsAnEd25519Pin(t *testing.T) {
	srv, signer, _ := setup(t)
	c, err := ssh.Dial("tcp", srv.Addr().String(), &ssh.ClientConfig{User: "dev_test01", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoED25519},
		HostKeyCallback:   ssh.FixedHostKey(srv.HostKey()), Timeout: 3 * time.Second})
	if err == nil {
		c.Close()
		t.Fatal("expected a host key mismatch: the server should have offered RSA first")
	}
}

// oldMacSigner is an RSA device key that signs only with ssh-rsa (SHA-1), as
// Apple's OpenSSH 6.2 does: it predates rsa-sha2-256/512.
func oldMacSigner(t *testing.T, bits int) ssh.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := ssh.NewSignerFromKey(k)
	ms, err := ssh.NewSignerWithAlgorithms(s.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

// OS X 10.9–10.10 ship OpenSSH 6.2 built without ECC: no ed25519, no ECDSA,
// no ECDH or curve25519, no rsa-sha2-*. Its offer (diffie-hellman-group-
// exchange-sha256, aes-ctr, hmac-sha2-256(-etm), ssh-rsa host key and
// signatures) must still negotiate with an RSA device key, with no SHA-1 key
// exchange or MAC.
func TestOpenSSH62ProfileNegotiates(t *testing.T) {
	srv, _, h := setup(t)
	signer := oldMacSigner(t, 3072)
	h.mu.Lock()
	h.dev.PublicKey = string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
	h.mu.Unlock()
	dial := func(cfg ssh.Config) error {
		c, err := ssh.Dial("tcp", srv.Addr().String(), &ssh.ClientConfig{Config: cfg, User: "dev_test01",
			Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyAlgorithms: []string{ssh.KeyAlgoRSA},
			HostKeyCallback: ssh.FixedHostKey(srv.LegacyHostKey()), Timeout: 3 * time.Second})
		if err == nil {
			c.Close()
		}
		return err
	}
	for name, cfg := range map[string]ssh.Config{
		"dhgex256+ctr+sha256":    {KeyExchanges: []string{ssh.KeyExchangeDHGEXSHA256}, Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{ssh.HMACSHA256}},
		"dhgex256+ctr+sha256etm": {KeyExchanges: []string{ssh.KeyExchangeDHGEXSHA256}, Ciphers: []string{ssh.CipherAES256CTR}, MACs: []string{ssh.HMACSHA256ETM}},
	} {
		if err := dial(cfg); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	// SHA-1 key exchange or MAC stays off, even for this client.
	for name, cfg := range map[string]ssh.Config{
		"dh14-sha1": {KeyExchanges: []string{ssh.InsecureKeyExchangeDH14SHA1}, Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{ssh.HMACSHA256}},
		"hmac-sha1": {KeyExchanges: []string{ssh.KeyExchangeDHGEXSHA256}, Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{ssh.HMACSHA1}},
	} {
		if dial(cfg) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Regression (security review P2): one agent command and one session channel
// per tunnel — repeated execs used to force a state write + audit line each.
func TestOneExecAndOneSessionChannelPerTunnel(t *testing.T) {
	srv, signer, h := setup(t)
	c, err := dial(t, srv, "dev_test01", signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s1, _ := c.NewSession()
	if err := s1.Start("agent v1 os=linux"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.NewSession(); err == nil {
		t.Fatal("second session channel accepted")
	}
	_ = h
}

// A second exec on the same session channel is refused (false reply) and
// does not replace the first command's facts.
func TestSecondExecOnTheSameChannelIsRefused(t *testing.T) {
	srv, signer, h := setup(t)
	c, err := dial(t, srv, "dev_test01", signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ch, reqs, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	go ssh.DiscardRequests(reqs)
	go io.Copy(io.Discard, ch) //nolint:errcheck // the control stream
	exec := func(cmd string) bool {
		ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{cmd}))
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !exec("agent v1 os=linux") {
		t.Fatal("first exec refused")
	}
	osOf := func() string { h.mu.Lock(); defer h.mu.Unlock(); return h.facts.OS }
	for i := 0; i < 400 && osOf() == ""; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	for _, cmd := range []string{"agent v1 os=windows", "hello v1", "agent v1 os=linux"} {
		if exec(cmd) {
			t.Fatalf("second exec %q accepted", cmd)
		}
	}
	osName := osOf()
	if osName != "linux" {
		t.Fatalf("a refused exec changed the facts: os=%q", osName)
	}
}

// Probes run over a direct channel and are never recorded as sessions.
func TestProbeDoesNotCreateSessions(t *testing.T) {
	srv, signer, h := setup(t)
	c, _ := dial(t, srv, "dev_test01", signer)
	defer c.Close()
	ln, err := c.Listen("tcp", "localhost:22")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			x, err := ln.Accept()
			if err != nil {
				return
			}
			io.WriteString(x, "SSH-2.0-T\r\n")
			x.Close()
		}
	}()
	for len(srv.Forwarded("dev_test01")) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	for i := 0; i < 5; i++ {
		if r := srv.Probe(context.Background(), "dev_test01", "ssh", 22); !r.OK {
			t.Fatalf("probe: %+v", r)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessions != 0 {
		t.Fatalf("probes recorded %d sessions", h.sessions)
	}
}

// pipeConn is one end of a net.Pipe; closed reports whether the server side
// closed it (a read on the peer returns EOF).
func pipeConn(t *testing.T) (server net.Conn, closed func() bool) {
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, func() bool {
		_ = b.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, err := b.Read(make([]byte, 1))
		return err == io.EOF || errors.Is(err, io.ErrClosedPipe)
	}
}

func TestPreauthLimitKeysIPv6By64And48(t *testing.T) {
	p := newPending(maxHandshakesPerClient, maxHandshakesPerIPv6Net, maxHandshakesTotal)
	for i := 1; i <= maxHandshakesPerClient; i++ {
		c, _ := pipeConn(t)
		if _, ok := p.admit("2001:db8:1:2::"+strconv.FormatInt(int64(i), 16), c); !ok {
			t.Fatalf("handshake %d refused", i)
		}
	}
	// Another address in the same /64 is the same client: refused.
	c, _ := pipeConn(t)
	if _, ok := p.admit("2001:db8:1:2:abcd::99", c); ok {
		t.Fatal("rotating addresses inside one /64 multiplied the per-client budget")
	}
	// A different /64 and an IPv4 address (also written IPv4-mapped) are different clients.
	for _, ip := range []string{"2001:db8:1:3::1", "203.0.113.7", "::ffff:203.0.113.7"} {
		c, _ := pipeConn(t)
		if _, ok := p.admit(ip, c); !ok {
			t.Fatalf("%s refused", ip)
		}
	}
	// ::ffff:203.0.113.7 and 203.0.113.7 are one client: 2 of 8 used.
	if n := p.byClient["203.0.113.7"]; n != 2 {
		t.Fatalf("IPv4-mapped address keyed separately: %d", n)
	}
	// One /48 holds at most maxHandshakesPerIPv6Net, however many /64s it rotates through.
	q := newPending(maxHandshakesPerClient, maxHandshakesPerIPv6Net, maxHandshakesTotal)
	for i := 0; i < maxHandshakesPerIPv6Net; i++ {
		c, _ := pipeConn(t)
		if _, ok := q.admit("2001:db8:9:"+strconv.FormatInt(int64(i), 16)+"::1", c); !ok {
			t.Fatalf("/48 handshake %d refused", i)
		}
	}
	c, _ = pipeConn(t)
	if _, ok := q.admit("2001:db8:9:ffff::1", c); ok {
		t.Fatal("a /48 exceeded its cap by rotating /64s")
	}
	c, _ = pipeConn(t)
	if _, ok := q.admit("2001:db8:a::1", c); !ok {
		t.Fatal("another /48 refused")
	}
}

func TestPreauthFullEvictsFromTheBusiestClient(t *testing.T) {
	const total = 4
	p := newPending(3, 64, total)
	adm := func(ip string) (*pendingConn, func() bool) {
		t.Helper()
		c, cl := pipeConn(t)
		pc, ok := p.admit(ip, c)
		if !ok {
			t.Fatalf("%s refused", ip)
		}
		return pc, cl
	}
	// The victim's single handshake is the globally oldest.
	victim, victimClosed := adm("192.0.2.1")
	a1, a1Closed := adm("198.51.100.1")
	_, a2Closed := adm("198.51.100.1")
	_, a3Closed := adm("198.51.100.1") // table full: victim 1, attacker 3
	// New clients evict the attacker's handshakes (oldest first), never the victim's.
	_, n1Closed := adm("203.0.113.1")
	if !a1Closed() || a2Closed() || a3Closed() || victimClosed() {
		t.Fatal("did not evict the busiest client's oldest handshake")
	}
	_, n2Closed := adm("203.0.113.2")
	if !a2Closed() || victimClosed() || n1Closed() {
		t.Fatal("did not evict the busiest client again")
	}
	if victimClosed() {
		t.Fatal("victim evicted while another client held more than one")
	}
	// Now every key holds one: the oldest overall (the victim) goes next.
	adm("203.0.113.3")
	if !victimClosed() || a3Closed() || n2Closed() {
		t.Fatal("with one each, the oldest handshake should be evicted")
	}
	// An evicted handshake learns it was evicted, and releasing it twice is harmless.
	if p.done(a1) || p.done(victim) {
		t.Fatal("done reported an evicted entry as still owned")
	}
	if n := p.count(); n != total {
		t.Fatalf("pending = %d, want %d", n, total)
	}
	// Its client slots were freed too.
	adm("192.0.2.1")
}

func TestPreauthDoneReportsOwnership(t *testing.T) {
	p := newPending(8, 64, 16)
	c, _ := pipeConn(t)
	pc, _ := p.admit("192.0.2.9", c)
	if !p.done(pc) {
		t.Fatal("a live entry was reported as evicted")
	}
	if p.done(pc) {
		t.Fatal("a second release was reported as owned")
	}
}

func TestSilentClientIsDroppedAtPreauthDeadline(t *testing.T) {
	if preauthTimeout > 5*time.Second {
		t.Fatalf("pre-auth deadline %v, want ≤ 5s", preauthTimeout)
	}
	srv, err := New(Config{ListenAddr: "127.0.0.1:0", BindHost: "127.0.0.1", HostKeyPath: filepath.Join(t.TempDir(), "hk"), Hooks: &fakeHooks{}})
	if err != nil {
		t.Fatal(err)
	}
	srv.preauthTimeout = 300 * time.Millisecond // before Serve
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go srv.Serve(ctx) //nolint:errcheck // stops on cancel
	for srv.Addr() == nil {
		time.Sleep(5 * time.Millisecond)
	}
	c, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadAll(c); err != nil { // banner, then EOF when the deadline closes it
		t.Fatalf("silent pre-auth client was not dropped: %v", err)
	}
	for i := 0; i < 100 && srv.pending.count() != 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if n := srv.pending.count(); n != 0 {
		t.Fatalf("pending = %d after drop", n)
	}
}

// readerChannel is an ssh.Channel whose stdin is a fixed string.
type readerChannel struct {
	ssh.Channel
	r io.Reader
}

func (c readerChannel) Read(p []byte) (int, error) { return c.r.Read(p) }

func TestClientLogStripsControlAndBidiCharacters(t *testing.T) {
	h := &fakeHooks{}
	dc := &deviceConn{srv: &Server{cfg: Config{Hooks: h}}, id: "dev_test01"}
	in := "ok\ttab\x1b[2J\x1b]0;pwned\x07 bell\x00nul\x7fdel\u0085c1\r\n" +
		"admin\u202egnp.exe\u2066x\u2069\u200f\u200b\u200c\u200d\ufeff\ufff9\ufffa\ufffb\U000E0041\U000E007F\u2028\u2029\u00ad\n" +
		"a" + strings.Repeat("é", 300) + "\n" // the 500-byte cut lands inside a rune
	dc.readClientLog(readerChannel{r: strings.NewReader(in)})
	if len(h.logs) != 3 {
		t.Fatalf("lines: %q", h.logs)
	}
	if h.logs[0] != "ok\ttab[2J]0;pwned bellnuldelc1" {
		t.Errorf("control characters kept: %q", h.logs[0])
	}
	if h.logs[1] != "admingnp.exex" {
		t.Errorf("bidi/format/separator characters kept: %q", h.logs[1])
	}
	if !utf8.ValidString(h.logs[2]) || len(h.logs[2]) > 500 {
		t.Errorf("truncation broke UTF-8 or the cap: %d bytes", len(h.logs[2]))
	}
}

// dialWith dials with a restricted client algorithm set.
func dialWith(srv *Server, signer ssh.Signer, cfg ssh.Config) error {
	c, err := ssh.Dial("tcp", srv.Addr().String(), &ssh.ClientConfig{Config: cfg, User: "dev_test01", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: ssh.FixedHostKey(srv.HostKey()), Timeout: 3 * time.Second})
	if err == nil {
		c.Close()
	}
	return err
}

func TestSHA1KexAndMACsAreNotOffered(t *testing.T) {
	srv, signer, _ := setup(t)
	for name, cfg := range map[string]ssh.Config{
		"dh-group14-sha1": {KeyExchanges: []string{ssh.InsecureKeyExchangeDH14SHA1}},
		"hmac-sha1":       {Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{ssh.HMACSHA1}},
		"hmac-sha1-96":    {Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{ssh.InsecureHMACSHA196}},
	} {
		if err := dialWith(srv, signer, cfg); err == nil || !strings.Contains(err.Error(), "no common algorithm") {
			t.Errorf("%s negotiated: %v", name, err)
		}
	}
	// What every supported client (OpenSSH ≥ 7.4 incl. Windows 10's 7.7) offers still works.
	for name, cfg := range map[string]ssh.Config{
		"curve25519+gcm":           {KeyExchanges: []string{ssh.KeyExchangeCurve25519}, Ciphers: []string{ssh.CipherAES128GCM}},
		"curve25519+ctr+sha256etm": {KeyExchanges: []string{ssh.KeyExchangeCurve25519}, Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{ssh.HMACSHA256ETM}},
		"ecdh-p256+chacha":         {KeyExchanges: []string{ssh.KeyExchangeECDHP256}, Ciphers: []string{ssh.CipherChaCha20Poly1305}},
		"dh-group14-sha256+ctr":    {KeyExchanges: []string{ssh.KeyExchangeDH14SHA256}, Ciphers: []string{ssh.CipherAES256CTR}, MACs: []string{ssh.HMACSHA512}},
	} {
		if err := dialWith(srv, signer, cfg); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
}

// TestServerKexInitOffersNoSHA1AndKeepsStrictKex reads the server's raw
// KEXINIT (RFC 4253 §7.1) and checks the offered name-lists.
func TestServerKexInitOffersNoSHA1AndKeepsStrictKex(t *testing.T) {
	srv, _, _ := setup(t)
	c, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("SSH-2.0-test\r\n")); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	if line, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(line, "SSH-2.0-") {
		t.Fatalf("banner %q: %v", line, err)
	}
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		t.Fatal(err)
	}
	pkt := make([]byte, binary.BigEndian.Uint32(hdr[:4])-1)
	if _, err := io.ReadFull(r, pkt); err != nil || pkt[0] != 20 { // SSH_MSG_KEXINIT
		t.Fatalf("no KEXINIT: %v", err)
	}
	p := pkt[17:] // msg type + 16-byte cookie
	var lists []string
	for i := 0; i < 10; i++ { // kex, hostkey, enc c2s, enc s2c, mac c2s, mac s2c, comp ×2, lang ×2
		n := binary.BigEndian.Uint32(p)
		lists, p = append(lists, string(p[4:4+n])), p[4+n:]
	}
	kex, macs := lists[0], lists[4]+","+lists[5]
	if strings.Contains(kex, "sha1") || strings.Contains(macs, "sha1") {
		t.Fatalf("SHA-1 offered: kex=%s macs=%s", kex, macs)
	}
	if !strings.Contains(kex, "kex-strict-s-v00@openssh.com") || !strings.Contains(kex, "curve25519-sha256") {
		t.Fatalf("kex list %s", kex)
	}
}

// The failure signal for automatic bans only observes: wrong codes over SSH
// are still refused and still each looked up (S5 limiter: one lookup per
// attempt, at most 3 per connection), and only a single refused login for an
// existing device carries a retry key; codes, unknown IDs and several
// attempts in one handshake never do.
func TestAuthFailureSignalForCodesAndRetries(t *testing.T) {
	srv, h, e := setupEnroll(t)
	fl := &failLog{}
	srv.cfg.OnAuthFailure = fl.add // before any login: no handshake runs yet

	// Three wrong codes in one connection: none + two publickey queries.
	k1, k2 := newSigner(t), newSigner(t)
	_, err := ssh.Dial("tcp", srv.Addr().String(), &ssh.ClientConfig{User: "zzzzzz", Auth: []ssh.AuthMethod{ssh.PublicKeys(k1, k2)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: ssh.FixedHostKey(srv.HostKey()), Timeout: 3 * time.Second})
	if err == nil {
		t.Fatal("a wrong code logged in")
	}
	if got := waitN(fl, 1); got != 1 || fl.users[0] != "" {
		t.Fatalf("signals for wrong codes: %v %v (want one, without a retry key)", fl.ips, fl.users)
	}
	e.mu.Lock()
	lookups := e.logins
	e.mu.Unlock()
	if lookups != 3 {
		t.Fatalf("code lookups in one connection = %d, want 3 (each counts in the wrong-code limiter)", lookups)
	}

	// Two wrong keys for an existing device in one handshake: no retry key.
	_, err = ssh.Dial("tcp", srv.Addr().String(), &ssh.ClientConfig{User: "dev_test01", Auth: []ssh.AuthMethod{ssh.PublicKeys(k1, k2)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: ssh.FixedHostKey(srv.HostKey()), Timeout: 3 * time.Second})
	if err == nil {
		t.Fatal("wrong keys accepted")
	}
	if got := waitN(fl, 2); got != 2 || fl.users[1] != "" {
		t.Fatalf("two refusals in one handshake carried a retry key: %v", fl.users)
	}

	// One wrong key for an existing device (a stale watchdog): retry key = the device ID.
	if _, err := dial(t, srv, "dev_test01", k1); err == nil {
		t.Fatal("wrong key accepted")
	}
	if got := waitN(fl, 3); got != 3 || fl.users[2] != "dev_test01" {
		t.Fatalf("stale-key login: %v", fl.users)
	}
	// One wrong key for a device ID that does not exist: no retry key.
	if _, err := dial(t, srv, "dev_gone0001", k1); err == nil {
		t.Fatal("unknown device accepted")
	}
	if got := waitN(fl, 4); got != 4 || fl.users[3] != "" {
		t.Fatalf("unknown device carried a retry key: %v", fl.users)
	}
	_ = h
}

func refusedCount(kind string) float64 {
	return metrics.Default.Value("remotehound_tunnel_refused_total", "kind", kind)
}

// Detection only: refused global requests and channels answer exactly as
// before, and each is counted under a fixed kind label.
func TestRefusedRequestsAndChannelsAreCounted(t *testing.T) {
	srv, signer, _ := setup(t)
	c, err := dial(t, srv, "dev_test01", signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	global := refusedCount("global_request")
	ok, _, err := c.SendRequest("streamlocal-forward@openssh.com", true, ssh.Marshal(struct{ Path string }{"/tmp/x.sock"}))
	if err != nil || ok {
		t.Fatalf("streamlocal-forward: ok=%v err=%v, want a false reply", ok, err)
	}
	if got := refusedCount("global_request"); got < global+1 {
		t.Fatalf("global_request refusals = %v, want at least %v", got, global+1)
	}

	forward := refusedCount("forward")
	ok, _, err = c.SendRequest("tcpip-forward", true, []byte{0xff, 0x00, 0x01})
	if err != nil || ok {
		t.Fatalf("garbage tcpip-forward: ok=%v err=%v, want a false reply", ok, err)
	}
	if got := refusedCount("forward"); got < forward+1 {
		t.Fatalf("forward refusals = %v, want at least %v", got, forward+1)
	}

	channel := refusedCount("channel")
	if _, err := c.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Fatal("local forward (direct-tcpip) accepted")
	}
	if got := refusedCount("channel"); got < channel+1 {
		t.Fatalf("channel refusals = %v, want at least %v", got, channel+1)
	}

	request := refusedCount("request")
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := sess.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"})); err != nil || ok {
		t.Fatalf("subsystem: ok=%v err=%v, want a false reply", ok, err)
	}
	if got := refusedCount("request"); got < request+1 {
		t.Fatalf("request refusals = %v, want at least %v", got, request+1)
	}
}

func TestRefusedLogIsRateLimitedPerKey(t *testing.T) {
	var r refusedLog
	now := time.Now()
	if ok, _ := r.allow("dev_a\x00channel", now); !ok {
		t.Fatal("first refusal not logged")
	}
	for i := 0; i < 3; i++ {
		if ok, _ := r.allow("dev_a\x00channel", now.Add(time.Second)); ok {
			t.Fatal("repeat inside the window logged")
		}
	}
	if ok, _ := r.allow("dev_b\x00channel", now); !ok {
		t.Fatal("another device held back by the first")
	}
	ok, held := r.allow("dev_a\x00channel", now.Add(refusedLogEvery))
	if !ok || held != 3 {
		t.Fatalf("after the window: ok=%v held=%d, want true 3", ok, held)
	}
	for i := 0; i < refusedLogMax+10; i++ {
		r.allow(strconv.Itoa(i), now)
	}
	if r.Len() > refusedLogMax {
		t.Fatalf("refused log holds %d keys, cap %d", r.Len(), refusedLogMax)
	}
}

func TestRoutineRefusalsAreCountedApart(t *testing.T) {
	for _, c := range []struct {
		kind, typ string
		want      bool
	}{{refusedRequest, "pty-req", true}, {refusedRequest, "env", true}, {refusedGlobal, "no-more-sessions@openssh.com", true},
		{refusedRequest, "subsystem", false}, {refusedGlobal, "env", false}, {refusedChannel, "pty-req", false}} {
		if got := routineRefusal(c.kind, c.typ); got != c.want {
			t.Errorf("routineRefusal(%q, %q) = %v, want %v", c.kind, c.typ, got, c.want)
		}
	}
}
