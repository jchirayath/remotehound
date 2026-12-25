package tunnel

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// fakeJump decides terminal access for tests.
type fakeJump struct {
	mu      sync.Mutex
	keys    map[string]string // user ID -> authorized key line
	live    string            // JumpLive's answer
	targets map[string]string // "host:port" -> service key on dev_test01
	opened  []string          // session IDs
	closed  map[string][2]int64
	refuse  bool // AdmitJump says no
	ca      ssh.PublicKey
	serials map[uint64]string // live jump certificate serial -> user ID
}

func (j *fakeJump) JumpCA() ssh.PublicKey { j.mu.Lock(); defer j.mu.Unlock(); return j.ca }

func (j *fakeJump) JumpCert(userID string, serial uint64, _ ssh.PublicKey) (string, bool, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.serials[serial] != userID {
		return "", false, false
	}
	return "crt_1", j.live == "", true
}

func (j *fakeJump) JumpKey(userID string, key ssh.PublicKey) (string, bool, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	line, ok := j.keys[userID]
	if !ok {
		return "", false, false
	}
	pk, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(line))
	if string(pk.Marshal()) != string(key.Marshal()) {
		return "", false, false
	}
	return "ssk_1", j.live == "", true
}

func (j *fakeJump) AdmitJump(string, string) bool { j.mu.Lock(); defer j.mu.Unlock(); return !j.refuse }

func (j *fakeJump) JumpLive(string, string) string { j.mu.Lock(); defer j.mu.Unlock(); return j.live }

func (j *fakeJump) JumpTarget(_ context.Context, _ string, host string, port int) (string, string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if k, ok := j.targets[host+":"+itoa(port)]; ok {
		return "dev_test01", k, nil
	}
	return "", "", errors.New("no such service")
}

func (j *fakeJump) JumpOpened(id, _, _, _, _ string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.opened = append(j.opened, id)
	return true
}

func (j *fakeJump) JumpClosed(id string, in, out int64) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.closed[id] = [2]int64{in, out}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

func personKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	sp, _ := ssh.NewPublicKey(pub)
	return signer, string(ssh.MarshalAuthorizedKey(sp))
}

// liveDevice connects dev_test01 with an ssh service that answers with a
// banner and then echoes lines.
func liveDevice(t *testing.T, srv *Server, signer ssh.Signer) *ssh.Client {
	t.Helper()
	c, err := dial(t, srv, "dev_test01", signer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	sess, _ := c.NewSession()
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Start("agent v1 os=linux ver=1 host=box services=ssh:22"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close() })
	line := make([]byte, 64)
	stdout.Read(line) //nolint:errcheck // control line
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
			go func() {
				defer conn.Close()
				io.WriteString(conn, "SSH-2.0-FakeDevice\r\n") //nolint:errcheck
				io.Copy(conn, conn)                            //nolint:errcheck // echo
			}()
		}
	}()
	for !srv.Online("dev_test01") || len(srv.Forwarded("dev_test01")) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	return c
}

func jumpSetup(t *testing.T) (*Server, ssh.Signer, *fakeJump, ssh.Signer) {
	t.Helper()
	srv, devSigner, _ := setup(t)
	person, line := personKey(t)
	j := &fakeJump{keys: map[string]string{"usr_admin01": line}, targets: map[string]string{"dev_test01.rh:22": "ssh"}, closed: map[string][2]int64{}}
	srv.SetJump(j)
	srv.jumpMu.Lock()
	srv.jumpTick = 50 * time.Millisecond
	srv.jumpMu.Unlock()
	liveDevice(t, srv, devSigner)
	return srv, devSigner, j, person
}

func TestJumpCarriesToAnApprovedServiceAndEndCloses(t *testing.T) {
	srv, _, j, person := jumpSetup(t)
	c, err := dial(t, srv, "usr_admin01+jump", person)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, err := c.Dial("tcp", "dev_test01.rh:22")
	if err != nil {
		t.Fatalf("jump to an approved service refused: %v", err)
	}
	r := bufio.NewReader(conn)
	banner, _ := r.ReadString('\n')
	if !strings.HasPrefix(banner, "SSH-2.0-FakeDevice") {
		t.Fatalf("banner %q", banner)
	}
	io.WriteString(conn, "ping\n") //nolint:errcheck
	if echo, _ := r.ReadString('\n'); echo != "ping\n" {
		t.Fatalf("echo %q", echo)
	}
	j.mu.Lock()
	sid := j.opened[0]
	j.mu.Unlock()
	if !srv.TerminateSession(sid) {
		t.Fatal("End in the console did not find the terminal session")
	}
	conn.SetReadDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	if _, err := io.ReadAll(r); err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("connection not closed by End: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		j.mu.Lock()
		b, ok := j.closed[sid]
		j.mu.Unlock()
		if ok {
			if b[0] == 0 || b[1] == 0 {
				t.Fatalf("bytes not counted: %v", b)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("session not closed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Denied paths: everything but direct-tcpip to an allowed target is refused,
// and a device key never signs in as a person.
func TestJumpDeniedPaths(t *testing.T) {
	srv, devSigner, j, person := jumpSetup(t)

	if _, err := dial(t, srv, "usr_admin01+jump", devSigner); err == nil {
		t.Fatal("a device key signed in as a person")
	}
	other, _ := personKey(t)
	if _, err := dial(t, srv, "usr_admin01+jump", other); err == nil {
		t.Fatal("a key that is not the person's signed in")
	}
	if _, err := dial(t, srv, "usr_other01+jump", person); err == nil {
		t.Fatal("one person's key signed in as another")
	}
	if _, err := dial(t, srv, "dev_test01+jump", devSigner); err == nil {
		t.Fatal("a device ID signed in to the jump login")
	}

	c, err := dial(t, srv, "usr_admin01+jump", person)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.NewSession(); err == nil {
		t.Fatal("session channel (shell/exec) accepted on a jump login")
	}
	if _, err := c.Listen("tcp", "localhost:22"); err == nil {
		t.Fatal("remote forward accepted on a jump login")
	}
	for _, target := range []string{"dev_test01.rh:3389", "127.0.0.1:22", "localhost:8080", "dev_test01:22", "svc_nope.rh:10000"} {
		if conn, err := c.Dial("tcp", target); err == nil {
			conn.Close()
			t.Fatalf("jump to %s accepted", target)
		}
	}
	j.mu.Lock()
	n := len(j.opened)
	j.mu.Unlock()
	if n != 0 {
		t.Fatalf("refused targets recorded %d sessions", n)
	}

	// A device's own login still refuses every direct-tcpip (THREAT_MODEL I1).
	dc, err := dial(t, srv, "dev_test01", devSigner)
	if err != nil {
		t.Fatal(err)
	}
	defer dc.Close()
	if conn, err := dc.Dial("tcp", "dev_test01.rh:22"); err == nil {
		conn.Close()
		t.Fatal("a device login reached a service through direct-tcpip")
	}
}

func TestJumpRefusedWithoutTheFeature(t *testing.T) {
	srv, _, _ := setup(t)
	person, _ := personKey(t)
	if _, err := dial(t, srv, "usr_admin01+jump", person); err == nil {
		t.Fatal("jump login accepted with terminal access unset")
	}
}

func TestJumpEndsWhenNoLongerLiveAndOnEndJump(t *testing.T) {
	srv, _, j, person := jumpSetup(t)
	c, err := dial(t, srv, "usr_admin01+jump", person)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := c.Dial("tcp", "dev_test01.rh:22")
	if err != nil {
		t.Fatal(err)
	}
	j.mu.Lock()
	j.live = "window_closed"
	j.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("jump login outlived its window")
	}
	conn.Close()

	j.mu.Lock()
	j.live = ""
	j.mu.Unlock()
	var clients []*ssh.Client
	for range maxJumpLogins {
		c, err := dial(t, srv, "usr_admin01+jump", person)
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
	}
	extra, err := dial(t, srv, "usr_admin01+jump", person)
	if err == nil {
		go func() { done <- extra.Wait() }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("more than %d jump logins for one person", maxJumpLogins)
		}
	}
	if n := srv.EndJump("usr_admin01", "closed"); n != maxJumpLogins {
		t.Fatalf("EndJump closed %d logins", n)
	}
	for _, c := range clients {
		go func() { done <- c.Wait() }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("EndJump left a login open")
		}
	}
}

func TestPersonKeyAllowed(t *testing.T) {
	ed, _ := personKey(t)
	if !PersonKeyAllowed(ed.PublicKey()) {
		t.Fatal("ed25519 refused")
	}
	for _, c := range []struct {
		bits int
		ok   bool
	}{{2048, false}, {3072, true}} {
		k, err := rsa.GenerateKey(rand.Reader, c.bits)
		if err != nil {
			t.Fatal(err)
		}
		pk, _ := ssh.NewPublicKey(&k.PublicKey)
		if PersonKeyAllowed(pk) != c.ok {
			t.Fatalf("RSA %d: allowed=%v", c.bits, !c.ok)
		}
	}
}

// The jump login's own gate (AdmitJump: approved, not at risk) refuses at
// dial time, after JumpTarget said yes, and nothing is recorded.
func TestJumpGateRefusesAtDialTime(t *testing.T) {
	srv, _, j, person := jumpSetup(t)
	j.mu.Lock()
	j.refuse = true
	j.mu.Unlock()
	c, err := dial(t, srv, "usr_admin01+jump", person)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if conn, err := c.Dial("tcp", "dev_test01.rh:22"); err == nil {
		conn.Close()
		t.Fatal("jump carried past a refusing gate")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.opened) != 0 {
		t.Fatalf("sessions recorded: %v", j.opened)
	}
}

// Too many refused connections close the login.
func TestJumpClosesAfterTooManyRefusals(t *testing.T) {
	srv, _, _, person := jumpSetup(t)
	c, err := dial(t, srv, "usr_admin01+jump", person)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for range maxJumpRefusals {
		if conn, err := c.Dial("tcp", "nope.rh:1"); err == nil {
			conn.Close()
		}
	}
	done := make(chan struct{})
	go func() { c.Wait(); close(done) }() //nolint:errcheck
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("login stayed open after many refusals")
	}
}

// jumpCert signs signer's key with ca as a jump certificate for login, and
// returns a signer that presents it.
func jumpCert(t *testing.T, ca ssh.Signer, signer ssh.Signer, mod func(*ssh.Certificate)) (ssh.Signer, uint64) {
	t.Helper()
	now := time.Now()
	cert := &ssh.Certificate{Key: signer.PublicKey(), Serial: uint64(now.UnixNano()), CertType: ssh.UserCert, KeyId: "rh:usr_admin01:crt_1",
		ValidPrincipals: []string{"usr_admin01+jump"}, ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(now.Add(time.Hour).Unix())}
	if mod != nil {
		mod(cert)
	}
	if len(cert.ValidPrincipals) == 0 {
		signRaw(t, cert, ca)
	} else if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	cs, err := ssh.NewCertSigner(cert, signer)
	if err != nil {
		t.Fatal(err)
	}
	return cs, cert.Serial
}

// signRaw signs cert the way x/crypto's SignCert does, without its refusal of
// an empty principal list (x/crypto 0.60+): other CAs, ssh-keygen among them,
// still mint such certificates, so the server must keep refusing them itself.
func signRaw(t *testing.T, cert *ssh.Certificate, ca ssh.Signer) {
	t.Helper()
	cert.Nonce = make([]byte, 32)
	if _, err := rand.Read(cert.Nonce); err != nil {
		t.Fatal(err)
	}
	cert.SignatureKey = ca.PublicKey()
	cert.Signature = nil
	out := cert.Marshal()
	sig, err := ca.Sign(rand.Reader, out[:len(out)-4]) // drop the empty signature's length
	if err != nil {
		t.Fatal(err)
	}
	cert.Signature = sig
}

// ADR-0021 5c: a jump certificate signs in like a listed key; every other
// certificate is refused (a device key inside one is the device layer's
// IsDeviceKey check, tested in internal/integration).
func TestJumpCertificateDeniedPaths(t *testing.T) {
	srv, _, j, _ := jumpSetup(t)
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caPriv)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherCA, _ := ssh.NewSignerFromKey(otherPriv)
	fresh, _ := personKey(t)

	// No CA yet: no certificate signs in.
	good, serial := jumpCert(t, ca, fresh, nil)
	j.mu.Lock()
	j.serials = map[uint64]string{serial: "usr_admin01"}
	j.mu.Unlock()
	if _, err := dial(t, srv, "usr_admin01+jump", good); err == nil {
		t.Fatal("a certificate signed in before any jump CA existed")
	}
	j.mu.Lock()
	j.ca = ca.PublicKey()
	j.mu.Unlock()
	c, err := dial(t, srv, "usr_admin01+jump", good)
	if err != nil {
		t.Fatalf("a held jump certificate: %v", err)
	}
	if _, err := c.NewSession(); err == nil {
		t.Fatal("session channel accepted on a certificate jump login")
	}
	if conn, err := c.Dial("tcp", "dev_test01.rh:22"); err != nil {
		t.Fatalf("jump with a certificate: %v", err)
	} else {
		conn.Close()
	}
	c.Close()

	hold := func(s uint64) {
		j.mu.Lock()
		j.serials[s] = "usr_admin01"
		j.mu.Unlock()
	}
	for name, signer := range map[string]func() ssh.Signer{
		"another CA": func() ssh.Signer { s, n := jumpCert(t, otherCA, fresh, nil); hold(n); return s },
		"another login": func() ssh.Signer {
			s, n := jumpCert(t, ca, fresh, func(c *ssh.Certificate) { c.ValidPrincipals = []string{"usr_other01+jump"} })
			hold(n)
			return s
		},
		"no principal (valid for any)": func() ssh.Signer {
			s, n := jumpCert(t, ca, fresh, func(c *ssh.Certificate) { c.ValidPrincipals = nil })
			hold(n)
			return s
		},
		"expired": func() ssh.Signer {
			s, n := jumpCert(t, ca, fresh, func(c *ssh.Certificate) { c.ValidBefore = uint64(time.Now().Add(-time.Second).Unix()) })
			hold(n)
			return s
		},
		"a host certificate": func() ssh.Signer {
			s, n := jumpCert(t, ca, fresh, func(c *ssh.Certificate) { c.CertType = ssh.HostCert })
			hold(n)
			return s
		},
		"a critical option": func() ssh.Signer {
			s, n := jumpCert(t, ca, fresh, func(c *ssh.Certificate) { c.CriticalOptions = map[string]string{"force-command": "/bin/sh"} })
			hold(n)
			return s
		},
		"a serial not held (revoked)": func() ssh.Signer { s, _ := jumpCert(t, ca, fresh, nil); return s },
		"two principals": func() ssh.Signer {
			s, n := jumpCert(t, ca, fresh, func(c *ssh.Certificate) { c.ValidPrincipals = []string{"usr_admin01+jump", "usr_other01+jump"} })
			hold(n)
			return s
		},
		// A certificate inside a certificate is not tested here: x/crypto
		// cannot marshal one (it panics), and its parser refuses one on the
		// wire; authJumpCert refuses it as well.
	} {
		if c, err := dial(t, srv, "usr_admin01+jump", signer()); err == nil {
			c.Close()
			t.Errorf("%s: signed in", name)
		}
	}
	// A device's own login with a jump certificate is still a device login
	// attempt, and refused.
	if c, err := dial(t, srv, "dev_test01", good); err == nil {
		c.Close()
		t.Fatal("a jump certificate signed in as a device")
	}
	// Outside the window: refused, as a key is.
	j.mu.Lock()
	j.live = "window_closed"
	j.mu.Unlock()
	if c, err := dial(t, srv, "usr_admin01+jump", good); err == nil {
		c.Close()
		t.Fatal("a certificate signed in with the window closed")
	}
}

// An RSA person key under 3072 bits never signs in, even when it is the
// person's listed key; 3072 does.
func TestJumpRefusesSmallRSAKeys(t *testing.T) {
	srv, _, j, _ := jumpSetup(t)
	for _, c := range []struct {
		bits int
		ok   bool
	}{{2048, false}, {3072, true}} {
		k, err := rsa.GenerateKey(rand.Reader, c.bits)
		if err != nil {
			t.Fatal(err)
		}
		signer, _ := ssh.NewSignerFromKey(k)
		j.mu.Lock()
		j.keys["usr_admin01"] = string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
		j.mu.Unlock()
		cl, err := dial(t, srv, "usr_admin01+jump", signer)
		if err == nil {
			cl.Close()
		}
		if (err == nil) != c.ok {
			t.Errorf("RSA %d: signed in = %v, want %v (%v)", c.bits, err == nil, c.ok, err)
		}
	}
}

// A certificate whose key is itself a certificate is refused. x/crypto
// cannot sign one (it panics), so the check is driven directly, with the
// jump CA set and the serial held: only the nesting is wrong.
func TestJumpCertificateOnACertificateIsRefused(t *testing.T) {
	srv, _, j, _ := jumpSetup(t)
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caPriv)
	fresh, _ := personKey(t)
	inner, serial := jumpCert(t, ca, fresh, nil)
	j.mu.Lock()
	j.ca = ca.PublicKey()
	j.serials = map[uint64]string{serial: "usr_admin01"}
	j.mu.Unlock()
	innerCert := inner.PublicKey().(*ssh.Certificate)
	now := time.Now()
	outer := &ssh.Certificate{Key: innerCert, Serial: serial, CertType: ssh.UserCert, KeyId: "rh:usr_admin01:crt_1",
		ValidPrincipals: []string{"usr_admin01+jump"}, ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(now.Add(time.Hour).Unix()),
		SignatureKey: ca.PublicKey()}
	meta := fakeMeta{user: "usr_admin01+jump", addr: "127.0.0.1:50000"}
	if perms, err := srv.authJumpCert(meta, j, "usr_admin01", outer); err == nil || perms != nil {
		t.Fatalf("a certificate on a certificate signed in: %+v", perms)
	}
	// The inner certificate on its own is the control: it is accepted.
	if _, err := srv.authJumpCert(meta, j, "usr_admin01", innerCert); err != nil {
		t.Fatalf("the inner certificate on its own: %v", err)
	}
}

// direct-tcpip with port 0, a port over 65535 or a payload that does not
// parse is refused as malformed before any target lookup; the login stays
// usable.
func TestJumpRefusesMalformedTargets(t *testing.T) {
	srv, _, j, person := jumpSetup(t)
	j.mu.Lock() // the fake would approve these, so only the payload check refuses them
	j.targets["dev_test01.rh:0"] = "ssh"
	j.targets["dev_test01.rh:70000"] = "ssh"
	j.mu.Unlock()
	c, err := dial(t, srv, "usr_admin01+jump", person)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	payload := func(port uint32) []byte {
		return ssh.Marshal(directTCPPayload{Host: "dev_test01.rh", Port: port, OriginAddr: "127.0.0.1", OriginPort: 5000})
	}
	for name, extra := range map[string][]byte{
		"port 0":     payload(0),
		"port 70000": payload(70000),
		"garbage":    []byte("not an ssh payload"),
		"empty":      nil,
		"truncated":  payload(22)[:10],
		"host only":  ssh.Marshal(struct{ Host string }{"dev_test01.rh"}),
	} {
		ch, _, err := c.OpenChannel("direct-tcpip", extra)
		if err == nil {
			ch.Close()
			t.Errorf("%s: channel opened", name)
			continue
		}
		var oe *ssh.OpenChannelError
		if !errors.As(err, &oe) || oe.Reason != ssh.ConnectionFailed || oe.Message != "malformed target" {
			t.Errorf("%s: %v", name, err)
		}
	}
	j.mu.Lock()
	n := len(j.opened)
	j.mu.Unlock()
	if n != 0 {
		t.Fatalf("malformed targets recorded %d sessions", n)
	}
	conn, err := c.Dial("tcp", "dev_test01.rh:22")
	if err != nil {
		t.Fatalf("the login is unusable after refusals: %v", err)
	}
	conn.Close()
}
