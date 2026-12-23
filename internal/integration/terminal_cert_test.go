// @feature:devices
package integration

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/model"
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

// certSigner turns a certificate line the server issued for signer's key
// into a signer that presents it.
func certSigner(t *testing.T, signer ssh.Signer, line string) ssh.Signer {
	t.Helper()
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatalf("certificate %q: %v", line, err)
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok {
		t.Fatalf("not a certificate: %q", line)
	}
	cs, err := ssh.NewCertSigner(cert, signer)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

// ADR-0021 5c: while the window is open, an admin gets a certificate for a
// key made elsewhere (the browser, here a test key: only its public half is
// sent), always confirmed with a passkey; it signs in to the jump login like
// a listed key, until the window ends; closing the window revokes it.
func TestTerminalCertificateSignsInUntilRevoked(t *testing.T) {
	h := start(t)
	setPolicy(t, h, "off", 200)
	a := wt.New(wt.ES256)
	settledPasskey(t, h, a, "Ada's key")
	if st, b := setTerminal(t, h, true); st != 200 {
		t.Fatalf("turn on: %d %v", st, b)
	}
	me := myID(h)
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "box", "agent v2 os=linux ver=14")
	sshService(t, d)
	for len(h.app.Tunnel.Forwarded(d.id)) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	_, listed := newPersonKey(t)
	confirmed(t, h, a, "POST", "/api/v1/me/ssh-keys", map[string]any{"name": "Laptop", "public_key": listed}, "user.ssh_key_add", 201)

	browserKey, pubLine := newPersonKey(t)
	// Window closed: nothing to confirm, refused before the passkey prompt.
	if st, b := h.call("POST", "/api/v1/me/terminal/certificates", map[string]any{"public_key": pubLine}); st != 409 {
		t.Fatalf("with the window closed: %d %v", st, b)
	}
	confirmed(t, h, a, "POST", "/api/v1/me/terminal", map[string]any{"hours": 2}, "user.terminal_open", 200)
	// Always its own confirmation: the one that opened the window does not cover it.
	st, b := h.call("POST", "/api/v1/me/terminal/certificates", map[string]any{"public_key": pubLine})
	if _, _, act := stepUpChallenge(t, st, b); act != "user.ssh_cert_issue" {
		t.Fatalf("action %q (%d %v)", act, st, b)
	}
	v := confirmed(t, h, a, "POST", "/api/v1/me/terminal/certificates", map[string]any{"public_key": pubLine}, "user.ssh_cert_issue", 201)
	data := v["data"].(map[string]any)
	line, _ := data["certificate"].(string)
	if !strings.HasPrefix(line, "ssh-ed25519-cert-v01@openssh.com ") || data["serial"] == "" {
		t.Fatalf("issued: %v", data)
	}
	if certs := data["terminal"].(map[string]any)["certificates"].([]any); len(certs) != 1 {
		t.Fatalf("terminal view: %v", data["terminal"])
	}
	pk, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(line))
	cert := pk.(*ssh.Certificate)
	var until time.Time
	h.app.Store.View(func(st *model.State) { until = st.Users[me].TerminalUntil })
	if cert.ValidPrincipals[0] != me+"+jump" || len(cert.ValidPrincipals) != 1 || time.Unix(int64(cert.ValidBefore), 0).After(until) ||
		len(cert.Extensions) != 0 || cert.KeyId == "" {
		t.Fatalf("certificate: %+v", cert)
	}
	if ev := lastAudit(t, h, "user.ssh_cert_issue"); ev["outcome"] != "success" {
		t.Fatalf("audit: %v", ev)
	}

	cs := certSigner(t, browserKey, line)
	c, err := jumpDial(h, me, cs)
	if err != nil {
		t.Fatalf("jump login with the certificate: %v", err)
	}
	conn, err := c.Dial("tcp", d.id+".rh:22")
	if err != nil {
		t.Fatalf("jump to the device's ssh: %v", err)
	}
	if b, _ := bufio.NewReader(conn).ReadString('\n'); !strings.HasPrefix(b, "SSH-2.0-DeviceSSH") {
		t.Fatalf("banner %q", b)
	}
	// The bare key, without its certificate, is not a listed key.
	if c2, err := jumpDial(h, me, browserKey); err == nil {
		c2.Close()
		t.Fatal("the certificate's key signed in without the certificate")
	}
	// Another person cannot use it.
	boID := newUser(t, h, "bo@example.com", model.RoleAdmin)
	if c2, err := jumpDial(h, boID, cs); err == nil {
		c2.Close()
		t.Fatal("one person's certificate signed in as another")
	}

	// The device layer's checks at sign-in, with certificates signed by the
	// real jump CA: a live serial on another key, and a device's key whose
	// certificate was slipped into the list (never issued: refused at issue).
	forge := func(key ssh.PublicKey, serial uint64) *ssh.Certificate {
		var sealed string
		h.app.Store.View(func(st *model.State) { sealed = st.JumpCA.Sealed })
		pemKey, err := h.app.Secrets.Open(sealed, "jump-ca")
		if err != nil {
			t.Fatal(err)
		}
		caSigner, err := ssh.ParsePrivateKey([]byte(pemKey))
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		c := &ssh.Certificate{Key: key, Serial: serial, CertType: ssh.UserCert, KeyId: "forged", ValidPrincipals: []string{me + "+jump"},
			ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(now.Add(time.Hour).Unix())}
		if err := c.SignCert(rand.Reader, caSigner); err != nil {
			t.Fatal(err)
		}
		return c
	}
	otherKey, _ := newPersonKey(t)
	if s2, err := ssh.NewCertSigner(forge(otherKey.PublicKey(), cert.Serial), otherKey); err != nil {
		t.Fatal(err)
	} else if c2, err := jumpDial(h, me, s2); err == nil {
		c2.Close()
		t.Fatal("a live serial on another key signed in")
	}
	devCert := forge(d.signer.PublicKey(), 4242)
	if err := h.app.Store.Update(func(st *model.State) error {
		u := st.Users[me]
		u.SSHCerts = append(u.SSHCerts, model.UserSSHCert{ID: "crt_forged", Serial: "4242", Fingerprint: ssh.FingerprintSHA256(d.signer.PublicKey()),
			IssuedAt: time.Now(), ValidBefore: time.Now().Add(time.Hour), Window: u.TerminalOpenedAt})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if s2, err := ssh.NewCertSigner(devCert, d.signer); err != nil {
		t.Fatal(err)
	} else if c2, err := jumpDial(h, me, s2); err == nil {
		c2.Close()
		t.Fatal("a device's key signed in to a jump login with a certificate")
	}

	// Removing a listed key revokes certificates too.
	var keyID string
	h.app.Store.View(func(st *model.State) { keyID = st.Users[me].SSHKeys[0].ID })
	h.do("DELETE", "/api/v1/me/ssh-keys/"+keyID, nil, 200, nil)
	waitClosed(t, c, "removing a key")
	if c2, err := jumpDial(h, me, cs); err == nil {
		c2.Close()
		t.Fatal("a certificate signed in after a key was removed")
	}
	confirmed(t, h, a, "POST", "/api/v1/me/ssh-keys", map[string]any{"name": "Laptop", "public_key": listed}, "user.ssh_key_add", 201)

	// Opening the window again (while the certificate has not expired) ends
	// it too: it works only in the window it was issued in.
	confirmed(t, h, a, "POST", "/api/v1/me/terminal", map[string]any{"hours": 2}, "user.terminal_open", 200)
	if c2, err := jumpDial(h, me, cs); err == nil {
		c2.Close()
		t.Fatal("a certificate from the earlier window signed in")
	}
	// The login it opened gets no new connection (checked before every channel).
	if conn, err := c.Dial("tcp", d.id+".rh:22"); err == nil {
		conn.Close()
		t.Fatal("a login with an earlier window's certificate opened a connection")
	}
	c.Close()
	v = confirmed(t, h, a, "POST", "/api/v1/me/terminal/certificates", map[string]any{"public_key": pubLine}, "user.ssh_cert_issue", 201)
	cs = certSigner(t, browserKey, v["data"].(map[string]any)["certificate"].(string))
	c, err = jumpDial(h, me, cs)
	if err != nil {
		t.Fatalf("a certificate for the new window: %v", err)
	}

	// Close revokes it: the open login ends and it never signs in again,
	// even once the window is opened again.
	h.do("DELETE", "/api/v1/me/terminal", nil, 200, nil)
	waitClosed(t, c, "Close")
	confirmed(t, h, a, "POST", "/api/v1/me/terminal", map[string]any{"hours": 1}, "user.terminal_open", 200)
	if c2, err := jumpDial(h, me, cs); err == nil {
		c2.Close()
		t.Fatal("a revoked certificate signed in")
	}
}

// Denied paths: not an admin, not ed25519, a device's key, a certificate, the
// cap; and a passkey reset revokes certificates too.
func TestTerminalCertificateDeniedPaths(t *testing.T) {
	h := start(t)
	setPolicy(t, h, "off", 200)
	a := wt.New(wt.ES256)
	settledPasskey(t, h, a, "Ada's key")
	if st, b := setTerminal(t, h, true); st != 200 {
		t.Fatalf("turn on: %d %v", st, b)
	}
	_, pubLine := newPersonKey(t)
	for _, role := range []string{model.RoleOperator, model.RoleViewer} {
		u := h.as(newUser(t, h, role+"@example.com", role))
		if st, _ := u.call("POST", "/api/v1/me/terminal/certificates", map[string]any{"public_key": pubLine}); st != 403 {
			t.Fatalf("%s: %d", role, st)
		}
	}
	_, listed := newPersonKey(t)
	confirmed(t, h, a, "POST", "/api/v1/me/ssh-keys", map[string]any{"name": "Laptop", "public_key": listed}, "user.ssh_key_add", 201)
	confirmed(t, h, a, "POST", "/api/v1/me/terminal", map[string]any{"hours": 1}, "user.terminal_open", 200)

	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "box", "agent v2 os=linux ver=14")
	var devKey string
	h.app.Store.View(func(st *model.State) { devKey = st.Devices[d.id].PublicKey })
	_, rsaLine := newRSAKey(t)
	for name, key := range map[string]string{"rsa": rsaLine, "a device's key": devKey, "garbage": "ssh-ed25519 AAAA", "two lines": pubLine + "\n" + pubLine} {
		if st, b := h.call("POST", "/api/v1/me/terminal/certificates", map[string]any{"public_key": key}); st != 400 && st != 403 {
			t.Fatalf("%s: %d %v", name, st, b)
		} else if st == 403 && code(b) == "STEPUP_REQUIRED" && name != "a device's key" {
			t.Fatalf("%s: asked for a passkey before validating", name)
		}
	}
	// A device's key gets past the format check, so it is refused after the
	// passkey (the device layer's check).
	confirmed(t, h, a, "POST", "/api/v1/me/terminal/certificates", map[string]any{"public_key": devKey}, "user.ssh_cert_issue", 400)

	// Ten live certificates at most.
	for i := 0; i < model.MaxSSHCerts; i++ {
		_, line := newPersonKey(t)
		confirmed(t, h, a, "POST", "/api/v1/me/terminal/certificates", map[string]any{"public_key": line}, "user.ssh_cert_issue", 201)
	}
	_, extra := newPersonKey(t)
	confirmed(t, h, a, "POST", "/api/v1/me/terminal/certificates", map[string]any{"public_key": extra}, "user.ssh_cert_issue", 409)

	// A passkey reset (by another admin) revokes them all.
	boID := newUser(t, h, "bo@example.com", model.RoleAdmin)
	bo := h.as(boID)
	b := wt.New(wt.ES256)
	settledPasskey(t, bo, b, "Bo's key")
	_, boListed := newPersonKey(t)
	confirmed(t, bo, b, "POST", "/api/v1/me/ssh-keys", map[string]any{"name": "Laptop", "public_key": boListed}, "user.ssh_key_add", 201)
	confirmed(t, bo, b, "POST", "/api/v1/me/terminal", map[string]any{"hours": 1}, "user.terminal_open", 200)
	_, boCert := newPersonKey(t)
	confirmed(t, bo, b, "POST", "/api/v1/me/terminal/certificates", map[string]any{"public_key": boCert}, "user.ssh_cert_issue", 201)
	h.do("DELETE", "/api/v1/users/"+boID+"/passkeys", nil, 200, nil)
	var n int
	h.app.Store.View(func(st *model.State) { n = len(st.Users[boID].SSHCerts) })
	if n != 0 {
		t.Fatalf("after a passkey reset: %d certificates", n)
	}
}

// newRSAKey: an RSA key of 3072 bits, allowed as a listed key but not for a
// certificate (the page makes ed25519).
func newRSAKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := ssh.NewSignerFromKey(k)
	return s, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}
