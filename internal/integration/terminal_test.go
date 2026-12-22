// @feature:devices
package integration

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/model"
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

func newPersonKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	sp, _ := ssh.NewPublicKey(pub)
	return s, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " ada@laptop"
}

func setTerminal(t *testing.T, h *harness, on bool) (int, map[string]any) {
	t.Helper()
	var cur struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &cur)
	return h.call("PATCH", "/api/v1/settings", map[string]any{"terminal_access": on}, "If-Match", cur.Data.ETag)
}

// confirmed runs a call that is always confirmed with a passkey: unless a
// confirmation in the last 5 minutes covers it, the first try answers with a
// challenge for action, and the second (after it) succeeds.
func confirmed(t *testing.T, h *harness, a *wt.Authenticator, method, path string, body any, action string, want int, hdr ...string) map[string]any {
	t.Helper()
	st, b := h.call(method, path, body, hdr...)
	if st == 403 && code(b) == "STEPUP_REQUIRED" {
		chID, ch, got := stepUpChallenge(t, st, b)
		if got != action {
			t.Fatalf("challenge for %q, want %q", got, action)
		}
		confirm(t, h, a, chID, ch)
		st, b = h.call(method, path, body, hdr...)
	}
	if st != want {
		t.Fatalf("%s %s after confirming: %d %v", method, path, st, b)
	}
	return b
}

func jumpDial(h *harness, userID string, s ssh.Signer) (*ssh.Client, error) {
	return sshDial(h, userID+"+jump", s)
}

// waitClosed fails unless c's connection ends within 3 s.
func waitClosed(t *testing.T, c *ssh.Client, what string) {
	t.Helper()
	done := make(chan struct{})
	go func() { c.Wait(); close(done) }() //nolint:errcheck
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("%s: the jump login stayed open", what)
	}
}

// sshService serves the device's own ssh service (remote port 22): a banner,
// then an echo.
func sshService(t *testing.T, d *taskDevice) {
	t.Helper()
	ln, err := d.client.Listen("tcp", "localhost:22")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, "SSH-2.0-DeviceSSH\r\n") //nolint:errcheck
				io.Copy(c, c)                              //nolint:errcheck
			}()
		}
	}()
}

// ADR-0020 §4: an admin adds a key and opens terminal access (both confirmed
// with a passkey), reaches a device's SSH from their own client through the
// jump login as one session of theirs, and Close ends it at once.
func TestTerminalAccessReachesADeviceFromYourOwnClient(t *testing.T) {
	h := start(t)
	setPolicy(t, h, "off", 200)
	signer, line := newPersonKey(t)
	if st, b := h.call("POST", "/api/v1/me/ssh-keys", map[string]any{"name": "Laptop", "public_key": line}); st != 409 || code(b) != "TERMINAL_OFF" {
		t.Fatalf("with the setting off: %d %v", st, b)
	}
	a := wt.New(wt.ES256)
	settledPasskey(t, h, a, "Ada's key")
	if st, b := setTerminal(t, h, true); st == 403 {
		chID, ch, _ := stepUpChallenge(t, st, b)
		confirm(t, h, a, chID, ch)
		if st, b := setTerminal(t, h, true); st != 200 {
			t.Fatalf("turn on: %d %v", st, b)
		}
	} else if st != 200 {
		t.Fatalf("turn on: %d %v", st, b)
	}
	me := myID(h)

	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "box", "agent v2 os=linux ver=14")
	sshService(t, d)
	for len(h.app.Tunnel.Forwarded(d.id)) == 0 {
		time.Sleep(10 * time.Millisecond)
	}

	// Always confirmed, even with the policy off.
	st, b := h.call("POST", "/api/v1/me/ssh-keys", map[string]any{"name": "Laptop", "public_key": line})
	if _, _, act := stepUpChallenge(t, st, b); act != "user.ssh_key_add" {
		t.Fatalf("action %q", act)
	}
	confirmed(t, h, a, "POST", "/api/v1/me/ssh-keys", map[string]any{"name": "Laptop", "public_key": line}, "user.ssh_key_add", 201)
	// Window closed: the key alone does not sign in.
	if c, err := jumpDial(h, me, signer); err == nil {
		c.Close()
		t.Fatal("signed in with the window closed")
	}
	v := confirmed(t, h, a, "POST", "/api/v1/me/terminal", map[string]any{"hours": 2}, "user.terminal_open", 200)
	data := v["data"].(map[string]any)
	if data["open"] != true || data["login"] != me+"+jump" || len(data["keys"].([]any)) != 1 {
		t.Fatalf("terminal view: %v", data)
	}
	if k := data["keys"].([]any)[0].(map[string]any); k["type"] != "ssh-ed25519" || k["public_key"] != nil {
		t.Fatalf("key view: %v", k)
	}

	c, err := jumpDial(h, me, signer)
	if err != nil {
		t.Fatalf("jump login: %v", err)
	}
	defer c.Close()
	conn, err := c.Dial("tcp", d.id+".rh:22")
	if err != nil {
		t.Fatalf("jump to the device's ssh: %v", err)
	}
	r := bufio.NewReader(conn)
	if b, _ := r.ReadString('\n'); !strings.HasPrefix(b, "SSH-2.0-DeviceSSH") {
		t.Fatalf("banner %q", b)
	}
	var sess *model.Session
	h.app.Store.View(func(st *model.State) {
		for _, s := range st.Sessions {
			if s.Via == model.ViaTerminal {
				cp := *s
				sess = &cp
			}
		}
	})
	if sess == nil || sess.UserID != me || sess.DeviceID != d.id || sess.Service != "ssh" {
		t.Fatalf("session: %+v", sess)
	}
	if ev := lastAudit(t, h, "session.open"); ev["outcome"] != "success" {
		t.Fatalf("audit: %v", ev)
	}

	h.do("DELETE", "/api/v1/me/terminal", nil, 200, nil)
	waitClosed(t, c, "Close")
	if c, err := jumpDial(h, me, signer); err == nil {
		c.Close()
		t.Fatal("signed in after Close")
	}
	if ev := lastAudit(t, h, "user.terminal_close"); ev == nil {
		t.Fatal("close not audited")
	}
}

// Denied paths: operators and viewers cannot use it at all, a key must be
// ed25519 or RSA 3072+, the window needs a key and a passkey a day old, and a
// demotion or sign out ends what is open.
func TestTerminalAccessDeniedPaths(t *testing.T) {
	h := start(t)
	setPolicy(t, h, "off", 200)
	a := wt.New(wt.ES256)
	settledPasskey(t, h, a, "Ada's key")
	if st, b := setTerminal(t, h, true); st == 403 {
		chID, ch, _ := stepUpChallenge(t, st, b)
		confirm(t, h, a, chID, ch)
		setTerminal(t, h, true)
	}
	_, line := newPersonKey(t)

	for _, role := range []string{model.RoleOperator, model.RoleViewer} {
		u := h.as(newUser(t, h, role+"@example.com", role))
		var v struct{ Data struct{ Allowed bool } }
		u.do("GET", "/api/v1/me/terminal", nil, 200, &v)
		if v.Data.Allowed {
			t.Fatalf("%s: allowed", role)
		}
		if st, b := u.call("POST", "/api/v1/me/ssh-keys", map[string]any{"name": "k", "public_key": line}); st != 403 {
			t.Fatalf("%s add key: %d %v", role, st, b)
		}
		if st, b := u.call("POST", "/api/v1/me/terminal", map[string]any{"hours": 1}); st != 403 {
			t.Fatalf("%s open: %d %v", role, st, b)
		}
	}

	if st, b := h.call("POST", "/api/v1/me/terminal", map[string]any{"hours": 1}); st != 409 || code(b) != "NO_SSH_KEY" {
		t.Fatalf("open without a key: %d %v", st, b)
	}
	if st, b := h.call("POST", "/api/v1/me/terminal", map[string]any{"hours": 13}); st != 400 {
		t.Fatalf("13 hours: %d %v", st, b)
	}
	weak, _ := rsa.GenerateKey(rand.Reader, 2048)
	wp, _ := ssh.NewPublicKey(&weak.PublicKey)
	for name, bad := range map[string]string{
		"garbage":  "not a key",
		"two keys": line + "\n" + line,
		"rsa 2048": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(wp))),
	} {
		if st, b := h.call("POST", "/api/v1/me/ssh-keys", map[string]any{"name": "k", "public_key": bad}); st != 400 {
			t.Fatalf("%s: %d %v", name, st, b)
		}
	}

	// A second admin whose passkey is new cannot open the window.
	adminID := newUser(t, h, "bo@example.com", model.RoleAdmin)
	bo := h.as(adminID)
	b := wt.New(wt.ES256)
	registerPasskey(t, bo, b, "Bo's key")
	boSigner, boLine := newPersonKey(t)
	if st, body := bo.call("POST", "/api/v1/me/ssh-keys", map[string]any{"name": "Laptop", "public_key": boLine}); st != 403 || code(body) != "PASSKEY_TOO_NEW" {
		t.Fatalf("new passkey, add key: %d %v", st, body)
	}
	if st, body := bo.call("POST", "/api/v1/me/terminal", map[string]any{"hours": 1}); st != 409 || code(body) != "NO_SSH_KEY" {
		t.Fatalf("open without a key: %d %v", st, body)
	}
	// Settled: adds and opens. Then a demotion ends the login and closes the window.
	if err := h.app.Store.Update(func(st *model.State) error {
		for _, p := range st.Passkeys {
			if p.UserID == adminID {
				p.CreatedAt = time.Now().Add(-25 * time.Hour)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	confirmed(t, bo, b, "POST", "/api/v1/me/ssh-keys", map[string]any{"name": "Laptop", "public_key": boLine}, "user.ssh_key_add", 201)
	// That confirmation was used up: another key asks again.
	_, other := newPersonKey(t)
	if st, body := bo.call("POST", "/api/v1/me/ssh-keys", map[string]any{"name": "Other", "public_key": other}); st != 403 || code(body) != "STEPUP_REQUIRED" {
		t.Fatalf("second key on the same confirmation: %d %v", st, body)
	}
	confirmed(t, bo, b, "POST", "/api/v1/me/terminal", map[string]any{"hours": 1}, "user.terminal_open", 200)
	c, err := jumpDial(h, adminID, boSigner)
	if err != nil {
		t.Fatalf("jump login: %v", err)
	}
	defer c.Close()
	for _, target := range []string{"127.0.0.1:2222", "localhost:8080", "dev_nope00.rh:22"} {
		if conn, err := c.Dial("tcp", target); err == nil {
			conn.Close()
			t.Fatalf("jump to %s accepted", target)
		}
	}
	if s, err := c.NewSession(); err == nil {
		s.Close()
		t.Fatal("shell channel accepted")
	}
	var u struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/users/"+adminID, nil, 200, &u)
	confirmed(t, h, a, "PATCH", "/api/v1/users/"+adminID, map[string]any{"role": model.RoleOperator}, "user.role", 200, "If-Match", u.Data.ETag)
	waitClosed(t, c, "demotion")
	var open bool
	h.app.Store.View(func(st *model.State) { open = st.Users[adminID].TerminalOpen(time.Now()) })
	if open {
		t.Fatal("window still open after the demotion")
	}

	// Turning the setting off ends every open login.
	me := myID(h)
	mySigner, myLine := newPersonKey(t)
	confirmed(t, h, a, "POST", "/api/v1/me/ssh-keys", map[string]any{"name": "Laptop", "public_key": myLine}, "user.ssh_key_add", 201)
	confirmed(t, h, a, "POST", "/api/v1/me/terminal", map[string]any{"hours": 1}, "user.terminal_open", 200)
	mine, err := jumpDial(h, me, mySigner)
	if err != nil {
		t.Fatal(err)
	}
	defer mine.Close()
	if st, body := setTerminal(t, h, false); st != 200 {
		t.Fatalf("off: %d %v", st, body)
	}
	waitClosed(t, mine, "setting off")
	h.app.Store.View(func(st *model.State) { open = st.Users[me].TerminalOpen(time.Now()) })
	if open {
		t.Fatal("window still open after terminal access was turned off")
	}
}

// Targets and revocation through the real checks: a waiting added service
// and a device at risk are refused, a device's key cannot be added as a
// person's, opening needs its own confirmation even right after another, and
// removing the key or signing out ends a live login.
func TestTerminalAccessTargetsAndRevocation(t *testing.T) {
	h := start(t)
	setPolicy(t, h, "off", 200)
	a := wt.New(wt.ES256)
	settledPasskey(t, h, a, "Ada's key")
	if st, b := setTerminal(t, h, true); st != 200 {
		t.Fatalf("turn on: %d %v", st, b)
	}
	me := myID(h)
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "box", "agent v2 os=linux ver=13 svc=10000:ssh:localhost:2222")
	sshService(t, d)
	es := waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 })

	// A device's key is never a person's.
	var devKey string
	h.app.Store.View(func(st *model.State) { devKey = strings.TrimSpace(st.Devices[d.id].PublicKey) })
	confirmedOrFail := func(path string, body any) (int, map[string]any) {
		st, b := h.call("POST", path, body)
		if st == 403 && code(b) == "STEPUP_REQUIRED" {
			chID, ch, _ := stepUpChallenge(t, st, b)
			confirm(t, h, a, chID, ch)
			st, b = h.call("POST", path, body)
		}
		return st, b
	}
	if st, b := confirmedOrFail("/api/v1/me/ssh-keys", map[string]any{"name": "dev", "public_key": devKey}); st != 400 {
		t.Fatalf("device key as a person's: %d %v", st, b)
	}
	signer, line := newPersonKey(t)
	confirmed(t, h, a, "POST", "/api/v1/me/ssh-keys", map[string]any{"name": "Laptop", "public_key": line}, "user.ssh_key_add", 201)
	// Right after that confirmation, opening still asks for its own (and so
	// would adding another key).
	st, b := h.call("POST", "/api/v1/me/terminal", map[string]any{"hours": 1})
	if _, _, act := stepUpChallenge(t, st, b); act != "user.terminal_open" {
		t.Fatalf("action %q", act)
	}
	confirmed(t, h, a, "POST", "/api/v1/me/terminal", map[string]any{"hours": 1}, "user.terminal_open", 200)

	c, err := jumpDial(h, me, signer)
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := c.Dial("tcp", es[0].ID+".rh:10000"); err == nil {
		conn.Close()
		t.Fatal("a waiting service was reached")
	}
	if err := h.app.Store.Update(func(st *model.State) error {
		st.DevicePosture[d.id] = &model.DevicePosture{DeviceID: d.id, State: model.PostureAtRisk}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if conn, err := c.Dial("tcp", d.id+".rh:22"); err == nil {
		conn.Close()
		t.Fatal("a device at risk was reached")
	}
	if err := h.app.Store.Update(func(st *model.State) error { delete(st.DevicePosture, d.id); return nil }); err != nil {
		t.Fatal(err)
	}
	conn, err := c.Dial("tcp", d.id+".rh:22")
	if err != nil {
		t.Fatalf("after clearing: %v", err)
	}
	conn.Close()

	// Removing the key ends the login.
	var view struct {
		Data struct{ Keys []struct{ ID string } }
	}
	h.do("GET", "/api/v1/me/terminal", nil, 200, &view)
	h.do("DELETE", "/api/v1/me/ssh-keys/"+view.Data.Keys[0].ID, nil, 200, nil)
	waitClosed(t, c, "key removed")

	// Signing out ends the login and closes the window.
	signer2, line2 := newPersonKey(t)
	confirmed(t, h, a, "POST", "/api/v1/me/ssh-keys", map[string]any{"name": "Laptop 2", "public_key": line2}, "user.ssh_key_add", 201)
	// Added while the window is open: it waits until the window is opened again.
	if c, err := jumpDial(h, me, signer2); err == nil {
		c.Close()
		t.Fatal("a key added during the window signed in")
	}
	confirmed(t, h, a, "POST", "/api/v1/me/terminal", map[string]any{"hours": 1}, "user.terminal_open", 200)
	c2, err := jumpDial(h, me, signer2)
	if err != nil {
		t.Fatalf("after reopening: %v", err)
	}
	h.do("POST", "/auth/logout", nil, 204, nil)
	waitClosed(t, c2, "sign out")
	var open bool
	h.app.Store.View(func(st *model.State) { open = st.Users[me].TerminalOpen(time.Now()) })
	if open {
		t.Fatal("window open after sign out")
	}
}

// An admin resetting someone's passkeys (a compromised account) removes their
// SSH keys and closes their terminal access too.
func TestTerminalAccessEndsOnPasskeyReset(t *testing.T) {
	h := start(t)
	setPolicy(t, h, "off", 200)
	a := wt.New(wt.ES256)
	settledPasskey(t, h, a, "Ada's key")
	if st, b := setTerminal(t, h, true); st != 200 {
		t.Fatalf("turn on: %d %v", st, b)
	}
	boID := newUser(t, h, "bo@example.com", model.RoleAdmin)
	bo := h.as(boID)
	b := wt.New(wt.ES256)
	settledPasskey(t, bo, b, "Bo's key")
	signer, line := newPersonKey(t)
	confirmed(t, bo, b, "POST", "/api/v1/me/ssh-keys", map[string]any{"name": "Laptop", "public_key": line}, "user.ssh_key_add", 201)
	confirmed(t, bo, b, "POST", "/api/v1/me/terminal", map[string]any{"hours": 1}, "user.terminal_open", 200)
	c, err := jumpDial(h, boID, signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	h.do("DELETE", "/api/v1/users/"+boID+"/passkeys", nil, 200, nil)
	waitClosed(t, c, "passkey reset")
	var keys int
	var open bool
	h.app.Store.View(func(st *model.State) {
		keys, open = len(st.Users[boID].SSHKeys), st.Users[boID].TerminalOpen(time.Now())
	})
	if keys != 0 || open {
		t.Fatalf("after reset: %d keys, open=%v", keys, open)
	}
}
