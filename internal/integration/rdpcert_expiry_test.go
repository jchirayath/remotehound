// RDP certificate checking (server setting, per-device override, pinned
// fingerprint) and the end of Guacamole sessions with the sign-in that
// opened them.
//
// @kind:integration
// @feature:devices
// @feature:sessions
package integration

import (
	"bufio"
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

const pinFP = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99"

type certRec struct{ Mode, Server, Effective, Fingerprint string }

func rdpCert(t *testing.T, h *harness, dev string) certRec {
	t.Helper()
	var d struct {
		Data struct {
			Services []struct {
				Kind        string
				Certificate *certRec
			}
		}
	}
	h.do("GET", "/api/v1/devices/"+dev, nil, 200, &d)
	for _, s := range d.Data.Services {
		if s.Kind == "rdp" && s.Certificate != nil {
			return *s.Certificate
		}
	}
	t.Fatal("no RDP certificate in the device view")
	return certRec{}
}

func patchSettingsRaw(t *testing.T, h *harness, body map[string]any) (int, map[string]any) {
	t.Helper()
	var cur struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &cur)
	return h.call("PATCH", "/api/v1/settings", body, "If-Match", cur.Data.ETag)
}

func TestRDPCertificatePinning(t *testing.T) {
	h := start(t)
	dev := newDevice(t, h, "win-desk")
	cert := "/api/v1/devices/" + dev + "/services/rdp/certificate"
	h.do("PUT", cert, map[string]any{"mode": "verify", "fingerprint": ""}, 409, nil) // no RDP service yet
	h.do("PUT", "/api/v1/devices/"+dev+"/services/rdp", map[string]any{"remote_port": 3389}, 200, nil)
	if c := rdpCert(t, h, dev); c != (certRec{Mode: "inherit", Server: "ignore", Effective: "ignore"}) {
		t.Fatalf("default: %+v", c)
	}
	var st struct {
		Data struct {
			RDPCerts string `json:"rdp_certs"`
		}
	}
	h.do("GET", "/api/v1/settings", nil, 200, &st)
	if st.Data.RDPCerts != "ignore" {
		t.Fatalf("server default %q", st.Data.RDPCerts)
	}

	// Strict format; refused before anything changes.
	for _, body := range []map[string]any{
		{"mode": "verify"}, {"fingerprint": ""}, {"mode": "maybe", "fingerprint": ""},
		{"mode": "verify", "fingerprint": "sha256:" + pinFP}, {"mode": "verify", "fingerprint": pinFP[:94]},
		{"mode": "verify", "fingerprint": strings.Replace(pinFP, ":", "-", 1)},
	} {
		h.do("PUT", cert, body, 400, nil)
	}
	h.do("PUT", "/api/v1/devices/dev_doesnotexist0001/services/rdp/certificate", map[string]any{"mode": "verify", "fingerprint": ""}, 404, nil)

	// Pin as Windows prints it (dashes, upper case): stored the way FreeRDP compares.
	h.do("PUT", cert, map[string]any{"mode": "verify", "fingerprint": strings.ToUpper(strings.ReplaceAll(pinFP, ":", "-"))}, 200, nil)
	if c := rdpCert(t, h, dev); c != (certRec{Mode: "verify", Server: "ignore", Effective: "verify", Fingerprint: pinFP}) {
		t.Fatalf("pinned: %+v", c)
	}
	// A later service edit keeps the pin; an operator-style option cannot switch checking off.
	h.do("PUT", "/api/v1/devices/"+dev+"/services/rdp", map[string]any{"remote_port": 3390}, 200, nil)
	h.do("PUT", "/api/v1/devices/"+dev+"/services/rdp", map[string]any{"remote_port": 3389, "options": map[string]string{"ignore-cert": "true"}}, 400, nil)
	if c := rdpCert(t, h, dev); c.Fingerprint != pinFP || c.Effective != "verify" {
		t.Fatalf("after service edit: %+v", c)
	}
	// Back to inherit, pin cleared; then the server setting decides.
	h.do("PUT", cert, map[string]any{"mode": "inherit", "fingerprint": ""}, 200, nil)
	if s, b := patchSettingsRaw(t, h, map[string]any{"rdp_certs": "sometimes"}); s != 400 {
		t.Fatalf("bad setting: %d %v", s, b)
	}
	if s, b := patchSettingsRaw(t, h, map[string]any{"rdp_certs": "verify"}); s != 200 {
		t.Fatalf("setting: %d %v", s, b)
	}
	if c := rdpCert(t, h, dev); c != (certRec{Mode: "inherit", Server: "verify", Effective: "verify"}) {
		t.Fatalf("inherited verify: %+v", c)
	}
	if n := auditCountOutcome(h, "device.rdp_certificate", "success"); n != 2 {
		t.Fatalf("device.rdp_certificate success recorded %d times", n)
	}

	// With a passkey both are confirmed: the device override and the setting.
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")
	s, b := h.call("PUT", cert, map[string]any{"mode": "ignore", "fingerprint": ""})
	if _, _, action := stepUpChallenge(t, s, b); action != "device.rdp_certificate" {
		t.Fatalf("action %q", action)
	}
	s, b = patchSettingsRaw(t, h, map[string]any{"rdp_certs": "ignore"})
	if _, _, action := stepUpChallenge(t, s, b); action != "settings.security" {
		t.Fatalf("settings action %q", action)
	}
}

func TestRDPCertificateDeniedPaths(t *testing.T) {
	h := start(t)
	mine := newDevice(t, h, "ops-win")
	other := newDevice(t, h, "hr-win")
	for _, d := range []string{mine, other} {
		h.do("PUT", "/api/v1/devices/"+d+"/services/rdp", map[string]any{"remote_port": 3389}, 200, nil)
	}
	grp := deviceGroup(t, h, mine)
	var op, viewer struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{grp}}, 201, &op)
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "role": "viewer", "group_ids": []string{grp}}, 201, &viewer)
	body := map[string]any{"mode": "ignore", "fingerprint": ""}
	for _, u := range []*harness{h.as(op.Data.ID), h.as(viewer.Data.ID)} {
		if s, b := u.call("PUT", "/api/v1/devices/"+mine+"/services/rdp/certificate", body); s != 403 || code(b) != "AUTH_FORBIDDEN" {
			t.Fatalf("own group: %d %v", s, b)
		}
		if s, b := u.call("PUT", "/api/v1/devices/"+other+"/services/rdp/certificate", body); s != 404 || code(b) != "DEVICE_NOT_FOUND" {
			t.Fatalf("other group: %d %v", s, b)
		}
	}
	o := h.as(op.Data.ID)
	// Operators edit services but cannot switch certificate checking off, nor
	// spell a security mode guacd reads differently.
	o.do("PUT", "/api/v1/devices/"+mine+"/services/rdp", map[string]any{"remote_port": 3389, "options": map[string]string{"ignore-cert": "true"}}, 400, nil)
	o.do("PUT", "/api/v1/devices/"+mine+"/services/rdp", map[string]any{"remote_port": 3389, "options": map[string]string{"security": "RDP"}}, 400, nil)
	o.do("PATCH", "/api/v1/settings", map[string]any{"rdp_certs": "ignore"}, 403, nil, "If-Match", `"1"`)
	// Nor reset an admin's pin by removing the service and adding it again.
	h.do("PUT", "/api/v1/devices/"+mine+"/services/rdp/certificate", map[string]any{"mode": "verify", "fingerprint": pinFP}, 200, nil)
	if s, b := o.call("DELETE", "/api/v1/devices/"+mine+"/services/rdp", nil); s != 403 || code(b) != "AUTH_FORBIDDEN" {
		t.Fatalf("operator removed a pinned RDP service: %d %v", s, b)
	}
	if c := rdpCert(t, h, mine); c.Mode != "verify" || c.Fingerprint != pinFP {
		t.Fatalf("pin lost: %+v", c)
	}
	o.do("DELETE", "/api/v1/devices/"+other+"/services/rdp", nil, 404, nil)
	if n := auditCountOutcome(h, "device.rdp_certificate", "denied"); n < 2 {
		t.Fatalf("denied attempts audited %d times", n)
	}
	h.do("DELETE", "/api/v1/devices/"+mine+"/services/rdp", nil, 200, nil) // an admin may
}

// openTunnel opens a WebSocket tunnel through RemoteHound's proxy as h and
// returns the connection (the fake Guacamole holds it until it is closed).
func openTunnel(t *testing.T, h *harness, tok string) net.Conn {
	t.Helper()
	u, _ := url.Parse(h.srv.URL)
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", h.srv.URL+"/guacamole/websocket-tunnel?token="+url.QueryEscape(tok), nil)
	for _, ck := range h.client.Jar.Cookies(u) {
		req.AddCookie(ck)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("rh-test-nonce-16"))) // any 16 bytes (RFC 6455)
	if err := req.Write(c); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), req)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("tunnel: %v %v", resp, err)
	}
	return c
}

// A Guacamole session ends with the RemoteHound session that opened it:
// past the idle limit (unless its desktop is open), past the absolute limit
// (even if open), or once every session of the user was ended.
func TestGuacamoleSessionsEndWithTheSignIn(t *testing.T) {
	fg := newFakeGuac(t)
	h := startWith(t, map[string]string{"RH_GUAC_URL": fg.srv.URL + "/guacamole"})
	gs := h.app.API.GuacSessions
	expireAt := func(after time.Duration) {
		t.Helper()
		h.app.API.Now = func() time.Time { return time.Now().Add(after) }
		defer func() { h.app.API.Now = nil }()
		if err := h.app.API.ExpireGuacSessions(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	live := func(tok string) bool { return len(gs.Stale([]string{tok})) == 0 }
	var jobs struct{ Data []struct{ Name string } }
	h.do("GET", "/api/v1/jobs", nil, 200, &jobs)
	found := false
	for _, j := range jobs.Data {
		found = found || j.Name == "guacamole-session-expiry"
	}
	if !found {
		t.Fatal("expiry job not registered")
	}

	// Idle (default 30 minutes), with and without an open desktop.
	_, tok := redeem(t, h, sealFor(t, h, "dev@localhost"))
	expireAt(29 * time.Minute)
	if !live(tok) {
		t.Fatal("ended within the idle limit")
	}
	ws := openTunnel(t, h, tok)
	expireAt(31 * time.Minute)
	if !live(tok) {
		t.Fatal("an open desktop was ended as idle")
	}
	ws.Close()
	for i := 0; live(tok); i++ { // the proxy notices the close shortly
		if i == 300 {
			t.Fatal("idle session not ended after its desktop closed")
		}
		time.Sleep(10 * time.Millisecond)
		expireAt(31 * time.Minute)
	}
	if !fg.waitRevoked(tok) {
		t.Fatal("Guacamole was not told to end the idle session")
	}

	// Absolute (default 12 hours): ended even with the desktop open.
	_, tok2 := redeem(t, h, sealFor(t, h, "dev@localhost"))
	ws2 := openTunnel(t, h, tok2)
	defer ws2.Close()
	expireAt(13 * time.Hour)
	if live(tok2) || !fg.waitRevoked(tok2) {
		t.Fatal("open desktop outlived the absolute limit")
	}

	// Every session of the user ended (SessionGen bumped without the usual
	// revocation): the job is the backstop.
	_, tok3 := redeem(t, h, sealFor(t, h, "dev@localhost"))
	me := myID(h)
	_ = h.app.Store.Update(func(st *model.State) error { st.Users[me].SessionGen++; return nil })
	expireAt(0)
	if live(tok3) || !fg.waitRevoked(tok3) {
		t.Fatal("token of an ended session kept")
	}
	h2 := h.asGen(me, 1)
	if n := auditCountOutcome(h2, "session.guacamole_expired", "success"); n != 3 {
		t.Fatalf("session.guacamole_expired recorded %d times", n)
	}
}
