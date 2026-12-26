// Passkey step-up (ADR-0009) end to end: real HTTP API, a Go software
// authenticator in place of the browser, the JSON store on a temp dir.
//
// @kind:integration
// @feature:passkeys
package integration

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/model"
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

// testRPID is the harness public_url's host (the RP ID).
const testRPID = "127.0.0.1"

var b64u = base64.RawURLEncoding

// originOf is the WebAuthn origin the server expects: its public_url.
func originOf(h *harness) string {
	var u string
	h.app.Store.View(func(st *model.State) { u = st.Settings.PublicURL })
	return u
}

// storeUser adds a user straight to the store (bypassing the API's own
// step-up on admin creation, to set up a case).
func storeUser(t *testing.T, h *harness, id, email, role string) string {
	t.Helper()
	now := time.Now().UTC()
	if err := h.app.Store.Update(func(st *model.State) error {
		st.Users[id] = &model.User{Meta: model.Meta{ID: id, CreatedAt: now, UpdatedAt: now, Version: 1}, Email: email, Role: role, GroupIDs: []string{}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// call sends a request and returns status and the decoded JSON body.
func (h *harness) call(method, path string, body any, hdr ...string) (int, map[string]any) {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if method != "GET" {
		req.Header.Set("X-CSRF-Token", h.csrf)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return resp.StatusCode, out
}

func code(body map[string]any) string { s, _ := body["code"].(string); return s }

// registerPasskey runs the registration ceremony for h's user with a.
func registerPasskey(t *testing.T, h *harness, a *wt.Authenticator, name string) string {
	t.Helper()
	st, opts := h.call("POST", "/api/v1/me/passkeys/options", map[string]any{})
	if st != 200 {
		t.Fatalf("options: %d %v", st, opts)
	}
	data := opts["data"].(map[string]any)
	pk := data["public_key"].(map[string]any)
	if pk["rp"].(map[string]any)["id"] != testRPID || pk["authenticatorSelection"].(map[string]any)["userVerification"] != "required" || pk["attestation"] != "none" {
		t.Fatalf("creation options: %v", pk)
	}
	ch, _ := b64u.DecodeString(pk["challenge"].(string))
	if len(ch) != 32 {
		t.Fatalf("challenge is %d bytes", len(ch))
	}
	cd, att := a.Create(wt.Options{Origin: originOf(h), RPID: testRPID, Challenge: ch})
	var out struct{ Data struct{ ID, Name string } }
	h.do("POST", "/api/v1/me/passkeys", map[string]any{"challenge_id": data["challenge_id"], "name": name,
		"credential": map[string]any{"id": b64u.EncodeToString(a.CredID), "type": "public-key",
			"response": map[string]any{"client_data_json": b64u.EncodeToString(cd), "attestation_object": b64u.EncodeToString(att), "transports": []string{"internal", "bogus"}}}},
		201, &out)
	return out.Data.ID
}

// askStepUp sends a body-less request that must answer STEPUP_REQUIRED.
func askStepUp(t *testing.T, h *harness, method, path string) (string, []byte, string) {
	t.Helper()
	st, body := h.call(method, path, nil)
	return stepUpChallenge(t, st, body)
}

// stepUpChallenge expects STEPUP_REQUIRED and returns the challenge.
func stepUpChallenge(t *testing.T, st int, body map[string]any) (id string, ch []byte, action string) {
	t.Helper()
	if st != 403 || code(body) != "STEPUP_REQUIRED" {
		t.Fatalf("want 403 STEPUP_REQUIRED, got %d %v", st, body)
	}
	su := body["stepup"].(map[string]any)
	pk := su["public_key"].(map[string]any)
	if pk["rpId"] != testRPID || pk["userVerification"] != "required" || len(pk["allowCredentials"].([]any)) == 0 {
		t.Fatalf("request options: %v", pk)
	}
	ch, _ = b64u.DecodeString(pk["challenge"].(string))
	return su["challenge_id"].(string), ch, su["action"].(string)
}

func assertionBody(chID string, a *wt.Authenticator, cd, ad, sig []byte) map[string]any {
	return map[string]any{"challenge_id": chID, "credential": map[string]any{"id": b64u.EncodeToString(a.CredID), "type": "public-key",
		"response": map[string]any{"client_data_json": b64u.EncodeToString(cd), "authenticator_data": b64u.EncodeToString(ad), "signature": b64u.EncodeToString(sig)}}}
}

// confirm answers a step-up challenge with a and expects success.
func confirm(t *testing.T, h *harness, a *wt.Authenticator, chID string, ch []byte) {
	t.Helper()
	cd, ad, sig := a.Get(wt.Options{Origin: originOf(h), RPID: testRPID, Challenge: ch})
	if st, body := h.call("POST", "/api/v1/me/stepup", assertionBody(chID, a, cd, ad, sig)); st != 200 {
		t.Fatalf("stepup: %d %v", st, body)
	}
}

func newUser(t *testing.T, h *harness, email, role string) string {
	t.Helper()
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": email, "role": role}, 201, &u)
	return u.Data.ID
}

func newDevice(t *testing.T, h *harness, name string) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	var grp struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": name + " group"}, 201, &grp)
	var d struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/devices", map[string]any{"name": name, "group_id": grp.Data.ID, "public_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))), "os": "linux"}, 201, &d)
	return d.Data.ID
}

func setPolicy(t *testing.T, h *harness, policy string, want int) map[string]any {
	t.Helper()
	var cur struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &cur)
	st, body := h.call("PATCH", "/api/v1/settings", map[string]any{"step_up_policy": policy}, "If-Match", cur.Data.ETag)
	if st != want {
		t.Fatalf("policy %s: %d %v", policy, st, body)
	}
	return body
}

func meStepUp(t *testing.T, h *harness) map[string]any {
	t.Helper()
	_, me := h.call("GET", "/api/v1/me", nil)
	return me["data"].(map[string]any)["stepup"].(map[string]any)
}

func auditCountOutcome(h *harness, event, outcome string) int {
	var aud struct {
		Data []struct{ Event, Outcome string }
	}
	h.do("GET", "/api/v1/audit?page_size=500&event="+url.QueryEscape(event), nil, 200, &aud)
	n := 0
	for _, e := range aud.Data {
		if e.Event == event && e.Outcome == outcome {
			n++
		}
	}
	return n
}

// The happy path: a new install starts with policy "admins"; an admin with no
// passkey is reminded, registers one, and from then on deleting a device needs
// a fresh assertion — one confirmation covers five minutes.
func TestPasskeyRegisterThenStepUpToDeleteADevice(t *testing.T) {
	h := start(t)
	if su := meStepUp(t, h); su["policy"] != "admins" || su["need"] != "nudge" || su["passkeys"].(float64) != 0 {
		t.Fatalf("fresh install: %v", su)
	}
	d1, d2 := newDevice(t, h, "Ada laptop"), newDevice(t, h, "Ada desktop")
	a := wt.New(wt.ES256)
	pkID := registerPasskey(t, h, a, "Ada's key")
	if su := meStepUp(t, h); su["need"] != "assertion" || su["passkeys"].(float64) != 1 || su["confirmed_until"] != nil {
		t.Fatalf("after register: %v", su)
	}
	var list struct {
		Data []struct {
			ID, Name, Alg string
			Transports    []string
			Usable        bool
		}
	}
	h.do("GET", "/api/v1/me/passkeys", nil, 200, &list)
	if len(list.Data) != 1 || list.Data[0].ID != pkID || list.Data[0].Name != "Ada's key" || list.Data[0].Alg != "ES256" ||
		!list.Data[0].Usable || len(list.Data[0].Transports) != 1 || list.Data[0].Transports[0] != "internal" {
		t.Fatalf("list: %+v", list.Data)
	}

	chID, ch, action := askStepUp(t, h, "DELETE", "/api/v1/devices/"+d1)
	if action != "device.delete" {
		t.Fatalf("action %q", action)
	}
	h.do("GET", "/api/v1/devices/"+d1, nil, 200, nil) // not deleted yet
	confirm(t, h, a, chID, ch)
	h.do("DELETE", "/api/v1/devices/"+d1, nil, 204, nil)
	if su := meStepUp(t, h); su["confirmed_until"] == nil {
		t.Fatalf("no confirmed_until: %v", su)
	}
	// Within the window the next dangerous action goes straight through.
	h.do("POST", "/api/v1/devices/"+d2+"/disable", nil, 200, nil)

	wantAudit(t, h, "passkey.register", "passkey:"+pkID, 1)
	wantAudit(t, h, "stepup.ok", "passkey:"+pkID, 1)
	if auditCountOutcome(h, "stepup.required", "success") != 1 {
		t.Fatal("stepup.required not audited once")
	}
	// Five minutes later it asks again.
	h.app.API.StepUp.Now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	if _, _, action := askStepUp(t, h, "POST", "/api/v1/devices/"+d2+"/enable"); action != "device.enable" { // enabling it again is dangerous too
		t.Fatalf("enable asks for %q", action)
	}
	askStepUp(t, h, "DELETE", "/api/v1/devices/"+d2)
}

func TestStepUpRefusesWrongOriginReplayExpiryAndWrongUser(t *testing.T) {
	h := start(t)
	a := wt.New(wt.EdDSA)
	registerPasskey(t, h, a, "Ada key")
	victim := newUser(t, h, "ada.viewer@example.com", "viewer")
	ask := func() (string, []byte) {
		id, ch, _ := askStepUp(t, h, "DELETE", "/api/v1/users/"+victim)
		return id, ch
	}

	// Wrong origin: refused, audited, and the challenge is spent.
	id, ch := ask()
	cd, ad, sig := a.Get(wt.Options{Origin: "https://evil.example", RPID: testRPID, Challenge: ch})
	st, body := h.call("POST", "/api/v1/me/stepup", assertionBody(id, a, cd, ad, sig))
	if st != 400 || code(body) != "STEPUP_FAILED" {
		t.Fatalf("wrong origin: %d %v", st, body)
	}
	cd, ad, sig = a.Get(wt.Options{Origin: originOf(h), RPID: testRPID, Challenge: ch})
	if st, body := h.call("POST", "/api/v1/me/stepup", assertionBody(id, a, cd, ad, sig)); st != 400 || code(body) != "STEPUP_CHALLENGE_INVALID" {
		t.Fatalf("challenge reused after failure: %d %v", st, body)
	}

	// Wrong RP ID, and no user verification.
	for name, o := range map[string]wt.Options{"rp id": {Origin: originOf(h), RPID: "example.com"}, "no UV": {Origin: originOf(h), RPID: testRPID, NoUV: true}} {
		id, ch := ask()
		o.Challenge = ch
		cd, ad, sig := a.Get(o)
		if st, body := h.call("POST", "/api/v1/me/stepup", assertionBody(id, a, cd, ad, sig)); st != 400 || code(body) != "STEPUP_FAILED" {
			t.Fatalf("%s: %d %v", name, st, body)
		}
	}

	// Replay: a successful answer cannot be used again.
	id, ch = ask()
	cd, ad, sig = a.Get(wt.Options{Origin: originOf(h), RPID: testRPID, Challenge: ch})
	good := assertionBody(id, a, cd, ad, sig)
	if st, body := h.call("POST", "/api/v1/me/stepup", good); st != 200 {
		t.Fatalf("good: %d %v", st, body)
	}
	if st, body := h.call("POST", "/api/v1/me/stepup", good); st != 400 || code(body) != "STEPUP_CHALLENGE_INVALID" {
		t.Fatalf("replay: %d %v", st, body)
	}
	h.app.API.StepUp.RevokeSession(sessionSID(t, h)) // forget the grant for the next cases

	// Expired: answered after the challenge's two minutes.
	id, ch = ask()
	h.app.API.StepUp.Now = func() time.Time { return time.Now().Add(3 * time.Minute) }
	cd, ad, sig = a.Get(wt.Options{Origin: originOf(h), RPID: testRPID, Challenge: ch})
	if st, body := h.call("POST", "/api/v1/me/stepup", assertionBody(id, a, cd, ad, sig)); st != 400 || code(body) != "STEPUP_CHALLENGE_INVALID" {
		t.Fatalf("expired: %d %v", st, body)
	}
	h.app.API.StepUp.Now = nil

	// Wrong user: another admin cannot answer Ada's challenge, even holding
	// her authenticator, and cannot use her credential for their own challenge.
	other := h.as(storeUser(t, h, "usr_adasecond00000001", "ada.second@example.com", model.RoleAdmin))
	b := wt.New(wt.ES256)
	registerPasskey(t, other, b, "Second key")
	id, ch = ask()
	cd, ad, sig = a.Get(wt.Options{Origin: originOf(h), RPID: testRPID, Challenge: ch})
	if st, body := other.call("POST", "/api/v1/me/stepup", assertionBody(id, a, cd, ad, sig)); st != 400 || code(body) != "STEPUP_CHALLENGE_INVALID" {
		t.Fatalf("other user answering: %d %v", st, body)
	}
	oid, och, _ := askStepUp(t, other, "DELETE", "/api/v1/users/"+victim)
	cd, ad, sig = a.Get(wt.Options{Origin: originOf(h), RPID: testRPID, Challenge: och})
	if st, body := other.call("POST", "/api/v1/me/stepup", assertionBody(oid, a, cd, ad, sig)); st != 400 || code(body) != "STEPUP_FAILED" {
		t.Fatalf("someone else's credential: %d %v", st, body)
	}
	if n := auditCountOutcome(h, "stepup.failed", "failure"); n < 6 {
		t.Fatalf("stepup.failed audited %d times", n)
	}
	h.do("GET", "/api/v1/users/"+victim, nil, 200, nil) // still there
}

// sessionSID reads the session ID the way the server sees it.
func sessionSID(t *testing.T, h *harness) string {
	t.Helper()
	req, _ := http.NewRequest("GET", h.srv.URL+"/api/v1/me", nil)
	for _, c := range h.client.Jar.Cookies(req.URL) {
		req.AddCookie(c)
	}
	s := h.app.API.Auth.Sessions.Read(nil, req, time.Hour, 24*time.Hour)
	if s == nil {
		t.Fatal("no session")
	}
	return s.SID
}

// The grant is bound to the session: the cookie copied into another session
// of the same user (or another user's browser) does not carry the confirmation.
func TestStepUpGrantIsBoundToTheSession(t *testing.T) {
	h := start(t)
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")
	id, ch, _ := askStepUp(t, h, "POST", "/api/v1/devices/"+newDevice(t, h, "Box")+"/disable")
	confirm(t, h, a, id, ch)
	u, _ := url.Parse(h.srv.URL)
	var grant *http.Cookie
	for _, c := range h.client.Jar.Cookies(u) {
		if c.Name == "rh_stepup_dev" {
			grant = c
		}
	}
	if grant == nil {
		t.Fatal("no step-up cookie set")
	}
	second := h.as(meID(h)) // same user, new session
	second.client.Jar.SetCookies(u, []*http.Cookie{grant})
	askStepUp(t, second, "DELETE", "/api/v1/users/"+newUser(t, h, "x@example.com", "viewer"))
}

func TestStepUpPolicies(t *testing.T) {
	h := start(t)
	grp := struct{ Data struct{ ID string } }{}
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Ops"}, 201, &grp)
	var op struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "ada.op@example.com", "role": "operator", "group_ids": []string{grp.Data.ID}}, 201, &op)
	operator := h.as(op.Data.ID)
	devID := enrollOnline(t, h, grp.Data.ID) // sets public_url to the test server (same RP ID, new origin)
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")

	// admins: operators are never asked.
	operator.do("POST", "/api/v1/devices/"+devID+"/disable", nil, 200, nil)
	operator.do("POST", "/api/v1/devices/"+devID+"/enable", nil, 200, nil)

	// Changing the policy is itself confirmed (settings.security).
	st, body := func() (int, map[string]any) {
		var cur struct{ Data struct{ ETag string } }
		h.do("GET", "/api/v1/settings", nil, 200, &cur)
		return h.call("PATCH", "/api/v1/settings", map[string]any{"step_up_policy": "off"}, "If-Match", cur.Data.ETag)
	}()
	id, ch, action := stepUpChallenge(t, st, body)
	if action != "settings.security" {
		t.Fatalf("action %q", action)
	}
	confirm(t, h, a, id, ch)
	setPolicy(t, h, "off", 200)

	// off: nobody is asked, passkey or not.
	h.app.API.StepUp.RevokeSession(sessionSID(t, h))
	h.do("DELETE", "/api/v1/users/"+newUser(t, h, "gone@example.com", "viewer"), nil, 204, nil)

	// required: everyone doing a dangerous action needs a passkey.
	body = setPolicy(t, h, "required", 403)
	id, ch, _ = stepUpChallenge(t, 403, body) // always confirmed, even from "off"
	confirm(t, h, a, id, ch)
	setPolicy(t, h, "required", 200)
	st, body = operator.call("POST", "/api/v1/devices/"+devID+"/disable", nil)
	if st != 403 || code(body) != "STEPUP_NO_PASSKEY" {
		t.Fatalf("operator without passkey under required: %d %v", st, body)
	}
	if auditCountOutcome(h, "stepup.required", "denied") != 1 {
		t.Fatal("blocked action not audited as denied")
	}
	// ...and may register their first passkey without confirmation (TOFU).
	b := wt.New(wt.RS256)
	registerPasskey(t, operator, b, "Op key")
	id, ch, _ = askStepUp(t, operator, "POST", "/api/v1/devices/"+devID+"/disable")
	confirm(t, operator, b, id, ch)
	operator.do("POST", "/api/v1/devices/"+devID+"/disable", nil, 200, nil)
	// Enabling it again is dangerous too (device.enable); the confirmation
	// above still covers it (one confirmation, 5 minutes).
	operator.do("POST", "/api/v1/devices/"+devID+"/enable", nil, 200, nil)
}

// Nobody can switch on a policy they cannot satisfy, and the last admin is
// never locked out: with no passkey you can still register one, and the
// public URL's host (the RP ID) cannot change under live passkeys.
func TestStepUpLastAdminSafety(t *testing.T) {
	h := start(t)
	body := setPolicy(t, h, "required", 403)
	if code(body) != "STEPUP_NO_PASSKEY" {
		t.Fatalf("required without own passkey: %v", body)
	}
	setPolicy(t, h, "off", 200) // admins → off, no passkey: nothing to confirm
	a := wt.New(wt.ES256)
	pk := registerPasskey(t, h, a, "Only key")
	id, ch, _ := stepUpChallenge(t, 403, setPolicy(t, h, "required", 403))
	confirm(t, h, a, id, ch)
	setPolicy(t, h, "required", 200)

	// The RP ID is locked while step-up is on.
	var cur struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &cur)
	st, b := h.call("PATCH", "/api/v1/settings", map[string]any{"public_url": "http://localhost:8080"}, "If-Match", cur.Data.ETag)
	if st != 409 || code(b) != "STEPUP_PUBLIC_URL_LOCKED" {
		t.Fatalf("rp change: %d %v", st, b)
	}
	var s struct {
		Data struct {
			StepUpPolicy string `json:"step_up_policy"`
			StepUp       struct {
				AdminsWithoutPasskey []struct{ Email string } `json:"admins_without_passkey"`
				RPID                 string                   `json:"rp_id"`
			} `json:"step_up"`
		}
	}
	newUser(t, h, "ada.admin2@example.com", "admin") // added within the grant window
	h.do("GET", "/api/v1/settings", nil, 200, &s)
	if s.Data.StepUpPolicy != "required" || s.Data.StepUp.RPID != testRPID || len(s.Data.StepUp.AdminsWithoutPasskey) != 1 || s.Data.StepUp.AdminsWithoutPasskey[0].Email != "ada.admin2@example.com" {
		t.Fatalf("settings step_up: %+v", s.Data)
	}

	// Deleting your last passkey is confirmed; afterwards you can register a
	// new one without confirmation, so you are never stuck.
	h.do("DELETE", "/api/v1/me/passkeys/"+pk, nil, 204, nil) // within the window
	wantAudit(t, h, "passkey.delete", "passkey:"+pk, 1)
	h.app.API.StepUp.RevokeSession(sessionSID(t, h))
	if st, b := h.call("DELETE", "/api/v1/users/"+storeUser(t, h, "usr_viewer0000000001", "v@example.com", model.RoleViewer), nil); st != 403 || code(b) != "STEPUP_NO_PASSKEY" {
		t.Fatalf("no passkey under required: %d %v", st, b)
	}
	registerPasskey(t, h, wt.New(wt.EdDSA), "New key")
}

// The break-glass value turns step-up off for this start, and audits every
// action it lets through.
func TestStepUpRecoveryFlag(t *testing.T) {
	h := startWith(t, map[string]string{"RH_STEPUP_RECOVERY": "ada-recovery-1"})
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Lost key")
	if su := meStepUp(t, h); su["recovery"] != true || su["need"] != "none" {
		t.Fatalf("recovery: %v", su)
	}
	h.do("DELETE", "/api/v1/users/"+newUser(t, h, "gone@example.com", "viewer"), nil, 204, nil)
	if auditCountOutcome(h, "stepup.recovery", "success") != 1 {
		t.Fatal("recovery start not audited")
	}
	var aud struct {
		Data []struct {
			Event string
			Attrs map[string]any
		}
	}
	h.do("GET", "/api/v1/audit?event=stepup.ok", nil, 200, &aud)
	if len(aud.Data) != 1 || aud.Data[0].Attrs["recovery"] != true || aud.Data[0].Attrs["action"] != "user.delete" {
		t.Fatalf("bypass audit: %+v", aud.Data)
	}
	// The same value on a later start (same data dir) is refused.
	if err := h.app.API.StepUp.StartRecovery(t.Context(), "ada-recovery-1"); err != nil {
		t.Fatal(err)
	}
	if auditCountOutcome(h, "stepup.recovery", "denied") != 1 {
		t.Fatal("reused recovery value not refused")
	}
}

func TestPasskeyDeniedPaths(t *testing.T) {
	h := start(t)
	a := wt.New(wt.ES256)
	mine := registerPasskey(t, h, a, "Ada key")
	viewerID := newUser(t, h, "ada.view@example.com", "viewer")
	viewer := h.as(viewerID)

	// Anonymous.
	resp, err := http.Post(h.srv.URL+"/api/v1/me/stepup", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous stepup: %d", resp.StatusCode)
	}
	// No CSRF token.
	csrf := h.csrf
	h.csrf = ""
	if st, b := h.call("POST", "/api/v1/me/passkeys/options", map[string]any{}); st != 403 || code(b) != "AUTH_CSRF_FAILED" {
		t.Fatalf("no csrf: %d %v", st, b)
	}
	h.csrf = csrf
	// Someone else's passkey is invisible.
	viewer.do("DELETE", "/api/v1/me/passkeys/"+mine, nil, 404, nil)
	viewer.do("PATCH", "/api/v1/me/passkeys/"+mine, map[string]any{"name": "Mine now"}, 404, nil)
	var vl struct{ Data []any }
	viewer.do("GET", "/api/v1/me/passkeys", nil, 200, &vl)
	if len(vl.Data) != 0 {
		t.Fatalf("viewer sees passkeys: %v", vl.Data)
	}
	// Only admins reset other people's passkeys; admins use Profile for their own.
	viewer.do("DELETE", "/api/v1/users/"+meID(h)+"/passkeys", nil, 403, nil)
	h.do("DELETE", "/api/v1/users/"+meID(h)+"/passkeys", nil, 409, nil)
	h.do("DELETE", "/api/v1/users/usr_nobody/passkeys", nil, 404, nil)
	// Adding a second passkey needs a confirmation with the first.
	st, b := h.call("POST", "/api/v1/me/passkeys/options", map[string]any{})
	id, ch, action := stepUpChallenge(t, st, b)
	if action != "passkey.register" {
		t.Fatalf("action %q", action)
	}
	confirm(t, h, a, id, ch)
	registerPasskey(t, h, wt.New(wt.EdDSA), "Backup key")
	// The same credential cannot be registered twice.
	st, opts := h.call("POST", "/api/v1/me/passkeys/options", map[string]any{})
	if st != 200 {
		t.Fatalf("options: %d %v", st, opts)
	}
	data := opts["data"].(map[string]any)
	if n := len(data["public_key"].(map[string]any)["excludeCredentials"].([]any)); n != 2 {
		t.Fatalf("excludeCredentials: %d", n)
	}
	chal, _ := b64u.DecodeString(data["public_key"].(map[string]any)["challenge"].(string))
	cd, att := a.Create(wt.Options{Origin: originOf(h), RPID: testRPID, Challenge: chal})
	st, b = h.call("POST", "/api/v1/me/passkeys", map[string]any{"challenge_id": data["challenge_id"], "name": "Again",
		"credential": map[string]any{"id": b64u.EncodeToString(a.CredID), "type": "public-key",
			"response": map[string]any{"client_data_json": b64u.EncodeToString(cd), "attestation_object": b64u.EncodeToString(att)}}})
	if st != 409 || code(b) != "PASSKEY_EXISTS" {
		t.Fatalf("duplicate: %d %v", st, b)
	}
	// Garbage is a validation error, not a 500.
	st, b = h.call("POST", "/api/v1/me/stepup", map[string]any{"challenge_id": "chl_x", "credential": map[string]any{"id": "x", "type": "public-key",
		"response": map[string]any{"client_data_json": "!!", "authenticator_data": "", "signature": "AA"}}})
	if st != 400 || code(b) != "VALIDATION_FAILED" {
		t.Fatalf("garbage: %d %v", st, b)
	}
	// A registration answered with the wrong origin is refused and audited.
	st, opts = h.call("POST", "/api/v1/me/passkeys/options", map[string]any{})
	data = opts["data"].(map[string]any)
	chal, _ = b64u.DecodeString(data["public_key"].(map[string]any)["challenge"].(string))
	c := wt.New(wt.ES256)
	cd, att = c.Create(wt.Options{Origin: "https://evil.example", RPID: testRPID, Challenge: chal})
	st, b = h.call("POST", "/api/v1/me/passkeys", map[string]any{"challenge_id": data["challenge_id"],
		"credential": map[string]any{"id": b64u.EncodeToString(c.CredID), "type": "public-key",
			"response": map[string]any{"client_data_json": b64u.EncodeToString(cd), "attestation_object": b64u.EncodeToString(att)}}})
	if st != 400 || code(b) != "STEPUP_FAILED" {
		t.Fatalf("wrong-origin registration: %d %v", st, b)
	}
	if auditCountOutcome(h, "passkey.register", "failure") != 1 {
		t.Fatal("failed registration not audited")
	}
	// An admin resets the viewer's passkeys (they lost their phone).
	vb := wt.New(wt.ES256)
	registerPasskey(t, viewer, vb, "Viewer phone")
	var res struct{ Data struct{ Removed int } }
	h.do("DELETE", "/api/v1/users/"+viewerID+"/passkeys", nil, 200, &res) // within the admin's window
	if res.Data.Removed != 1 {
		t.Fatalf("reset removed %d", res.Data.Removed)
	}
	// Deleting a user removes their passkeys.
	registerPasskey(t, viewer, wt.New(wt.ES256), "Again")
	h.do("DELETE", "/api/v1/users/"+viewerID, nil, 204, nil)
	h.app.Store.View(func(st *model.State) {
		for _, p := range st.Passkeys {
			if p.UserID == viewerID {
				t.Error("deleted user's passkey kept")
			}
		}
	})
}

// A sign count that goes backwards is warned about and audited, not refused.
func TestSignCountRegressionIsAuditedNotBlocked(t *testing.T) {
	h := start(t)
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")
	a.SignCount = 50
	id, ch, _ := askStepUp(t, h, "DELETE", "/api/v1/users/"+newUser(t, h, "v1@example.com", "viewer"))
	confirm(t, h, a, id, ch) // stored 51
	h.app.API.StepUp.RevokeSession(sessionSID(t, h))
	a.SignCount = 3
	id, ch, _ = askStepUp(t, h, "DELETE", "/api/v1/users/"+newUser(t, h, "v2@example.com", "viewer"))
	confirm(t, h, a, id, ch)
	var aud struct {
		Data []struct{ Attrs map[string]any }
	}
	h.do("GET", "/api/v1/audit?event=stepup.ok", nil, 200, &aud)
	if len(aud.Data) != 2 || aud.Data[0].Attrs["sign_count_regressed"] != true {
		t.Fatalf("regression not audited: %+v", aud.Data)
	}
}

// Downloading a recording is a dangerous action (a GET: the UI fetches it
// through lib/api.js so the step-up can be answered and retried).
func TestRecordingDownloadNeedsStepUp(t *testing.T) {
	h := start(t)
	rec := h.app.API.RecordingsDir
	if err := os.MkdirAll(rec, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rec, "s1.guac"), []byte("bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")
	st, b := h.call("GET", "/api/v1/recordings/s1.guac", nil)
	id, ch, action := stepUpChallenge(t, st, b)
	if action != "recording.download" {
		t.Fatalf("action %q", action)
	}
	confirm(t, h, a, id, ch)
	h.do("GET", "/api/v1/recordings/s1.guac", nil, 200, nil)
	// Missing files are still a plain 404, never a prompt.
	h.app.API.StepUp.RevokeSession(sessionSID(t, h))
	h.do("GET", "/api/v1/recordings/missing.guac", nil, 404, nil)
}
