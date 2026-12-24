// SSH sign-in with short-lived certificates (ADR-0012), in-process: a real
// device turns it on over the tunnel, Connect asks for a passkey and seals a
// certificate for that one connection. Most of it is refusals: who, when, and
// that none of them comes after a passkey prompt or falls back to a password.
//
// @kind:integration
// @feature:devices
// @feature:passkeys
package integration

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/guac"
	"github.com/jchirayath/remotehound/internal/model"
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

// loginCmd runs one command on the device's +login connection.
func (d *taskDevice) loginCmd(h *harness, cmd string) (string, string, error) {
	cl, err := sshDial(h, d.id+"+login", d.signer)
	if err != nil {
		return "", "", err
	}
	defer cl.Close()
	sess, err := cl.NewSession()
	if err != nil {
		return "", "", err
	}
	var o, e bytes.Buffer
	sess.Stdout, sess.Stderr = &o, &e
	err = sess.Run(cmd)
	return o.String(), e.String(), err
}

// online logs the device in and forwards its SSH port.
func (d *taskDevice) online(t *testing.T, h *harness, agentLine string) {
	t.Helper()
	d.connect(t, h, agentLine)
	ln, err := d.client.Listen("tcp", "localhost:22")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
}

// certDevice enrolls a Linux device that has turned the feature on for ada and
// is online with SSH forwarded. It returns the CA's public key line.
func certDevice(t *testing.T, h *harness, group, name string) (*taskDevice, string) {
	t.Helper()
	d := enrollTaskDevice(t, h, group, name, "")
	ca, stderr, err := d.loginCmd(h, "login-ca v1 enable ada")
	if err != nil {
		t.Fatalf("enable: %q %v", stderr, err)
	}
	d.online(t, h, "agent v2 os=linux login=ada")
	return d, strings.TrimSpace(ca)
}

// settledPasskey registers a passkey and makes it old enough to open SSH sessions.
func settledPasskey(t *testing.T, h *harness, a *wt.Authenticator, name string) {
	t.Helper()
	id := registerPasskey(t, h, a, name)
	if err := h.app.Store.Update(func(st *model.State) error {
		st.Passkeys[id].CreatedAt = time.Now().Add(-25 * time.Hour)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

type loginRec struct {
	Supported     bool
	State         string
	Account       string
	Who           string
	CAFingerprint string `json:"ca_fingerprint"`
}

func loginState(t *testing.T, h *harness, id string) loginRec {
	t.Helper()
	var d struct {
		Data struct {
			PasskeyLogin loginRec `json:"passkey_login"`
		}
	}
	h.do("GET", "/api/v1/devices/"+id, nil, 200, &d)
	return d.Data.PasskeyLogin
}

func connectSSH(h *harness, id, login string) (int, map[string]any) {
	body := map[string]any{"service": "ssh"}
	if login != "" {
		body["login"] = login
	}
	return h.call("POST", "/api/v1/devices/"+id+"/connect", body)
}

// params opens the sealed connection of a successful connect.
func params(t *testing.T, h *harness, st int, body map[string]any) map[string]string {
	t.Helper()
	if st != 200 {
		t.Fatalf("connect: %d %v", st, body)
	}
	ad := openBlob(t, h, body["data"].(map[string]any)["url"].(string))
	if len(ad.Connections) != 1 {
		t.Fatalf("%d connections", len(ad.Connections))
	}
	var c guac.Connection
	for _, x := range ad.Connections {
		c = x
	}
	return c.Parameters
}

func wantRefusal(t *testing.T, what string, st int, body map[string]any, wantStatus int, wantCode string) {
	t.Helper()
	if st != wantStatus || code(body) != wantCode {
		t.Errorf("%s: %d %s, want %d %s", what, st, code(body), wantStatus, wantCode)
	}
}

func lastAudit(t *testing.T, h *harness, event string) map[string]any {
	t.Helper()
	var aud struct {
		Data []struct {
			Outcome string
			Attrs   map[string]any
		}
	}
	h.do("GET", "/api/v1/audit?page_size=1&event="+event, nil, 200, &aud)
	if len(aud.Data) == 0 {
		t.Fatalf("no %s audit record", event)
	}
	aud.Data[0].Attrs["outcome"] = aud.Data[0].Outcome
	return aud.Data[0].Attrs
}

func TestPasskeyLoginOpensWithACertificate(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Lab")
	d, caLine := certDevice(t, h, grp, "ada-desk")
	ca, _, _, _, err := ssh.ParseAuthorizedKey([]byte(caLine))
	if err != nil || ca.Type() != "ssh-ed25519" || len(strings.Fields(caLine)) != 2 {
		t.Fatalf("CA line %q: %v", caLine, err)
	}
	if got := loginState(t, h, d.id); got != (loginRec{Supported: true, State: "on", Account: "ada", Who: "admins", CAFingerprint: ssh.FingerprintSHA256(ca)}) {
		t.Fatalf("view: %+v", got)
	}
	if a := lastAudit(t, h, "device.login_enable"); a["outcome"] != "success" || a["account"] != "ada" || a["who"] != "admins" {
		t.Fatalf("audit: %v", a)
	}
	// A shared login with SFTP on: the certificate is used instead, and SFTP
	// stays on (ADR-0021 5d: guacd signs in to SFTP with the same certificate).
	sharedPW := "fixture-" + d.id
	h.do("PUT", "/api/v1/devices/"+d.id+"/services/ssh", map[string]any{"remote_port": 22, "username": "shared", "password": sharedPW,
		"options": map[string]string{"enable-sftp": "true", "font-size": "14"}}, 200, nil)

	// Without a passkey nothing changes: the shared login is used.
	if p := params(t, h, 200, second(connectSSH(h, d.id, ""))); p["username"] != "shared" || p["password"] != sharedPW || p["private-key"] != "" || p["public-key"] != "" {
		t.Fatalf("no passkey: user %q, key %t, certificate %t", p["username"], p["private-key"] != "", p["public-key"] != "")
	}

	a := wt.New(wt.ES256)
	settledPasskey(t, h, a, "Ada key")
	st, b := connectSSH(h, d.id, "")
	id, ch, action := stepUpChallenge(t, st, b)
	if action != "session.passkey_login" {
		t.Fatalf("action %q", action)
	}
	confirm(t, h, a, id, ch)
	before := time.Now()
	st, b = connectSSH(h, d.id, "")
	p := params(t, h, st, b)
	if p["username"] != "ada" || p["font-size"] != "14" {
		t.Fatalf("username %q, font size %q", p["username"], p["font-size"])
	}
	for _, k := range []string{"password", "passphrase"} {
		if _, ok := p[k]; ok {
			t.Errorf("%s is in a certificate connection", k)
		}
	}
	if p["enable-sftp"] != "true" {
		t.Errorf("enable-sftp %q in a certificate connection", p["enable-sftp"])
	}
	// Files dropped on the session land in the login's home folder, not in
	// "/" (guacd's default, which the login cannot write).
	if p["sftp-directory"] != "/home/ada" {
		t.Errorf("sftp-directory %q, want /home/ada", p["sftp-directory"])
	}
	key, err := ssh.ParsePrivateKey([]byte(p["private-key"]))
	if err != nil {
		t.Fatal("the private key does not parse")
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(p["public-key"]))
	if err != nil {
		t.Fatal(err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		t.Fatalf("public-key is a %s", pub.Type())
	}
	// What the device's authorized_keys line checks: this CA, this device ID.
	checker := ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), ca.Marshal()) }}
	if !checker.IsUserAuthority(cert.SignatureKey) || checker.CheckCert(d.id, cert) != nil || checker.CheckCert("dev_other1", cert) == nil {
		t.Fatal("the certificate is not one the device would accept, or is good for another device")
	}
	if !bytes.Equal(cert.Key.Marshal(), key.PublicKey().Marshal()) || len(cert.Extensions) != 1 || len(cert.CriticalOptions) != 0 {
		t.Fatalf("certificate: extensions %v, options %v", cert.Extensions, cert.CriticalOptions)
	}
	// Connect token TTL (60 s by default) plus 2 minutes, from 5 minutes ago.
	if end := time.Unix(int64(cert.ValidBefore), 0); end.Before(before.Add(175*time.Second)) || end.After(time.Now().Add(181*time.Second)) {
		t.Fatalf("certificate ends %s from now", time.Until(end))
	}
	at := lastAudit(t, h, "session.open")
	if at["credentials"] != "certificate" || at["account"] != "ada" || at["serial"] != strconv.FormatUint(cert.Serial, 10) {
		t.Fatalf("audit: %v", at)
	}
	if want := "rh:" + meID(h) + ":" + at["connection_id"].(string); cert.KeyId != want {
		t.Fatalf("key ID %q, want %q", cert.KeyId, want)
	}

	// Within the 5 minutes: no second prompt, and another key.
	if p2 := params(t, h, 200, second(connectSSH(h, d.id, "passkey"))); p2["private-key"] == p["private-key"] || p2["public-key"] == p["public-key"] {
		t.Fatal("a key or certificate was reused")
	}
	// "password" is never a certificate, confirmed or not.
	if p := params(t, h, 200, second(connectSSH(h, d.id, "password"))); p["username"] != "shared" || p["public-key"] != "" {
		t.Fatalf("login=password: user %q", p["username"])
	}
	// One's own saved login comes first with auto, and not with passkey.
	h.do("PUT", "/api/v1/me/credentials/"+d.id+"/ssh", map[string]any{"username": "own", "password": sharedPW}, 200, nil)
	if p := params(t, h, 200, second(connectSSH(h, d.id, "auto"))); p["username"] != "own" || p["public-key"] != "" {
		t.Fatalf("own login: user %q", p["username"])
	}
	if p := params(t, h, 200, second(connectSSH(h, d.id, "passkey"))); p["username"] != "ada" || p["password"] != "" {
		t.Fatalf("passkey over own login: user %q", p["username"])
	}
}

func second(_ int, b map[string]any) map[string]any { return b }

// ADR-0021 5d review: SFTP never comes with a read-only session (guacd would
// allow uploads), whatever the login, nor with a connect-anyway to a device
// at risk (its override admits only one connection: SFTP's second login
// would be refused and the whole session fail).
func TestSFTPDroppedForReadOnlyAndConnectAnyway(t *testing.T) {
	h := start(t)
	setPolicy(t, h, "off", 200)
	d, _ := certDevice(t, h, newGroup(t, h, "Lab"), "ada-desk")
	put := func(opts map[string]string) {
		h.do("PUT", "/api/v1/devices/"+d.id+"/services/ssh", map[string]any{"remote_port": 22, "username": "shared", "password": "fixture-" + d.id,
			"options": opts}, 200, nil)
	}
	put(map[string]string{"enable-sftp": "true", "read-only": "true"})
	if p := params(t, h, 200, second(connectSSH(h, d.id, "password"))); p["enable-sftp"] != "" || p["read-only"] != "true" {
		t.Fatalf("read-only password session: sftp %q, read-only %q", p["enable-sftp"], p["read-only"])
	}
	a := wt.New(wt.ES256)
	settledPasskey(t, h, a, "Ada key")
	st, b := connectSSH(h, d.id, "passkey")
	if st == 403 {
		id, ch, _ := stepUpChallenge(t, st, b)
		confirm(t, h, a, id, ch)
		st, b = connectSSH(h, d.id, "passkey")
	}
	if p := params(t, h, st, b); p["enable-sftp"] != "" || p["public-key"] == "" {
		t.Fatalf("read-only certificate session: sftp %q", p["enable-sftp"])
	}
	if ev := lastAudit(t, h, "session.open"); ev["sftp_dropped"] != "read_only" {
		t.Fatalf("audit: %v", ev)
	}

	put(map[string]string{"enable-sftp": "true"})
	if p := params(t, h, 200, second(connectSSH(h, d.id, "password"))); p["enable-sftp"] != "true" {
		t.Fatalf("a plain session lost SFTP: %q", p["enable-sftp"])
	}
	h.do("POST", "/api/v1/devices/"+d.id+"/posture/quarantine", map[string]any{"note": "testing"}, 200, nil)
	st, b = h.call("POST", "/api/v1/devices/"+d.id+"/connect", map[string]any{"service": "ssh", "login": "password", "posture_override": true})
	if st == 403 && code(b) == "STEPUP_REQUIRED" {
		id, ch, _ := stepUpChallenge(t, st, b)
		confirm(t, h, a, id, ch)
		st, b = h.call("POST", "/api/v1/devices/"+d.id+"/connect", map[string]any{"service": "ssh", "login": "password", "posture_override": true})
	}
	if p := params(t, h, st, b); p["enable-sftp"] != "" {
		t.Fatalf("connect anyway kept SFTP: %q", p["enable-sftp"])
	}
	if ev := lastAudit(t, h, "session.open"); ev["sftp_dropped"] != "posture_override" || ev["posture_override"] != true {
		t.Fatalf("audit: %v", ev)
	}
}

// The step-up policy and RH_STEPUP_RECOVERY can switch other confirmations
// off; never this one.
func TestPasskeyLoginIsConfirmedWhateverThePolicy(t *testing.T) {
	h := startWith(t, map[string]string{"RH_STEPUP_RECOVERY": "ada-recovery-1"})
	d, _ := certDevice(t, h, newGroup(t, h, "Lab"), "ada-desk")
	st, b := connectSSH(h, d.id, "passkey")
	wantRefusal(t, "no passkey", st, b, 403, "STEPUP_NO_PASSKEY")
	settledPasskey(t, h, wt.New(wt.ES256), "Ada key")
	setPolicy(t, h, "off", 200)
	if su := meStepUp(t, h); su["recovery"] != true || su["need"] != "none" {
		t.Fatalf("not in recovery with the policy off: %v", su)
	}
	for _, login := range []string{"", "auto", "passkey"} {
		st, b := connectSSH(h, d.id, login)
		stepUpChallenge(t, st, b)
	}
	if n := auditCountOutcome(h, "session.open", "success"); n != 0 {
		t.Fatalf("%d sessions opened without a confirmation", n)
	}
}

// A stolen session can often add its own passkey without any confirmation
// (the first one, policy off, operators under "admins", recovery). Such a key
// must not open a shell, whatever it can confirm otherwise.
func TestPasskeyLoginNotWithAPasskeyJustAdded(t *testing.T) {
	const tooNew = "PASSKEY_TOO_NEW"
	for _, tc := range []struct {
		name, policy string
		operator     bool
		recovery     bool
	}{{name: "policy off", policy: "off"}, {name: "operator under admins", policy: "admins", operator: true}, {name: "recovery", policy: "admins", recovery: true}} {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{}
			if tc.recovery {
				env["RH_STEPUP_RECOVERY"] = "ada-recovery-1"
			}
			h := startWith(t, env)
			grp := newGroup(t, h, "Lab")
			d, _ := certDevice(t, h, grp, "ada-desk")
			h.do("PUT", "/api/v1/devices/"+d.id+"/passkey-login", map[string]any{"who": "operators"}, 200, nil)
			setPolicy(t, h, tc.policy, 200)
			u := h
			if tc.operator {
				uid := storeUser(t, h, "usr_op0001", "op@example.com", "operator")
				if err := h.app.Store.Update(func(st *model.State) error { st.Users[uid].GroupIDs = []string{grp}; return nil }); err != nil {
					t.Fatal(err)
				}
				u = h.as(uid)
			}

			// The first passkey ever.
			first := wt.New(wt.ES256)
			registerPasskey(t, u, first, "First")
			st, b := connectSSH(u, d.id, "passkey")
			wantRefusal(t, "a first passkey", st, b, 403, tooNew)
			if p := params(t, h, 200, second(connectSSH(u, d.id, "auto"))); p["public-key"] != "" {
				t.Fatal("auto made a certificate for a passkey just added")
			}
			// It settles; then the thief adds another without being asked.
			if err := h.app.Store.Update(func(st *model.State) error {
				for _, p := range st.Passkeys {
					p.CreatedAt = time.Now().Add(-25 * time.Hour)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			thief := wt.New(wt.ES256)
			registerPasskey(t, u, thief, "Thief")
			st, b = connectSSH(u, d.id, "passkey")
			id, ch, _ := stepUpChallenge(t, st, b)
			if allow := b["stepup"].(map[string]any)["public_key"].(map[string]any)["allowCredentials"].([]any); len(allow) != 1 || allow[0].(map[string]any)["id"] != b64u.EncodeToString(first.CredID) {
				t.Fatalf("the challenge offers %d passkeys, want only the old one", len(allow))
			}
			confirm(t, u, thief, id, ch) // a valid answer, for other actions
			st, b = connectSSH(u, d.id, "passkey")
			id, ch, _ = stepUpChallenge(t, st, b) // and still not for this one
			if n := auditCountOutcome(h, "session.open", "success"); n != 1 {
				t.Fatalf("%d sessions opened, want only the one without a certificate", n)
			}
			confirm(t, u, first, id, ch)
			st, b = connectSSH(u, d.id, "passkey")
			if p := params(t, h, st, b); p["public-key"] == "" {
				t.Fatal("the old passkey did not work")
			}
		})
	}
}

func TestPasskeyLoginWhoMayUseIt(t *testing.T) {
	h := start(t)
	grp, other := newGroup(t, h, "Lab"), newGroup(t, h, "Other")
	d, _ := certDevice(t, h, grp, "ada-desk")
	path := "/api/v1/devices/" + d.id + "/passkey-login"
	user := func(name, role, group string) *harness {
		uid := storeUser(t, h, "usr_"+name+"0001", name+"@example.com", role)
		if err := h.app.Store.Update(func(st *model.State) error { st.Users[uid].GroupIDs = []string{group}; return nil }); err != nil {
			t.Fatal(err)
		}
		return h.as(uid)
	}
	op, viewer, outsider := user("op", "operator", grp), user("viewer", "viewer", grp), user("outsider", "operator", other)
	key := wt.New(wt.ES256)
	settledPasskey(t, op, key, "Op key")
	settledPasskey(t, viewer, wt.New(wt.ES256), "Viewer key")
	settledPasskey(t, outsider, wt.New(wt.ES256), "Outsider key")

	refused := func(what string, u *harness, wantStatus int, wantCode string) {
		t.Helper()
		st, b := connectSSH(u, d.id, "passkey")
		wantRefusal(t, what, st, b, wantStatus, wantCode)
	}
	refused("operator while admins only", op, 403, "AUTH_FORBIDDEN")
	refused("another group", outsider, 404, "DEVICE_NOT_FOUND")
	if st, _ := connectSSH(viewer, d.id, "passkey"); st != 403 && st != 404 {
		t.Errorf("viewer: %d", st)
	}
	// auto: an operator who may not use it simply gets the prompt, as before.
	if p := params(t, h, 200, second(connectSSH(op, d.id, ""))); p["public-key"] != "" || p["private-key"] != "" {
		t.Fatal("an operator got a certificate while admins only")
	}

	// Only admins change the setting; other groups see nothing.
	for what, c := range map[string]struct {
		u    *harness
		want int
	}{"operator": {op, 403}, "viewer": {viewer, 403}, "another group": {outsider, 404}} {
		if st, b := c.u.call("PUT", path, map[string]any{"who": "operators"}); st != c.want || code(b) == "STEPUP_REQUIRED" {
			t.Errorf("%s sets who: %d %s", what, st, code(b))
		}
	}
	h.do("PUT", path, map[string]any{"who": "everyone"}, 400, nil)
	h.do("PUT", path, map[string]any{}, 400, nil)
	adminKey := wt.New(wt.ES256)
	settledPasskey(t, h, adminKey, "Ada key")
	st, b := h.call("PUT", path, map[string]any{"who": "operators"})
	id, ch, action := stepUpChallenge(t, st, b)
	if action != "device.login_policy" || loginState(t, h, d.id).Who != "admins" {
		t.Fatalf("action %q, or changed before confirming", action)
	}
	confirm(t, h, adminKey, id, ch)
	h.do("PUT", path, map[string]any{"who": "operators"}, 200, nil)
	h.do("PUT", path, map[string]any{"who": "operators"}, 200, nil) // no change, no second record
	if n := auditCountOutcome(h, "device.login_policy", "success"); n != 1 {
		t.Fatalf("%d policy records", n)
	}

	st, b = connectSSH(op, d.id, "passkey")
	id, ch, _ = stepUpChallenge(t, st, b)
	confirm(t, op, key, id, ch)
	st, b = connectSSH(op, d.id, "passkey")
	if p := params(t, h, st, b); p["username"] != "ada" || p["public-key"] == "" {
		t.Fatal("an allowed operator got no certificate")
	}
	refused("another group while operators may", outsider, 404, "DEVICE_NOT_FOUND")

	// Narrowing it again stops the operator at once, confirmation or not.
	h.do("PUT", path, map[string]any{"who": "admins"}, 200, nil)
	refused("operator after narrowing", op, 403, "AUTH_FORBIDDEN")
}

// Everything that cannot work is said before a passkey prompt, and "passkey"
// never turns into a password.
func TestPasskeyLoginRefusalsComeBeforeThePrompt(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Lab")
	settledPasskey(t, h, wt.New(wt.ES256), "Ada key")
	refused := func(what, id string, wantStatus int, wantCode string) {
		t.Helper()
		st, b := connectSSH(h, id, "passkey")
		wantRefusal(t, what, st, b, wantStatus, wantCode)
	}
	h.app.API.StepUp.RevokeSession(sessionSID(t, h))

	// enrollTaskDevice creates a code, which is itself a confirmed action.
	setPolicy(t, h, "admins", 200)
	enroll := func(name string) *taskDevice {
		h.app.Store.Update(func(st *model.State) error { st.Settings.StepUpPolicy = "off"; return nil }) //nolint:errcheck // checked by the enrollment
		return enrollTaskDevice(t, h, grp, name, "")
	}
	d := enroll("ada-desk")
	refused("offline", d.id, 409, "DEVICE_OFFLINE")
	d.online(t, h, "agent v2 os=linux login=ada")
	refused("never turned on", d.id, 409, "PASSKEY_LOGIN_UNAVAILABLE")
	st, b := h.call("PUT", "/api/v1/devices/"+d.id+"/passkey-login", map[string]any{"who": "admins"})
	wantRefusal(t, "turning it on from the console", st, b, 409, "PASSKEY_LOGIN_UNAVAILABLE")
	refused("unknown device", "dev_nosuch0001", 404, "DEVICE_NOT_FOUND")
	st, b = h.call("POST", "/api/v1/devices/"+d.id+"/connect", map[string]any{"service": "rdp", "login": "passkey"})
	wantRefusal(t, "RDP with a passkey", st, b, 400, "VALIDATION_FAILED")
	st, b = connectSSH(h, d.id, "magic")
	wantRefusal(t, "unknown login", st, b, 400, "VALIDATION_FAILED")

	// Turned on for one account, while the live tunnel names another or none.
	if _, stderr, err := d.loginCmd(h, "login-ca v1 enable bob"); err != nil {
		t.Fatalf("enable: %q %v", stderr, err)
	}
	refused("account mismatch", d.id, 409, "PASSKEY_LOGIN_UNAVAILABLE")
	if s := loginState(t, h, d.id); s.State != "waiting" || s.Account != "bob" {
		t.Fatalf("view: %+v", s)
	}
	if p := params(t, h, 200, second(connectSSH(h, d.id, "auto"))); p["public-key"] != "" {
		t.Fatal("auto made a certificate the device did not confirm")
	}
	d.online(t, h, "agent v2 os=linux")
	refused("no account reported", d.id, 409, "PASSKEY_LOGIN_UNAVAILABLE")
	d.online(t, h, "agent v1 os=linux login=bob")
	refused("an agent v1 device", d.id, 409, "PASSKEY_LOGIN_UNAVAILABLE")
	d.online(t, h, "agent v2 os=linux login=bob")
	st, b = connectSSH(h, d.id, "passkey")
	stepUpChallenge(t, st, b) // now it would work

	h.do("POST", "/api/v1/devices/"+d.id+"/disable", nil, 200, nil)
	refused("disabled", d.id, 409, "DEVICE_DISABLED")
}

func TestPasskeyLoginEnableIsTheDevicesOwn(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Lab")
	d, first := certDevice(t, h, grp, "ada-desk")
	d2, otherCA := certDevice(t, h, grp, "bob-desk")
	if first == otherCA {
		t.Fatal("two devices share a CA")
	}
	var sealed string
	h.app.Store.View(func(st *model.State) { sealed = st.Devices[d.id].LoginCASealed })
	if sealed == "" || strings.Contains(sealed, "PRIVATE KEY") {
		t.Fatal("the CA key is not sealed")
	}
	// Another device's sealed key does not open here: it is bound to its device.
	if err := h.app.Store.Update(func(st *model.State) error {
		st.Devices[d2.id].LoginCASealed = sealed
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a := wt.New(wt.ES256)
	settledPasskey(t, h, a, "Ada key")
	st, b := connectSSH(h, d2.id, "passkey")
	id, ch, _ := stepUpChallenge(t, st, b)
	confirm(t, h, a, id, ch)
	st, b = connectSSH(h, d2.id, "passkey")
	wantRefusal(t, "a CA key moved to another device", st, b, 500, "INTERNAL")

	// The key is in no answer: the device, the list, the audit trail.
	for _, path := range []string{"/api/v1/devices/" + d.id, "/api/v1/devices", "/api/v1/audit?page_size=500"} {
		req, _ := http.NewRequest("GET", h.srv.URL+path, nil)
		res, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 200 || bytes.Contains(raw, []byte(sealed)) || bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(raw, []byte("login_ca_sealed")) {
			t.Errorf("%s: %d, or it carries the CA key", path, res.StatusCode)
		}
	}

	// Enabling again replaces the CA and keeps who; another account resets who.
	h.do("PUT", "/api/v1/devices/"+d.id+"/passkey-login", map[string]any{"who": "operators"}, 200, nil)
	again, _, err := d.loginCmd(h, "login-ca v1 enable ada")
	if err != nil || strings.TrimSpace(again) == first {
		t.Fatalf("enable again: %v, same key %t", err, strings.TrimSpace(again) == first)
	}
	// The live tunnel's word was about the old CA: not "on" until it reconnects.
	if s := loginState(t, h, d.id); s.Who != "operators" || s.State != "waiting" {
		t.Fatalf("after enabling again: %+v", s)
	}
	d.online(t, h, "agent v2 os=linux login=ada")
	if s := loginState(t, h, d.id); s.State != "on" {
		t.Fatalf("after reconnecting: %+v", s)
	}
	if _, _, err := d.loginCmd(h, "login-ca v1 enable bob"); err != nil {
		t.Fatal(err)
	}
	if s := loginState(t, h, d.id); s.Who != "admins" || s.Account != "bob" || s.State != "waiting" {
		t.Fatalf("after another account: %+v", s)
	}
	// root, in any case, and devices that cannot have it.
	if _, stderr, err := d.loginCmd(h, "login-ca v1 enable Root"); err == nil || !strings.Contains(stderr, "root is never allowed") {
		t.Fatalf("root: %q %v", stderr, err)
	}
	for what, change := range map[string]func(*model.Device){
		"per-user install": func(x *model.Device) { x.InstallScope = "user" },
		"windows":          func(x *model.Device) { x.InstallScope, x.OS = "system", "windows" },
	} {
		_ = h.app.Store.Update(func(st *model.State) error { change(st.Devices[d2.id]); return nil })
		if _, stderr, err := d2.loginCmd(h, "login-ca v1 enable ada"); err == nil || !strings.Contains(stderr, "system-wide install") {
			t.Errorf("%s: %q %v", what, stderr, err)
		}
		if s := loginState(t, h, d2.id); s.Supported || s.State != "waiting" {
			t.Errorf("%s: %+v", what, s)
		}
	}
}

func TestPasskeyLoginOffDeletesTheKey(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Lab")
	d, _ := certDevice(t, h, grp, "ada-desk")
	gone := func(what string) {
		t.Helper()
		var x model.Device
		h.app.Store.View(func(st *model.State) { x = *st.Devices[d.id] })
		if x.LoginCASealed != "" || x.LoginCAPublic != "" || x.LoginAccount != "" || x.LoginEnabledAt != nil {
			t.Fatalf("%s: the CA is still stored", what)
		}
		if s := loginState(t, h, d.id); s != (loginRec{Supported: true, State: "off", Who: "off"}) {
			t.Fatalf("%s: %+v", what, s)
		}
	}
	// From the console.
	h.do("PUT", "/api/v1/devices/"+d.id+"/passkey-login", map[string]any{"who": "off"}, 200, nil)
	gone("console")
	if a := lastAudit(t, h, "device.login_policy"); a["who"] != "off" || a["was"] != "admins" {
		t.Fatalf("audit: %v", a)
	}
	st, b := connectSSH(h, d.id, "passkey")
	wantRefusal(t, "after off", st, b, 409, "PASSKEY_LOGIN_UNAVAILABLE")
	// From the device; a second time there is nothing to do or to audit.
	for _, cmd := range []string{"login-ca v1 enable ada", "login-ca v1 disable", "login-ca v1 disable"} {
		if _, stderr, err := d.loginCmd(h, cmd); err != nil {
			t.Fatalf("%s: %q %v", cmd, stderr, err)
		}
	}
	gone("device")
	if n := auditCountOutcome(h, "device.login_disable", "success"); n != 1 {
		t.Fatalf("%d disable records", n)
	}
	// Deleting the device leaves nothing behind in the state file.
	if _, _, err := d.loginCmd(h, "login-ca v1 enable ada"); err != nil {
		t.Fatal(err)
	}
	var sealed string
	h.app.Store.View(func(st *model.State) { sealed = st.Devices[d.id].LoginCASealed })
	h.do("DELETE", "/api/v1/devices/"+d.id, nil, 204, nil)
	h.app.Store.View(func(st *model.State) {
		if raw, _ := json.Marshal(st); sealed == "" || bytes.Contains(raw, []byte(sealed)) {
			t.Fatal("the CA key outlived its device")
		}
	})
}
