// Moving saved logins to a machine that was enrolled again (ADR-0017): what
// moves, for whom, that Connect then uses it, and every refusal.
//
// @kind:integration
// @feature:devices
package integration

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/model"
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

// enrollOffline enrolls a machine reporting hostname that never connects.
func enrollOffline(t *testing.T, h *harness, groupID, name, hostname string, kinds ...string) string {
	t.Helper()
	var enr struct{ Data struct{ Code string } }
	h.do("POST", "/api/v1/enrollments", map[string]any{"name": name, "group_id": groupID}, 201, &enr)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	svcs := []map[string]any{}
	for _, k := range kinds {
		svcs = append(svcs, map[string]any{"kind": k, "remote_port": model.DefaultRemotePort[k]})
	}
	var res struct {
		Data struct {
			DeviceID string `json:"device_id"`
		}
	}
	h.do("POST", "/api/v1/enroll", map[string]any{"code": enr.Data.Code, "public_key": string(ssh.MarshalAuthorizedKey(sp)), "hostname": hostname, "os": "linux", "services": svcs}, 201, &res)
	return res.Data.DeviceID
}

type moveSource struct {
	DeviceID string `json:"device_id"`
	Blocked  string
	Logins   []struct{ Service, Scope, Username, Stays string }
}

func loginMoves(h *harness, id string) []moveSource {
	h.t.Helper()
	var out struct{ Data []moveSource }
	h.do("GET", "/api/v1/devices/"+id+"/login-moves", nil, 200, &out)
	return out.Data
}

func saveLogin(h *harness, id, kind, user, pw string) {
	h.t.Helper()
	h.do("PUT", "/api/v1/me/credentials/"+id+"/"+kind, map[string]any{"username": user, "password": pw}, 200, nil)
}

// connectLogin opens id over ssh and returns the login Guacamole is sent.
func connectLogin(t *testing.T, h *harness, id string) (string, string) {
	t.Helper()
	var conn struct{ Data struct{ URL string } }
	h.do("POST", "/api/v1/devices/"+id+"/connect", map[string]any{"service": "ssh"}, 200, &conn)
	for _, c := range openBlob(t, h, conn.Data.URL).Connections {
		return c.Parameters["username"], c.Parameters["password"]
	}
	t.Fatal("no connection in the link")
	return "", ""
}

// person adds a user of role in groups and signs in as them.
func person(h *harness, email, role string, groups ...string) *harness {
	h.t.Helper()
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": email, "role": role, "group_ids": groups}, 201, &u)
	return h.as(u.Data.ID)
}

func TestMoveLoginsToAReenrolledMachine(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Lab")
	old := enrollOffline(t, h, grp, "box-old", "shared-box", "ssh", "rdp")
	alice, bob := person(h, "alice@example.com", "operator", grp), person(h, "bob@example.com", "operator", grp)
	pwAlice, pwBob, pwShared := "alice-"+old, "bob-"+old, "shared-"+old // throwaway, made per run
	saveLogin(alice, old, "ssh", "alice", pwAlice)
	saveLogin(alice, old, "rdp", "alice", pwAlice)
	saveLogin(bob, old, "ssh", "bob", pwBob)
	h.do("PUT", "/api/v1/devices/"+old+"/services/ssh", map[string]any{"remote_port": 22, "username": "svc", "password": pwShared, "options": map[string]string{"font-size": "14"}}, 200, nil)

	id := enrollOnline(t, h, grp) // the same machine, enrolled again; ssh only
	src := loginMoves(alice, id)
	if len(src) != 1 || src[0].DeviceID != old || src[0].Blocked != "" || len(src[0].Logins) != 2 { // never the shared one: alice is an operator
		t.Fatalf("offer: %+v", src)
	}
	if loginMoves(alice, old) == nil || len(loginMoves(alice, old)) != 0 {
		t.Fatal("the older entry offers logins from the newer one")
	}

	var res struct{ Data json.RawMessage }
	alice.do("POST", "/api/v1/devices/"+id+"/login-moves", map[string]any{"from": old}, 200, &res)
	body := string(res.Data)
	if strings.Contains(body, pwAlice) || strings.Contains(body, pwShared) || strings.Contains(strings.ToLower(body), "sealed") {
		t.Fatal("the answer carries a secret")
	}
	var moved struct {
		Moved, Stayed []struct{ Service, Scope, Stays string }
	}
	if err := json.Unmarshal(res.Data, &moved); err != nil {
		t.Fatal(err)
	}
	if len(moved.Moved) != 1 || moved.Moved[0].Scope != "personal" || len(moved.Stayed) != 1 || moved.Stayed[0].Service != "rdp" || moved.Stayed[0].Stays != "NO_SERVICE" {
		t.Fatalf("result: %+v", moved)
	}

	// An operator could have enrolled a machine of their own under this name, so
	// the shared password they can use but not read is the admin's to move.
	bob.do("DELETE", "/api/v1/me/credentials/"+old+"/ssh", nil, 204, nil)
	if st, b := bob.call("POST", "/api/v1/devices/"+id+"/login-moves", map[string]any{"from": old}); st != 409 || code(b) != "LOGIN_MOVE_REFUSED" {
		t.Fatalf("an operator moving the shared login: %d %v", st, b)
	}
	saveLogin(bob, old, "ssh", "bob", pwBob)
	h.app.Store.View(func(st *model.State) {
		if st.Devices[old].Service("ssh").CredentialSealed == "" || st.Devices[id].Service("ssh").CredentialSealed != "" {
			t.Fatal("an operator moved the shared login")
		}
	})
	h.do("POST", "/api/v1/devices/"+id+"/login-moves", map[string]any{"from": old}, 200, nil)

	// Connect on the new entry sends each person the right login.
	if u, p := connectLogin(t, alice, id); u != "alice" || p != pwAlice {
		t.Errorf("alice connects as %q, right password: %v", u, p == pwAlice)
	}
	if u, p := connectLogin(t, bob, id); u != "svc" || p != pwShared {
		t.Errorf("bob connects as %q, right password: %v", u, p == pwShared)
	}
	// Moved, not copied; bob's own login is his to move.
	h.app.Store.View(func(st *model.State) {
		if sv := st.Devices[old].Service("ssh"); sv.Username != "" || sv.CredentialSealed != "" {
			t.Error("the shared login is still on the old entry")
		}
		if got := st.Devices[id].Service("ssh").Options["font-size"]; got != "14" {
			t.Errorf("options did not come along: %q", got)
		}
		n := map[string]int{}
		for _, c := range st.Credentials {
			n[c.DeviceID+"/"+c.Service+"/"+c.Username]++
		}
		if len(n) != 3 || n[id+"/ssh/alice"] != 1 || n[old+"/rdp/alice"] != 1 || n[old+"/ssh/bob"] != 1 {
			t.Errorf("personal logins: %v", n)
		}
	})
	if n := auditCountOutcome(h, "device.logins_move", "success"); n != 2 {
		t.Fatalf("recorded %d times", n)
	}
	at := lastAudit(t, h, "device.logins_move")
	b, _ := json.Marshal(at)
	if at["from_device_id"] != old || strings.Contains(string(b), pwAlice) || strings.Contains(string(b), "svc") {
		t.Errorf("audit record: %s", b)
	}

	bob.do("POST", "/api/v1/devices/"+id+"/login-moves", map[string]any{"from": old}, 200, nil)
	if u, p := connectLogin(t, bob, id); u != "bob" || p != pwBob {
		t.Errorf("bob connects as %q after moving, right password: %v", u, p == pwBob)
	}
}

func TestMoveLoginsCarriesAPrivateKey(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Lab")
	old := enrollOffline(t, h, grp, "box-old", "shared-box", "ssh")
	key := "-----BEGIN OPENSSH PRIVATE KEY-----\nbm90IGEga2V5\n-----END OPENSSH PRIVATE KEY-----"
	h.do("PUT", "/api/v1/me/credentials/"+old+"/ssh", map[string]any{"username": "ada", "private_key": key, "password": "phrase"}, 200, nil)
	id := enrollOnline(t, h, grp)
	h.do("POST", "/api/v1/devices/"+id+"/login-moves", map[string]any{"from": old}, 200, nil)
	var conn struct{ Data struct{ URL string } }
	h.do("POST", "/api/v1/devices/"+id+"/connect", map[string]any{"service": "ssh"}, 200, &conn)
	for _, c := range openBlob(t, h, conn.Data.URL).Connections {
		if strings.TrimSpace(c.Parameters["private-key"]) != key || c.Parameters["passphrase"] != "phrase" {
			t.Fatal("the key or its passphrase did not come along")
		}
	}
}

func TestMoveLoginsRefusals(t *testing.T) {
	h := start(t)
	grp, hr := newGroup(t, h, "Lab"), newGroup(t, h, "HR")
	old := enrollOffline(t, h, grp, "box-old", "box", "ssh", "rdp")
	stranger := enrollOffline(t, h, grp, "other-box", "other", "ssh")
	hrOld := enrollOffline(t, h, hr, "hr-old", "box", "ssh")
	live := enrollOnline(t, h, grp)                                   // hostname shared-box, connected
	claims := enrollOffline(t, h, grp, "claims", "shared-box", "ssh") // claims a connected machine's name
	id := enrollOffline(t, h, grp, "box-new", "box", "ssh", "rdp")

	op, viewer := person(h, "op@example.com", "operator", grp), person(h, "v@example.com", "viewer", grp, hr)
	outsider := person(h, "hr@example.com", "operator", hr)
	for _, d := range []string{old, stranger, live, id} {
		saveLogin(op, d, "ssh", "op", "x-"+d)
	}
	saveLogin(h, hrOld, "ssh", "hr", "x-"+hrOld)

	snapshot := func() string {
		var b []byte
		h.app.Store.View(func(st *model.State) {
			svc := map[string]any{}
			for k, d := range st.Devices {
				svc[k] = d.Services
			}
			b, _ = json.Marshal([]any{svc, st.Credentials})
		})
		return string(b)
	}
	refuse := func(what string, who *harness, to, from string, status int, wantCode string) {
		t.Helper()
		before := snapshot()
		st, b := who.call("POST", "/api/v1/devices/"+to+"/login-moves", map[string]any{"from": from})
		if st != status || code(b) != wantCode {
			t.Errorf("%s: got %d %v, want %d %s", what, st, b, status, wantCode)
		}
		if snapshot() != before {
			t.Errorf("%s: something changed", what)
		}
	}
	const refused = "LOGIN_MOVE_REFUSED"
	refuse("no from", op, id, "", 400, "VALIDATION_FAILED")
	refuse("unknown old entry", op, id, "dev_doesnotexist0001", 404, "DEVICE_NOT_FOUND")
	refuse("old entry in a group they are not in", op, id, hrOld, 404, "DEVICE_NOT_FOUND")
	refuse("new entry in a group they are not in", outsider, id, hrOld, 404, "DEVICE_NOT_FOUND")
	refuse("a viewer", viewer, id, old, 403, "AUTH_FORBIDDEN")
	refuse("another group, as admin", h, id, hrOld, 409, refused)
	refuse("another machine", op, id, stranger, 409, refused)
	refuse("onto itself", op, id, id, 409, refused)
	refuse("backward, to the older entry", op, old, id, 409, refused)
	refuse("the old entry is connected", op, claims, live, 409, refused)
	// Connected for hours: its last login is long past, so only its live tunnel says so.
	h.app.Devices.StartedAt = time.Now().Add(-48 * time.Hour)
	if err := h.app.Store.Update(func(st *model.State) error {
		st.Devices[live].LastSeenAt = time.Now().Add(-24 * time.Hour)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	refuse("the old entry has been connected for hours", op, claims, live, 409, refused)
	refuse("the new entry has its own login", op, id, old, 409, refused)
	if src := loginMoves(op, claims); len(src) != 1 || src[0].Blocked == "" {
		t.Errorf("a connected old entry must be shown as blocked: %+v", src)
	}
	viewer.do("GET", "/api/v1/devices/"+id+"/login-moves", nil, 403, nil)
	outsider.do("GET", "/api/v1/devices/"+id+"/login-moves", nil, 404, nil)

	// Free the new entry's login: now it would move, until a status forbids it.
	op.do("DELETE", "/api/v1/me/credentials/"+id+"/ssh", nil, 204, nil)
	if src := loginMoves(op, id); len(src) != 1 || src[0].Blocked != "" || src[0].Logins[0].Stays != "" {
		t.Fatalf("offer: %+v", src)
	}
	for _, d := range []string{old, id} {
		h.do("POST", "/api/v1/devices/"+d+"/disable", nil, 200, nil)
		refuse("disabled "+d, op, id, old, 409, refused)
		h.do("POST", "/api/v1/devices/"+d+"/enable", nil, 200, nil)
	}
	h.do("POST", "/api/v1/devices/"+id+"/posture/quarantine", map[string]any{"note": "test"}, 200, nil)
	refuse("the new entry is at risk", op, id, old, 409, refused)
	if n := auditCountOutcome(h, "device.logins_move", "success"); n != 0 {
		t.Errorf("%d moves recorded as done", n)
	}
	if n := auditCountOutcome(h, "device.logins_move", "denied"); n != 4 {
		t.Errorf("%d denials recorded, want 4", n)
	}
}

// A login is not moved from an RDP service whose certificate is verified to
// one that accepts any certificate.
func TestMoveLoginsKeepsCertificateChecking(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Lab")
	old := enrollOffline(t, h, grp, "pc-old", "pc", "rdp")
	saveLogin(h, old, "rdp", "ada", "x-"+old)
	h.do("PUT", "/api/v1/devices/"+old+"/services/rdp/certificate", map[string]any{"mode": "verify", "fingerprint": strings.Repeat("ab", 32)}, 200, nil)
	id := enrollOffline(t, h, grp, "pc-new", "pc", "rdp")
	h.do("PUT", "/api/v1/devices/"+id+"/services/rdp/certificate", map[string]any{"mode": "ignore", "fingerprint": ""}, 200, nil)
	if src := loginMoves(h, id); len(src) != 1 || src[0].Logins[0].Stays != "CERTIFICATE" {
		t.Fatalf("offer: %+v", src)
	}
	h.do("POST", "/api/v1/devices/"+id+"/login-moves", map[string]any{"from": old}, 409, nil)
	h.do("PUT", "/api/v1/devices/"+id+"/services/rdp/certificate", map[string]any{"mode": "verify", "fingerprint": ""}, 200, nil)
	h.do("POST", "/api/v1/devices/"+id+"/login-moves", map[string]any{"from": old}, 200, nil)
}

func TestMoveLoginsAsksForAPasskey(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Lab")
	old := enrollOffline(t, h, grp, "box-old", "box", "ssh")
	saveLogin(h, old, "ssh", "ada", "x-"+old)
	id := enrollOffline(t, h, grp, "box-new", "box", "ssh")
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")

	path := "/api/v1/devices/" + id + "/login-moves"
	h.do("POST", path, map[string]any{"from": "dev_doesnotexist0001"}, 404, nil) // before any prompt
	st, b := h.call("POST", path, map[string]any{"from": old})
	chID, ch, action := stepUpChallenge(t, st, b)
	if action != "device.logins_move" || len(loginMoves(h, id)) != 1 {
		t.Fatalf("action %q, or moved before confirming", action)
	}
	confirm(t, h, a, chID, ch)
	h.do("POST", path, map[string]any{"from": old}, 200, nil)
	if len(loginMoves(h, id)) != 0 {
		t.Fatal("still offered after the move")
	}
}

// Making a connected machine reconnect (any operator may) does not open a
// moment in which its logins can be taken.
func TestMoveLoginsNotJustAfterADrop(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Lab")
	live := enrollOnline(t, h, grp)
	op := person(h, "op@example.com", "operator", grp)
	saveLogin(op, live, "ssh", "op", "x-"+live)
	id := enrollOffline(t, h, grp, "claims", "shared-box", "ssh")
	op.do("POST", "/api/v1/devices/"+live+"/reconnect", nil, 202, nil)
	waitFor(t, "the tunnel to close", func() bool { return !h.app.Tunnel.Online(live) })
	if st, b := op.call("POST", "/api/v1/devices/"+id+"/login-moves", map[string]any{"from": live}); st != 409 || code(b) != "LOGIN_MOVE_REFUSED" {
		t.Fatalf("moved right after a drop: %d %v", st, b)
	}
}
