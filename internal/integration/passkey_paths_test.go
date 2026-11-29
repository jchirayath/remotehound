// Passkey step-up (ADR-0009): every path to the same damage is gated, and the
// edges (a second passkey begun before the first, passkeys of an old address,
// cross-site GETs) behave.
//
// @kind:integration
// @feature:passkeys
package integration

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

func TestStepUpCoversEveryPathToTheSameDamage(t *testing.T) {
	h, _ := startWithFirewall(t)
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")

	// An admin nobody has signed in as yet: re-pointing their email would let
	// the next sign-in with that address become admin.
	invited := storeUser(t, h, "usr_invitedadmin0001", "ada.invited@example.com", model.RoleAdmin)
	etagOf := func(id string) string {
		var u struct{ Data struct{ ETag string } }
		h.do("GET", "/api/v1/users/"+id, nil, 200, &u)
		return u.Data.ETag
	}
	st, b := h.call("PATCH", "/api/v1/users/"+invited, map[string]any{"email": "thief@example.com"}, "If-Match", etagOf(invited))
	if _, _, action := stepUpChallenge(t, st, b); action != "user.role" {
		t.Fatalf("email re-point: action %q", action)
	}
	// Re-enabling a disabled admin.
	gone := storeUser(t, h, "usr_disabledadmin001", "ada.left@example.com", model.RoleAdmin)
	_ = h.app.Store.Update(func(s *model.State) error { s.Users[gone].Disabled = true; return nil })
	st, b = h.call("PATCH", "/api/v1/users/"+gone, map[string]any{"disabled": false}, "If-Match", etagOf(gone))
	stepUpChallenge(t, st, b)
	// A display-name edit is not dangerous.
	h.do("PATCH", "/api/v1/users/"+gone, map[string]any{"display_name": "Ada (left)"}, 200, nil, "If-Match", etagOf(gone))

	// Firewall: adding an entry and changing what one allows are gated; a label edit is not.
	st, b = h.call("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "203.0.113.9", "profiles": []string{"tunnel"}, "label": "Ada home"})
	id, ch, action := stepUpChallenge(t, st, b)
	if action != "firewall.entry_create" {
		t.Fatalf("action %q", action)
	}
	confirm(t, h, a, id, ch)
	var e fwEntry
	h.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "203.0.113.9", "profiles": []string{"tunnel"}, "label": "Ada home"}, 201, &e)
	h.app.API.StepUp.RevokeSession(sessionSID(t, h))
	h.do("PATCH", "/api/v1/firewall/entries/"+e.Data.ID, map[string]any{"label": "Ada's home"}, 200, &e, "If-Match", e.Data.ETag)
	st, b = h.call("PATCH", "/api/v1/firewall/entries/"+e.Data.ID, map[string]any{"cidr": "192.0.2.1"}, "If-Match", e.Data.ETag)
	if _, _, action := stepUpChallenge(t, st, b); action != "firewall.entry_change" {
		t.Fatalf("action %q", action)
	}
	st, b = h.call("PATCH", "/api/v1/firewall/entries/"+e.Data.ID, map[string]any{"expires_at": time.Now().Add(time.Minute)}, "If-Match", e.Data.ETag)
	stepUpChallenge(t, st, b)

	// Deleting a group that owns entries deletes them: gated. An empty group is not.
	var grp struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Lab"}, 201, &grp)
	_ = h.app.Store.Update(func(s *model.State) error {
		now := time.Now().UTC()
		s.FirewallEntries["fw_lab"] = &model.FirewallEntry{Meta: model.Meta{ID: "fw_lab", CreatedAt: now, UpdatedAt: now, Version: 1},
			CIDR: "198.51.100.0/24", Profiles: []string{"tunnel"}, GroupID: grp.Data.ID, Label: "Lab"}
		return nil
	})
	askStepUp(t, h, "DELETE", "/api/v1/groups/"+grp.Data.ID)
	var empty struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Empty"}, 201, &empty)
	h.do("DELETE", "/api/v1/groups/"+empty.Data.ID, nil, 204, nil)

	// Turning recording on or off is gated (off destroys evidence).
	var cur struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &cur)
	st, b = h.call("PATCH", "/api/v1/settings", map[string]any{"recording_enabled": true}, "If-Match", cur.Data.ETag)
	stepUpChallenge(t, st, b)
}

// A registration begun with no passkey cannot be finished as an unconfirmed
// second passkey once the first exists.
func TestRegistrationFinishIsRecheckedForTheSecondPasskey(t *testing.T) {
	h := start(t)
	begin := func() (string, []byte) {
		var o struct {
			Data struct {
				ChallengeID string `json:"challenge_id"`
				PublicKey   struct {
					Challenge string `json:"challenge"`
				} `json:"public_key"`
			}
		}
		h.do("POST", "/api/v1/me/passkeys/options", map[string]any{}, 200, &o)
		ch, _ := b64u.DecodeString(o.Data.PublicKey.Challenge)
		return o.Data.ChallengeID, ch
	}
	finish := func(chID string, ch []byte, a *wt.Authenticator) (int, map[string]any) {
		cd, att := a.Create(wt.Options{Origin: originOf(h), RPID: testRPID, Challenge: ch})
		return h.call("POST", "/api/v1/me/passkeys", map[string]any{"challenge_id": chID, "credential": map[string]any{"id": b64u.EncodeToString(a.CredID), "type": "public-key",
			"response": map[string]any{"client_data_json": b64u.EncodeToString(cd), "attestation_object": b64u.EncodeToString(att)}}})
	}
	id1, ch1 := begin()
	id2, ch2 := begin() // collected while there is no passkey
	first := wt.New(wt.ES256)
	if st, b := finish(id1, ch1, first); st != 201 {
		t.Fatalf("first: %d %v", st, b)
	}
	second := wt.New(wt.EdDSA)
	st, b := finish(id2, ch2, second)
	cid, cch, action := stepUpChallenge(t, st, b)
	if action != "passkey.register" {
		t.Fatalf("action %q", action)
	}
	confirm(t, h, first, cid, cch)
	if st, b := finish(id2, ch2, second); st != 201 { // the refusal did not spend the registration challenge
		t.Fatalf("second after confirming: %d %v", st, b)
	}
}

// Passkeys made for another host confirm nothing; a user who has only those,
// under "required", can register anew and delete them without being stuck.
func TestOldAddressPasskeysDoNotStrandAnyone(t *testing.T) {
	h := start(t)
	a := wt.New(wt.ES256)
	old := registerPasskey(t, h, a, "Old address key")
	id, ch, _ := stepUpChallenge(t, 403, setPolicy(t, h, "required", 403))
	confirm(t, h, a, id, ch)
	setPolicy(t, h, "required", 200)
	h.app.API.StepUp.RevokeSession(sessionSID(t, h))
	_ = h.app.Store.Update(func(s *model.State) error { s.Passkeys[old].RPID = "old.example.com"; return nil })
	if su := meStepUp(t, h); su["need"] != "blocked" {
		t.Fatalf("need %v", su["need"])
	}
	h.do("DELETE", "/api/v1/me/passkeys/"+old, nil, 204, nil) // unusable here: no confirmation
	registerPasskey(t, h, wt.New(wt.ES256), "New key")        // nothing usable here yet: no confirmation
	if su := meStepUp(t, h); su["need"] != "assertion" {
		t.Fatalf("need after re-registering %v", su["need"])
	}
}

// A cross-site navigation to a gated GET mints no challenge.
func TestCrossSiteGetMintsNoChallenge(t *testing.T) {
	h := start(t)
	registerPasskey(t, h, wt.New(wt.ES256), "Ada key")
	if st, b := h.call("GET", "/api/v1/recordings/x.guac", nil, "Sec-Fetch-Site", "cross-site"); st != 404 { // missing: a 404 first
		t.Fatalf("missing: %d %v", st, b)
	}
	rec := h.app.API.RecordingsDir
	if err := os.MkdirAll(rec, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rec, "x.guac"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, b := h.call("GET", "/api/v1/recordings/x.guac", nil, "Sec-Fetch-Site", "cross-site")
	if st != 403 || code(b) != "STEPUP_REQUIRED" || b["stepup"] != nil {
		t.Fatalf("cross-site: %d %v", st, b)
	}
	st, b = h.call("GET", "/api/v1/recordings/x.guac", nil, "Sec-Fetch-Site", "same-origin")
	if st != 403 || b["stepup"] == nil {
		t.Fatalf("same-origin: %d %v", st, b)
	}
}
