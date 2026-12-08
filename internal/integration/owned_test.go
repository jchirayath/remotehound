package integration

// @kind:integration
// @feature:users

import (
	"testing"

	"github.com/jchirayath/remotehound/internal/model"
)

// Deleting a user leaves what they created (notification channels,
// provisioning codes, knock commands) working, since those belong to the
// organisation, unless the admin asks to delete it too (?revoke_owned=true).
// GET /users/{id} counts it so the console can ask; a device's own
// auto-knock credential is never counted as the user's. Each removal is
// audited as if done by hand, with reason user_deleted.
func TestDeletingAUserCanRevokeWhatTheyCreated(t *testing.T) {
	h, _, _ := startWithKnocks(t)
	provSetup(t, h)
	grp := newGroup(t, h, "Ops")
	mkAdmin := func(email string) (string, *harness) {
		var u struct{ Data struct{ ID string } }
		h.do("POST", "/api/v1/users", map[string]any{"email": email, "role": "admin"}, 201, &u)
		return u.Data.ID, h.as(u.Data.ID)
	}
	make3 := func(a *harness, tag string) {
		a.do("POST", "/api/v1/notifications/channels", map[string]any{"kind": "ntfy", "label": "Phone " + tag, "url": "https://ntfy.sh/rh-" + tag}, 201, nil)
		a.do("POST", "/api/v1/provisioning-codes", map[string]any{"label": "Build " + tag, "group_id": grp, "os": "linux"}, 201, nil)
		a.do("POST", "/api/v1/firewall/knocks", map[string]any{"label": "Laptop " + tag, "profiles": []string{"tunnel"}}, 201, nil)
	}
	keepID, keep := mkAdmin("keep@example.com")
	goneID, gone := mkAdmin("gone@example.com")
	make3(keep, "keep")
	make3(gone, "gone")
	// A device's own auto-knock credential made under this user's name is not theirs to lose.
	if err := h.app.Store.Update(func(st *model.State) error {
		st.KnockCreds["kn_autotest01"] = &model.KnockCredential{Meta: model.Meta{ID: "kn_autotest01"}, Label: "auto", CreatedBy: goneID, Auto: true}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var u struct {
		Data struct {
			Owns struct {
				NotifyChannels    int `json:"notify_channels"`
				ProvisioningCodes int `json:"provisioning_codes"`
				KnockCommands     int `json:"knock_commands"`
			}
		}
	}
	h.do("GET", "/api/v1/users/"+goneID, nil, 200, &u)
	if o := u.Data.Owns; o.NotifyChannels != 1 || o.ProvisioningCodes != 1 || o.KnockCommands != 1 {
		t.Fatalf("owns = %+v", o)
	}
	// Only an admin may delete users (and so revoke): an operator is refused, and nothing goes.
	var op struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{grp}}, 201, &op)
	h.as(op.Data.ID).do("DELETE", "/api/v1/users/"+goneID+"?revoke_owned=true", nil, 403, nil)

	// Channels and knocks record the creator's email, provisioning codes the ID.
	count := func(id, email string) (ch, codes, kn int) {
		h.app.Store.View(func(st *model.State) {
			for _, c := range st.NotifyChannels {
				if c.CreatedBy == email {
					ch++
				}
			}
			for _, p := range st.ProvisioningCodes {
				if p.CreatedBy == id {
					codes++
				}
			}
			for _, k := range st.KnockCreds {
				if k.CreatedBy == email || k.CreatedBy == id {
					kn++
				}
			}
		})
		return
	}
	h.do("DELETE", "/api/v1/users/"+goneID+"?revoke_owned=true", nil, 204, nil)
	if ch, codes, kn := count(goneID, "gone@example.com"); ch != 0 || codes != 0 || kn != 1 {
		t.Fatalf("after revoke: channels %d codes %d knocks %d (want 0 0 1: the auto-knock stays)", ch, codes, kn)
	}
	for _, ev := range []string{"notify.channel_delete", "provisioning.revoke", "firewall.knock_delete"} {
		if auditAny(h, ev) != 1 {
			t.Errorf("%s audited %d times, want 1", ev, auditAny(h, ev))
		}
	}

	// Without the flag, what the user made keeps working.
	h.do("DELETE", "/api/v1/users/"+keepID, nil, 204, nil)
	if ch, codes, kn := count(keepID, "keep@example.com"); ch != 1 || codes != 1 || kn != 1 {
		t.Fatalf("a plain delete removed what the user made: %d %d %d", ch, codes, kn)
	}
}
