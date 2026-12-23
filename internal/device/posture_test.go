// @feature:posture
package device

import (
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/guac"
	"github.com/jchirayath/remotehound/internal/model"
)

// BlobAllowed (the Guacamole gate, ADR-0015): a blob minted before a device
// was quarantined is refused at redeem time, unless it was an admin's
// override; joining a session on that device is refused too.
func TestBlobAllowedRefusesDevicesAtRisk(t *testing.T) {
	fs, err := store.Open(t.TempDir(), func(s *model.State) { s.Settings = model.DefaultSettings("https://rh", "rh", 2222) })
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := fs.Update(func(st *model.State) error {
		for _, id := range []string{"dev_risk", "dev_ok"} {
			st.Devices[id] = &model.Device{Meta: model.Meta{ID: id, CreatedAt: now}, Name: id, GroupID: "grp_a"}
		}
		st.DevicePosture["dev_risk"] = &model.DevicePosture{DeviceID: "dev_risk", State: model.PostureAtRisk, Since: &now}
		st.Sessions["ses_1"] = &model.Session{Meta: model.Meta{ID: "ses_1"}, DeviceID: "dev_risk", GuacConnID: "gcn_live", StartedAt: now}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: fs}
	s.addPending("dev_risk", "ssh", "usr_a", "gcn_plain", time.Minute, false)
	s.addPending("dev_risk", "ssh", "usr_admin", "gcn_override", time.Minute, true)
	s.addPending("dev_ok", "ssh", "usr_a", "gcn_ok", time.Minute, false)
	blob := func(c guac.Connection) guac.AuthData {
		return guac.AuthData{Connections: map[string]guac.Connection{"c": c}}
	}
	admin := &authz.Actor{UserID: "usr_admin", Role: model.RoleAdmin}
	for name, tc := range map[string]struct {
		c    guac.Connection
		deny bool
	}{
		"minted before the quarantine": {guac.Connection{ID: "gcn_plain"}, true},
		"admin override":               {guac.Connection{ID: "gcn_override"}, false},
		"another device":               {guac.Connection{ID: "gcn_ok"}, false},
		"join a session on it":         {guac.Connection{Join: "gcn_live"}, true},
		"not minted by this run":       {guac.Connection{ID: "gcn_nope"}, true},
	} {
		if err := s.BlobAllowed(blob(tc.c), admin); (err != nil) != tc.deny {
			t.Errorf("%s: err=%v, want deny=%v", name, err, tc.deny)
		}
	}
	// An override counts only while its person may still override: the same
	// admin, demoted to operator (still in the group), gets the at-risk refusal.
	demoted := &authz.Actor{UserID: "usr_admin", Role: model.RoleOperator, GroupIDs: []string{"grp_a"}}
	if err := s.BlobAllowed(blob(guac.Connection{ID: "gcn_override"}), demoted); err == nil {
		t.Error("a demoted admin's override link got through")
	} else if e, ok := err.(*apierr.Error); !ok || e.Code != apierr.CodeDeviceAtRisk {
		t.Errorf("a demoted admin's override link: %v, want DEVICE_AT_RISK", err)
	}
	// The tunnel claiming a pending connection (attribution takes the first
	// one for the device and service, not necessarily this link's) must not
	// let a link minted before the quarantine through.
	for range 3 {
		s.claimPending("dev_risk", "ssh")
	}
	if err := s.BlobAllowed(blob(guac.Connection{ID: "gcn_plain"}), admin); err == nil {
		t.Error("a claimed pending entry let the link through")
	}
}

// AdmitSession (the tunnel's check): a device at risk admits one connection
// per admin override link, and that connection is attributed to the admin.
func TestAdmitSessionOncePerOverride(t *testing.T) {
	fs, err := store.Open(t.TempDir(), func(s *model.State) { s.Settings = model.DefaultSettings("https://rh", "rh", 2222) })
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := fs.Update(func(st *model.State) error {
		for _, id := range []string{"dev_risk", "dev_ok"} {
			st.Devices[id] = &model.Device{Meta: model.Meta{ID: id, CreatedAt: now}, Name: id}
		}
		st.DevicePosture["dev_risk"] = &model.DevicePosture{DeviceID: "dev_risk", State: model.PostureAtRisk, Since: &now}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: fs}
	if !s.AdmitSession("dev_ok", "ssh") {
		t.Fatal("a device not at risk was refused")
	}
	s.addPending("dev_risk", "ssh", "usr_op", "gcn_old", time.Minute, false) // minted before the quarantine
	if s.AdmitSession("dev_risk", "ssh") {
		t.Fatal("a device at risk admitted a connection without an override")
	}
	s.addPending("dev_risk", "ssh", "usr_admin", "gcn_override", time.Minute, true)
	// Until the gate has redeemed the admin's link for them, nothing rides on
	// it: a token minted before the quarantine that reconnects while the link
	// is pending is refused.
	if s.AdmitSession("dev_risk", "ssh") {
		t.Fatal("an override not yet redeemed admitted a connection")
	}
	s.OverrideRedeemed(guac.AuthData{Connections: map[string]guac.Connection{"c": {ID: "gcn_old"}}}) // not an override
	if s.AdmitSession("dev_risk", "ssh") {
		t.Fatal("redeeming a plain link armed the override")
	}
	s.OverrideRedeemed(guac.AuthData{Connections: map[string]guac.Connection{"c": {ID: "gcn_override"}}})
	if !s.AdmitSession("dev_risk", "ssh") {
		t.Fatal("the admin's override was refused")
	}
	if s.AdmitSession("dev_risk", "ssh") {
		t.Fatal("one override admitted a second connection")
	}
	if s.AdmitSession("dev_risk", "rdp") {
		t.Fatal("an ssh override admitted rdp")
	}
	if _, conn := s.claimPending("dev_risk", "ssh"); conn != "gcn_override" {
		t.Fatalf("the admitted connection was attributed to %q", conn)
	}
}

// An armed override admits only for overrideArm after its sign-in.
func TestAdmitSessionOverrideArmExpires(t *testing.T) {
	fs, err := store.Open(t.TempDir(), func(s *model.State) { s.Settings = model.DefaultSettings("https://rh", "rh", 2222) })
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := fs.Update(func(st *model.State) error {
		st.Devices["dev_risk"] = &model.Device{Meta: model.Meta{ID: "dev_risk", CreatedAt: now}, Name: "dev_risk"}
		st.DevicePosture["dev_risk"] = &model.DevicePosture{DeviceID: "dev_risk", State: model.PostureAtRisk, Since: &now}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: fs}
	s.addPending("dev_risk", "ssh", "usr_admin", "gcn_override", time.Minute, true)
	s.OverrideRedeemed(guac.AuthData{Connections: map[string]guac.Connection{"c": {ID: "gcn_override"}}})
	s.pendMu.Lock()
	s.pending[0].armedUntil = time.Now().Add(-time.Second) // signed in longer than overrideArm ago
	s.pendMu.Unlock()
	if s.AdmitSession("dev_risk", "ssh") {
		t.Fatal("an override admitted a connection after its arm window")
	}
}

// BlobAllowed checks the person against the device as it is now: a link
// minted before the device moved out of their groups is refused as for a
// device they cannot see (404), and so is a join once their share is gone.
func TestBlobAllowedRefusesLostAccess(t *testing.T) {
	fs, err := store.Open(t.TempDir(), func(s *model.State) { s.Settings = model.DefaultSettings("https://rh", "rh", 2222) })
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := fs.Update(func(st *model.State) error {
		st.Devices["dev_moved"] = &model.Device{Meta: model.Meta{ID: "dev_moved", CreatedAt: now}, Name: "dev_moved", GroupID: "grp_b"}
		st.Sessions["ses_1"] = &model.Session{Meta: model.Meta{ID: "ses_1"}, DeviceID: "dev_moved", UserID: "usr_owner", GuacConnID: "gcn_live", StartedAt: now}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: fs}
	s.addPending("dev_moved", "ssh", "usr_op", "gcn_minted", time.Minute, false) // minted while it was in grp_a
	blob := func(c guac.Connection) guac.AuthData {
		return guac.AuthData{Connections: map[string]guac.Connection{"c": c}}
	}
	opA := &authz.Actor{UserID: "usr_op", Role: model.RoleOperator, GroupIDs: []string{"grp_a"}}
	opB := &authz.Actor{UserID: "usr_op", Role: model.RoleOperator, GroupIDs: []string{"grp_b"}}
	ownerA := &authz.Actor{UserID: "usr_owner", Role: model.RoleOperator, GroupIDs: []string{"grp_a"}}
	ownerB := &authz.Actor{UserID: "usr_owner", Role: model.RoleOperator, GroupIDs: []string{"grp_b"}}
	for name, tc := range map[string]struct {
		a    *authz.Actor
		c    guac.Connection
		deny bool
	}{
		"connect, no longer in its group": {opA, guac.Connection{ID: "gcn_minted"}, true},
		"connect, in its new group":       {opB, guac.Connection{ID: "gcn_minted"}, false},
		"join own session, lost group":    {ownerA, guac.Connection{Join: "gcn_live"}, true},
		"join own session, in group":      {ownerB, guac.Connection{Join: "gcn_live"}, false},
		"join without a share":            {opB, guac.Connection{Join: "gcn_live"}, true},
	} {
		err := s.BlobAllowed(blob(tc.c), tc.a)
		if (err != nil) != tc.deny {
			t.Errorf("%s: err=%v, want deny=%v", name, err, tc.deny)
		}
		if err != nil && tc.deny {
			if e, ok := err.(*apierr.Error); !ok || e.Status != 404 {
				t.Errorf("%s: %v, want a 404", name, err)
			}
		}
	}
}

// ADR-0021 5d review: a Connect with SFTP leaves two pending entries (the
// shell and guacd's SFTP login), so the SFTP login never uses up another
// person's click. Here: A's shell and SFTP, then B's own connection.
func TestSFTPLoginKeepsItsOwnPendingEntry(t *testing.T) {
	s := &Service{}
	s.addPending("dev_x", "ssh", "usr_a", "gcn_a", time.Minute, false)
	s.addPending("dev_x", "ssh", "usr_a", "gcn_a", time.Minute, false) // SFTP's
	for i := range 2 {
		if u, c := s.claimPending("dev_x", "ssh"); u != "usr_a" || c != "gcn_a" {
			t.Fatalf("connection %d: %q %q", i, u, c)
		}
	}
	s.addPending("dev_x", "ssh", "usr_b", "gcn_b", time.Minute, false)
	if u, c := s.claimPending("dev_x", "ssh"); u != "usr_b" || c != "gcn_b" {
		t.Fatalf("B's connection: %q %q", u, c)
	}
}
