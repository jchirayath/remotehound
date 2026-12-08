// @feature:posture
package device

import (
	"testing"
	"time"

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
			st.Devices[id] = &model.Device{Meta: model.Meta{ID: id, CreatedAt: now}, Name: id}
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
		if err := s.BlobAllowed(blob(tc.c)); (err != nil) != tc.deny {
			t.Errorf("%s: err=%v, want deny=%v", name, err, tc.deny)
		}
	}
	// The tunnel claiming a pending connection (attribution takes the first
	// one for the device and service, not necessarily this link's) must not
	// let a link minted before the quarantine through.
	for range 3 {
		s.claimPending("dev_risk", "ssh")
	}
	if err := s.BlobAllowed(blob(guac.Connection{ID: "gcn_plain"})); err == nil {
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
