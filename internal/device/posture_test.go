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
		"unknown connection":           {guac.Connection{ID: "gcn_nope"}, false},
	} {
		if err := s.BlobAllowed(blob(tc.c)); (err != nil) != tc.deny {
			t.Errorf("%s: err=%v, want deny=%v", name, err, tc.deny)
		}
	}
}
