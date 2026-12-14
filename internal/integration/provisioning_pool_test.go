package integration

// Keep only the newest N machines (ADR-0011 addendum) end to end: real
// enrollments with a provisioning code whose machines get a new hostname on
// every rebuild (AVD), the oldest offline pool members deleted by the system
// (audited, e-mailed), online, recently active, other codes' and other
// groups' devices kept, admin-only creation, validation and step-up.
//
// @kind:integration
// @feature:provisioning @feature:enroll

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

// backdate moves a device's enrollment and last-seen time into the past, so
// the recent-activity guard (15 minutes) does not apply to it.
func backdate(t *testing.T, h *harness, id string, d time.Duration) {
	t.Helper()
	at := time.Now().UTC().Add(-d)
	if err := h.app.Store.Update(func(s *model.State) error {
		dv := s.Devices[id]
		if dv == nil {
			t.Fatalf("backdate: no device %s", id)
		}
		dv.CreatedAt, dv.LastSeenAt = at, at
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestProvisioningKeepNewestTrimsTheOldestOfflinePoolMembers(t *testing.T) {
	h := startWith(t, map[string]string{"RH_TRUSTED_PROXIES": "127.0.0.1/32", "RH_SMTP_HOST": "mail.invalid", "RH_SMTP_FROM": "RemoteHound <rh@example.com>"})
	provSetup(t, h)
	m := &capMailer{}
	h.app.Notifier.Mailer = m
	g, other := newGroup(t, h, "AVD"), newGroup(t, h, "Other")
	c := createProv(t, h, map[string]any{"label": "AVD pool", "group_id": g, "os": "windows", "max_uses": 100, "ttl_days": 365, "keep_newest": 2})
	sib := createProv(t, h, map[string]any{"label": "AVD other", "group_id": g, "os": "windows", "max_uses": 5})
	var list struct {
		Data []map[string]any `json:"data"`
	}
	h.do("GET", "/api/v1/provisioning-codes", nil, 200, &list)
	for _, p := range list.Data {
		want := 0.0
		if p["id"] == c.Data.ID {
			want = 2
		}
		if p["keep_newest"] != want {
			t.Fatalf("list keep_newest: %v", p)
		}
	}

	enroll := func(host string) string {
		t.Helper()
		st, id, _, body := provRedeem(t, h, c.Data.Code, host, "windows")
		if st != 201 || id == "" {
			t.Fatalf("enroll %s: %d %v", host, st, body)
		}
		return id
	}
	// Not in the pool: one this code enrolled that an admin moved to another
	// group, and (below) another live code's device.
	moved := enroll("avdh7777")
	_ = h.app.Store.Update(func(s *model.State) error { s.Devices[moved].GroupID = other; return nil })
	backdate(t, h, moved, 6*time.Hour)
	// Three rebuilds, each with a new random hostname; the second is online.
	d1 := enroll("avdh1a2b")
	st, d2, signer, body := provRedeem(t, h, c.Data.Code, "avdh3c4d", "windows")
	if st != 201 {
		t.Fatalf("enroll d2: %d %v", st, body)
	}
	d3 := enroll("avdh5e6f")
	backdate(t, h, d1, 3*time.Hour)
	backdate(t, h, d2, 2*time.Hour)
	backdate(t, h, d3, time.Hour)
	bringOnline(t, h, d2, signer, "windows")
	_, sibling, _, _ := provRedeem(t, h, sib.Data.Code, "avdh9999", "windows")
	backdate(t, h, sibling, 5*time.Hour)
	for _, id := range []string{d1, d2, d3, sibling, moved} {
		if h.app.Devices.Device(id) == nil {
			t.Fatalf("setup: %s was deleted early", id)
		}
	}

	// Just after a server start presence is unknown: nothing is trimmed.
	dr := enroll("avdhrest")
	if h.app.Devices.Device(d1) == nil {
		t.Fatal("a pool member was trimmed within 15 minutes of the server's start")
	}
	h.do("DELETE", "/api/v1/devices/"+dr, nil, 204, nil)
	h.app.Enroll.StartedAt = time.Now().UTC().Add(-time.Hour)

	// The fourth rebuild: pool newest first d4, d3 | d2 (online: kept), d1 (offline: deleted).
	d4 := enroll("avdh8a9b")
	if h.app.Devices.Device(d1) != nil {
		t.Fatal("the oldest offline pool member was not deleted")
	}
	for name, id := range map[string]string{"online": d2, "newest kept": d3, "new": d4, "other code": sibling, "other group": moved} {
		if h.app.Devices.Device(id) == nil {
			t.Errorf("the %s device was deleted", name)
		}
	}
	// Audited as a delete by the system, and named in the redeem record.
	var aud struct {
		Data []struct {
			Resource string         `json:"resource"`
			UserID   string         `json:"user_id"`
			Attrs    map[string]any `json:"attrs"`
		}
	}
	h.do("GET", "/api/v1/audit?page_size=500&event=device.delete", nil, 200, &aud)
	n := 0
	for _, e := range aud.Data {
		if e.Attrs["by"] == "system" && e.Resource != "device:"+d1 {
			t.Fatalf("unexpected system delete: %+v", e)
		}
		if e.Resource == "device:"+d1 {
			n++
			if e.UserID != "" || e.Attrs["by"] != "system" || e.Attrs["reason"] != "pool: kept newest 2 of code AVD pool" ||
				e.Attrs["trimmed_by"] != d4 || e.Attrs["provisioning_code"] != c.Data.ID {
				t.Fatalf("device.delete: %+v", e)
			}
		}
	}
	if n != 1 {
		t.Fatalf("device.delete events: %+v", aud.Data)
	}
	dump := auditDump(t, h)
	if !strings.Contains(dump, `"trimmed":["`+d1+`"]`) || !strings.Contains(dump, `"trimmed_names":["avdh1a2b"]`) {
		t.Fatal("enrollment.redeem does not name the trimmed device")
	}
	if strings.Contains(dump, c.Data.Code[4:]) {
		t.Fatal("the provisioning code reached the audit log")
	}
	// The new-device e-mail lists it.
	if err := h.app.Notifier.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	mailed := false
	for _, msg := range m.all() {
		if strings.Contains(msg.body, "Removed from the pool (deleted): avdh1a2b (keeps the newest 2)") {
			mailed = true
		}
	}
	if !mailed {
		t.Fatalf("no e-mail lists the trimmed entry: %+v", m.all())
	}

	// Recent-activity guard: d5 then d6 enroll back to back; d4 (enrolled
	// moments ago) is beyond N after d6 but kept, while d3 (old) goes at d5.
	d5 := enroll("avdhc0d1")
	if h.app.Devices.Device(d3) != nil {
		t.Fatal("d3 (old, offline, beyond N) was not deleted")
	}
	d6 := enroll("avdhe2f3")
	for name, id := range map[string]string{"recently enrolled": d4, "online": d2, "d5": d5, "d6": d6} {
		if h.app.Devices.Device(id) == nil {
			t.Errorf("the %s device was deleted", name)
		}
	}
	// Each enrollment still takes one use.
	h.do("GET", "/api/v1/provisioning-codes", nil, 200, &list)
	for _, p := range list.Data {
		if p["id"] == c.Data.ID && p["uses"].(float64) != 8 {
			t.Fatalf("uses: %v", p)
		}
	}
	wantAudit(t, h, "provisioning.create", "provisioning:"+c.Data.ID, 1)
	if !strings.Contains(auditDump(t, h), `"keep_newest":2`) {
		t.Fatal("provisioning.create does not record keep_newest")
	}
}

func TestProvisioningKeepNewestIsAdminOnlyValidatedAndStepUpGated(t *testing.T) {
	h := startProv(t)
	g := newGroup(t, h, "Pool")
	uid := storeUser(t, h, "usr_provkeepop000001", "op@example.com", model.RoleOperator)
	_ = h.app.Store.Update(func(s *model.State) error { s.Users[uid].GroupIDs = []string{g}; return nil })
	h.as(uid).do("POST", "/api/v1/provisioning-codes", map[string]any{"label": "Mine", "group_id": g, "os": "windows", "keep_newest": 1}, 403, nil)
	for _, k := range []any{0, 101, -1, 2.5, "3"} {
		if st, body := h.call("POST", "/api/v1/provisioning-codes", map[string]any{"label": "x", "os": "linux", "keep_newest": k}); st != 400 {
			t.Errorf("keep_newest %v: %d %v", k, st, body)
		}
	}
	// null or absent: off.
	var c struct {
		Data struct {
			KeepNewest int `json:"keep_newest"`
		}
	}
	h.do("POST", "/api/v1/provisioning-codes", map[string]any{"label": "Off", "os": "linux", "keep_newest": nil}, 201, &c)
	if c.Data.KeepNewest != 0 {
		t.Fatalf("null keep_newest: %d", c.Data.KeepNewest)
	}
	h.do("POST", "/api/v1/provisioning-codes", map[string]any{"label": "Max", "os": "linux", "keep_newest": 100}, 201, &c)
	if c.Data.KeepNewest != 100 {
		t.Fatalf("keep_newest 100: %d", c.Data.KeepNewest)
	}
	n := 0
	h.app.Store.View(func(s *model.State) { n = len(s.ProvisioningCodes) })
	if n != 2 {
		t.Fatalf("%d codes after denied and invalid attempts", n)
	}
	// With a passkey, creating one with keep_newest asks for step-up first.
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")
	st, b := h.call("POST", "/api/v1/provisioning-codes", map[string]any{"label": "Gated pool", "os": "windows", "keep_newest": 5})
	if _, _, action := stepUpChallenge(t, st, b); action != "provisioning.create" {
		t.Fatalf("action %q", action)
	}
	h.app.Store.View(func(s *model.State) { n = len(s.ProvisioningCodes) })
	if n != 2 {
		t.Fatal("a code was made before step-up")
	}
}
