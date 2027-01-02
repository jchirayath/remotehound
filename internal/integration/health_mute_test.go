// Muting a health finding on one device: it leaves "needs attention" and the
// device's status, stays listed as muted, comes back when it gets worse, and
// only someone who may edit the device can mute it (404 for other groups).
//
// @kind:integration
// @feature:health
package integration

import (
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

type healthRep struct {
	Data struct {
		Status string
		Issues []struct{ Rule, Level string }
		Muted  []struct {
			Rule, Level string
			MutedBy     string     `json:"muted_by"`
			MutedAt     *time.Time `json:"muted_at"`
			MutedUntil  *time.Time `json:"muted_until"`
		}
	}
}

func TestHealthMuteOneFinding(t *testing.T) {
	h := start(t)
	ops, lab := newGroup(t, h, "Ops"), newGroup(t, h, "Lab")
	ada := enrollTaskDevice(t, h, ops, "ada-laptop", "agent v2 os=linux ver=2 tasks=catalog")
	lab1 := enrollTaskDevice(t, h, lab, "lab-box", "")
	// A battery that needs service, and nothing else.
	setInv := func(cond string) {
		t.Helper()
		if err := h.app.Store.Update(func(st *model.State) error {
			inv := model.Inventory{CollectedAt: time.Now().UTC(), BatteryPresent: ptrTo(true), BatteryCondition: cond,
				DiskTotalKB: ptrTo[int64](1000), DiskFreeKB: ptrTo[int64](500)}
			st.DeviceHealth[ada.id] = &model.DeviceHealth{DeviceID: ada.id, Latest: &inv, History: []model.Inventory{inv},
				Muted: func() map[string]model.HealthMute {
					if old := st.DeviceHealth[ada.id]; old != nil {
						return old.Muted
					}
					return nil
				}()}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	setInv("Service Recommended")
	var rep healthRep
	h.do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 200, &rep)
	// The test device's client is older than the server's: that is an info
	// note (client_old) the test leaves alone.
	onlyInfo := func() bool {
		for _, i := range rep.Data.Issues {
			if i.Level != "info" {
				return false
			}
		}
		return true
	}
	if rep.Data.Status != "warning" || len(rep.Data.Issues) != 2 || rep.Data.Issues[0].Rule != "battery_service" {
		t.Fatalf("before: %+v", rep.Data)
	}

	// Muted: no longer an issue (only the info note is left), the finding is listed as muted.
	h.do("POST", "/api/v1/devices/"+ada.id+"/health/mutes", map[string]any{"rule": "battery_service"}, 200, &rep)
	if rep.Data.Status != "info" || !onlyInfo() || len(rep.Data.Muted) != 1 || rep.Data.Muted[0].Rule != "battery_service" ||
		rep.Data.Muted[0].MutedBy == "" || rep.Data.Muted[0].MutedAt == nil {
		t.Fatalf("muted: %+v", rep.Data)
	}
	// 90 days by default.
	if u := rep.Data.Muted[0].MutedUntil; u == nil || u.Sub(*rep.Data.Muted[0].MutedAt) != 90*24*time.Hour {
		t.Fatalf("default mute length: %+v", rep.Data.Muted[0])
	}
	if auditCount(h, "device.health_mute", "device:"+ada.id) != 1 {
		t.Fatal("mute not audited")
	}
	var list struct {
		Data []struct {
			ID     string
			Health struct{ Status string }
		}
	}
	h.do("GET", "/api/v1/devices", nil, 200, &list)
	for _, d := range list.Data {
		if d.ID == ada.id && d.Health.Status != "info" {
			t.Fatalf("device list still says %s", d.Health.Status)
		}
	}

	// Refused: a finding the device does not have now, an unknown rule, an unmutable one.
	h.do("POST", "/api/v1/devices/"+ada.id+"/health/mutes", map[string]any{"rule": "disk_low"}, 409, nil)
	h.do("POST", "/api/v1/devices/"+ada.id+"/health/mutes", map[string]any{"rule": "no_such_rule"}, 400, nil)
	h.do("POST", "/api/v1/devices/"+ada.id+"/health/mutes", map[string]any{"rule": "posture_at_risk"}, 409, nil)
	// No posture finding can be muted: they have their own admin + passkey flow (S10).
	h.do("POST", "/api/v1/devices/"+ada.id+"/health/mutes", map[string]any{"rule": "posture_detections"}, 409, nil)
	h.do("POST", "/api/v1/devices/"+ada.id+"/health/mutes", map[string]any{"rule": "battery_service", "extra": 1}, 400, nil)
	h.do("POST", "/api/v1/devices/"+ada.id+"/health/mutes", map[string]any{"rule": "battery_service", "days": 366}, 400, nil)
	h.do("POST", "/api/v1/devices/"+ada.id+"/health/mutes", map[string]any{"rule": "battery_service", "days": -1}, 400, nil)

	// Denied paths: another group's device is 404; a viewer of the group is 403; neither changes anything.
	var op, viewer struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops}}, 201, &op)
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "role": "viewer", "group_ids": []string{ops}}, 201, &viewer)
	asOp, asViewer := h.as(op.Data.ID), h.as(viewer.Data.ID)
	asOp.do("POST", "/api/v1/devices/"+lab1.id+"/health/mutes", map[string]any{"rule": "battery_service"}, 404, nil)
	asOp.do("DELETE", "/api/v1/devices/"+lab1.id+"/health/mutes/battery_service", nil, 404, nil)
	asViewer.do("DELETE", "/api/v1/devices/"+ada.id+"/health/mutes/battery_service", nil, 403, nil)
	asViewer.do("POST", "/api/v1/devices/"+ada.id+"/health/mutes", map[string]any{"rule": "battery_service"}, 403, nil)
	h.do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 200, &rep)
	if len(rep.Data.Muted) != 1 {
		t.Fatalf("a refused unmute changed it: %+v", rep.Data)
	}

	// Unmuted by an operator of the group: back to warning; unmuting again is fine (204).
	asOp.do("DELETE", "/api/v1/devices/"+ada.id+"/health/mutes/battery_service", nil, 204, nil)
	h.do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 200, &rep)
	if rep.Data.Status != "warning" || len(rep.Data.Muted) != 0 {
		t.Fatalf("unmuted: %+v", rep.Data)
	}
	asOp.do("DELETE", "/api/v1/devices/"+ada.id+"/health/mutes/battery_service", nil, 204, nil)
	if auditCount(h, "device.health_unmute", "device:"+ada.id) != 1 {
		t.Fatal("unmute not audited once")
	}

	// A muted finding that gets worse comes back: mute a warning disk, then it turns critical.
	if err := h.app.Store.Update(func(st *model.State) error {
		st.DeviceHealth[ada.id].Latest.DiskFreeKB = ptrTo[int64](90) // 9%: warning
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h.do("POST", "/api/v1/devices/"+ada.id+"/health/mutes", map[string]any{"rule": "disk_low"}, 200, nil)
	if err := h.app.Store.Update(func(st *model.State) error {
		st.DeviceHealth[ada.id].Latest.DiskFreeKB = ptrTo[int64](40) // 4%: critical
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h.do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 200, &rep)
	found := false
	for _, i := range rep.Data.Issues {
		if i.Rule == "disk_low" && i.Level == "critical" {
			found = true
		}
	}
	if !found || rep.Data.Status != "critical" {
		t.Fatalf("worse than when muted, still hidden: %+v", rep.Data)
	}

	// A mute ends: muted for 1 day, it shows again once the day has passed.
	h.do("POST", "/api/v1/devices/"+ada.id+"/health/mutes", map[string]any{"rule": "battery_service", "days": 1}, 200, &rep)
	if len(rep.Data.Muted) != 1 || rep.Data.Muted[0].MutedUntil.Sub(*rep.Data.Muted[0].MutedAt) != 24*time.Hour {
		t.Fatalf("1-day mute: %+v", rep.Data)
	}
	if err := h.app.Store.Update(func(st *model.State) error {
		m := st.DeviceHealth[ada.id].Muted["battery_service"]
		m.Until = time.Now().Add(-time.Minute)
		st.DeviceHealth[ada.id].Muted["battery_service"] = m
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h.do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 200, &rep)
	back := false
	for _, i := range rep.Data.Issues {
		back = back || i.Rule == "battery_service"
	}
	if !back || len(rep.Data.Muted) != 0 {
		t.Fatalf("an ended mute still hides the finding: %+v", rep.Data)
	}
}

// A mute hides a whole rule, and a scan rule stands for every finding of the
// device's scans: muting one would silence new findings too, and people who may
// edit the device may not read them. So nobody can, admins included, and a
// mute that is stored all the same hides nothing (ADR-0025).
func TestScanFindingsCannotBeMuted(t *testing.T) {
	h := start(t)
	ops, lab := newGroup(t, h, "Ops"), newGroup(t, h, "Lab")
	ada := enrollTaskDevice(t, h, ops, "ada-laptop", "agent v2 os=linux ver=2 tasks=catalog")
	lab1 := enrollTaskDevice(t, h, lab, "lab-box", "")
	// One high finding and an area that was not looked at: both scan rules stand.
	if err := h.app.Store.Update(func(st *model.State) error {
		for _, id := range []string{ada.id, lab1.id} {
			st.DeviceScans[id] = &model.DeviceScan{DeviceID: id, Reports: []model.ScanReport{{RunID: "run_x", Level: 1, CollectedAt: time.Now().UTC(), Ended: true,
				Coverage: []model.ScanCover{{Area: "signin", Status: "unavailable", Reason: "no_log"}},
				Findings: []model.ScanFinding{{ID: "account.new_admin", Subject: "eve"}}}}}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var op, viewer struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops}}, 201, &op)
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "role": "viewer", "group_ids": []string{ops}}, 201, &viewer)
	asOp, asViewer := h.as(op.Data.ID), h.as(viewer.Data.ID)
	standing := func(when string) {
		t.Helper()
		var rep healthRep
		h.do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 200, &rep)
		n := 0
		for _, i := range rep.Data.Issues {
			if i.Rule == "scan_findings" || i.Rule == "scan_incomplete" {
				n++
			}
		}
		if n != 2 || rep.Data.Status != "warning" || len(rep.Data.Muted) != 0 {
			t.Fatalf("%s: %+v", when, rep.Data)
		}
	}
	standing("before")
	for _, rule := range []string{"scan_findings", "scan_incomplete"} {
		body := map[string]any{"rule": rule}
		h.do("POST", "/api/v1/devices/"+ada.id+"/health/mutes", body, 409, nil)
		asOp.do("POST", "/api/v1/devices/"+ada.id+"/health/mutes", body, 409, nil)
		asViewer.do("POST", "/api/v1/devices/"+ada.id+"/health/mutes", body, 403, nil)
		asOp.do("POST", "/api/v1/devices/"+lab1.id+"/health/mutes", body, 404, nil)
	}
	if n := auditCount(h, "device.health_mute", "device:"+ada.id); n != 0 {
		t.Errorf("%d refused mutes audited as done", n)
	}
	standing("after the refused mutes")
	if err := h.app.Store.Update(func(st *model.State) error {
		m := model.HealthMute{Level: "critical", By: "x", At: time.Now(), Until: time.Now().AddDate(0, 0, 90)}
		dh := st.DeviceHealth[ada.id]
		if dh == nil {
			dh = &model.DeviceHealth{DeviceID: ada.id}
			st.DeviceHealth[ada.id] = dh
		}
		dh.Muted = map[string]model.HealthMute{"scan_findings": m, "scan_incomplete": m}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	standing("with a stored mute")
}

func ptrTo[T any](v T) *T { return &v }
