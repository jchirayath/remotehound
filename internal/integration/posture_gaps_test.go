// Posture gaps found in the review of 2026-12-08, end to end over the real
// tunnel and task login: a client older than security.posture's min_client
// is never sent the check (fleet schedule or by hand) and its Health view says
// why; a report whose threat probe failed is "incomplete", not "ok", in the
// device, the list filter and Health.
//
// @kind:integration
// @feature:posture
package integration

import (
	"strings"
	"testing"
)

func TestPostureOldClientIsNotSentTheCheck(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	cur := enrollTaskDevice(t, h, ops, "cur-box", "agent v2 os=linux ver=10 tasks=catalog")
	old := enrollTaskDevice(t, h, ops, "old-box", "agent v2 os=linux ver=9 tasks=catalog")

	// The fleet schedule reaches only the client that knows the task.
	patchAs(t, h, "/api/v1/settings", map[string]any{"posture_collect": true})
	runPosture(t, h, cur, postureLine(""))
	old.noTask(t)

	// By hand: a run, but not eligible, with the reason; nothing is sent.
	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "security.posture", "target": map[string]any{"device_ids": []string{old.id}}}, 201, &sch)
	old.noTask(t)
	if r := runsOf(t, h, "schedule_id="+sch.Data.ID); len(r) != 1 || r[0].Status != "not_eligible" || !strings.Contains(r[0].Reason, "this task needs v10") {
		t.Fatalf("want not_eligible (client too old): %+v", r)
	}

	// Health says the client needs an update before it can check its posture.
	var hr healthRec
	h.do("GET", "/api/v1/devices/"+old.id+"/health", nil, 200, &hr)
	found := false
	for _, is := range hr.Data.Issues {
		if is.Rule == "client_old" && is.Level == "warning" && strings.Contains(is.Reason, "security posture") {
			found = true
		}
	}
	if !found {
		t.Fatalf("health: %+v", hr.Data.Issues)
	}

	// The catalog says which versions run it.
	var cat struct {
		Data []struct {
			Name      string
			MinClient map[string]int `json:"min_client"`
		}
	}
	h.do("GET", "/api/v1/tasks/catalog", nil, 200, &cat)
	for _, d := range cat.Data {
		if d.Name == "security.posture" && (d.MinClient["linux"] != 10 || d.MinClient["windows"] != 6) {
			t.Fatalf("catalog min_client: %+v", d.MinClient)
		}
	}
}

func TestPostureIncompleteReportIsNotOK(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	ada := enrollTaskDevice(t, h, ops, "ada-box", "agent v2 os=linux ver=10 tasks=catalog")
	patchAs(t, h, "/api/v1/settings", map[string]any{"posture_collect": true})

	// The journal could not be read: no threats listed, but no claim of none.
	runPosture(t, h, ada, `RH-POSTURE-V1 {RUN} {"v":1,"window_days":14,"av_product":"ClamAV","clamd":"on","av_sig_age_hours":5,"errors":"clamd_journal"}`+"\n")
	if rec := postureOf(t, h, ada.id); rec.Data.State != "incomplete" || rec.Data.AtRisk {
		t.Fatalf("posture: %+v", rec.Data)
	}
	var list struct{ Data []struct{ ID string } }
	h.do("GET", "/api/v1/devices?posture=incomplete", nil, 200, &list)
	if len(list.Data) != 1 || list.Data[0].ID != ada.id {
		t.Fatalf("filter incomplete: %+v", list.Data)
	}
	h.do("GET", "/api/v1/devices?posture=ok", nil, 200, &list)
	if len(list.Data) != 0 {
		t.Fatalf("filter ok: %+v", list.Data)
	}
	var hr healthRec
	h.do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 200, &hr)
	found := false
	for _, is := range hr.Data.Issues {
		if is.Rule == "posture_incomplete" && is.Level == "warning" && strings.Contains(is.Reason, "clamd_journal") && is.FixTask != nil && is.FixTask.Task == "security.posture" {
			found = true
		}
	}
	if !found {
		t.Fatalf("health: %+v", hr.Data.Issues)
	}

	// A later complete report shows ok again (nothing to clear: no finding).
	checkNow(t, h, ada.id)
	runPosture(t, h, ada, postureLine(""))
	if rec := postureOf(t, h, ada.id); rec.Data.State != "ok" {
		t.Fatalf("after a complete report: %+v", rec.Data)
	}
}
