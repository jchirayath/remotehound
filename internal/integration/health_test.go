// Device health end to end in-process (ADR-0010): turning collection on in
// Settings makes the daily system.inventory schedule; a device runs it over
// the real tunnel and task login; the result is stored and the health is
// computed for the device page, the device list and the fleet summary. Plus
// the denied paths: other groups (404), non-admins switching collection,
// the API targeting every device, and the system schedule from Tasks.
//
// @kind:integration
// @feature:health
package integration

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jchirayath/remotehound/internal/model"
)

type healthRec struct {
	Data struct {
		DeviceID       string `json:"device_id"`
		Status         string
		Inventory      string
		InventoryWhy   string `json:"inventory_why"`
		CollectEnabled bool   `json:"collect_enabled"`
		Issues         []struct {
			Rule, Level, Title, Reason, Fix string
			FixTask                         *struct {
				Task      string
				Params    map[string]string
				Available bool
			} `json:"fix_task"`
		}
		Latest *struct {
			OSName         string `json:"os_name"`
			UpdatesPending *int   `json:"updates_pending"`
			SleepAC        *int   `json:"sleep_ac_minutes"`
			Firewall       string
			RunID          string `json:"run_id"`
		}
		History []json.RawMessage
	}
}

const adaInventory = "Some facts could not be read: firewall\n" +
	`RH-INVENTORY-V1 {"v":1,"disk_total_kb":100000000,"disk_free_kb":3000000,"os_name":"Ubuntu","os_version":"22.04","os_build":"6.8.0-45-generic",` +
	`"updates_pending":3,"updates_security":2,"uptime_seconds":3600,"boot_unix":1764400000,"battery_present":false,"sleep_ac_minutes":30,` +
	`"sleep_battery_minutes":30,"encryption":"on","errors":"firewall"}` + "\n"

func setCollect(t *testing.T, h *harness, on bool) {
	t.Helper()
	patchAs(t, h, "/api/v1/settings", map[string]any{"health_collect": on})
}

// auditAny counts audit events named event, whatever their resource.
func auditAny(h *harness, event string) int {
	h.t.Helper()
	var aud struct{ Data []struct{ Event string } }
	h.do("GET", "/api/v1/audit?page_size=500&event="+event, nil, 200, &aud)
	n := 0
	for _, e := range aud.Data {
		if e.Event == event {
			n++
		}
	}
	return n
}

func TestHealthInventoryStoredAndHealthComputed(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	ada := enrolTaskDevice(t, h, grp, "ada-laptop", "agent v2 os=linux ver=2 tasks=catalog")

	// Before: tasks on, no inventory, collection off.
	var rep healthRec
	h.do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 200, &rep)
	if rep.Data.Inventory != "none" || rep.Data.CollectEnabled || rep.Data.Latest != nil || len(rep.Data.History) != 0 {
		t.Fatalf("before: %+v", rep.Data)
	}

	// Collection on: a fleet schedule, admin-only, and the first run goes out now.
	setCollect(t, h, true)
	run := ada.nextTask(t)
	if auditAny(h, "task.create") < 1 {
		t.Fatal("collection schedule not audited")
	}
	out, stderr, err := ada.taskCmd(h, "task-fetch v1 "+run, "")
	if err != nil {
		t.Fatalf("fetch: %v %s", err, stderr)
	}
	var p struct {
		Task    string
		Params  map[string]string
		Timeout int `json:"timeout_seconds"`
	}
	if json.Unmarshal([]byte(out), &p) != nil || p.Task != "system.inventory" || len(p.Params) != 0 || p.Timeout != 600 {
		t.Fatalf("payload %q", out)
	}
	if out, _, err := ada.taskCmd(h, "task-result v1 "+run+" done 0", adaInventory); err != nil || out != "ok\n" {
		t.Fatalf("result: %q %v", out, err)
	}
	if auditCount(h, "device.inventory", "device:"+ada.id) != 1 {
		t.Fatal("inventory not audited")
	}

	h.do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 200, &rep)
	d := rep.Data
	if d.Inventory != "fresh" || !d.CollectEnabled || d.Latest == nil || d.Latest.OSName != "Ubuntu" || *d.Latest.UpdatesPending != 3 ||
		d.Latest.RunID != run || len(d.History) != 1 || d.Latest.Firewall != "" {
		t.Fatalf("after: %+v latest %+v", d, d.Latest)
	}
	rules := map[string]string{}
	for _, is := range d.Issues {
		rules[is.Rule] = is.Level
		if is.Rule == "sleep_on_ac" && (is.FixTask == nil || is.FixTask.Task != "power.set" || is.FixTask.Params["sleep_minutes"] != "0" ||
			is.FixTask.Params["on"] != "ac" || !is.FixTask.Available) {
			t.Fatalf("sleep fix: %+v", is.FixTask)
		}
	}
	if rules["disk_low"] != "critical" || rules["security_updates"] != "warning" || rules["sleep_on_ac"] != "warning" || d.Status != "critical" {
		t.Fatalf("issues %+v (status %s)", d.Issues, d.Status)
	}

	// The device list carries the brief and filters on it.
	var list struct {
		Data []struct {
			ID     string
			Health struct {
				Status string
				Issues int
				Top    string
			}
		}
	}
	h.do("GET", "/api/v1/devices?health=attention", nil, 200, &list)
	if len(list.Data) != 1 || list.Data[0].ID != ada.id || list.Data[0].Health.Status != "critical" || list.Data[0].Health.Issues != 3 ||
		!strings.HasPrefix(list.Data[0].Health.Top, "Low disk") {
		t.Fatalf("list: %+v", list.Data)
	}
	h.do("GET", "/api/v1/devices?health=ok", nil, 200, &list)
	if len(list.Data) != 0 {
		t.Fatalf("health=ok: %+v", list.Data)
	}
	h.do("GET", "/api/v1/devices?health=bogus", nil, 400, nil)

	// The fleet summary.
	var sum struct {
		Data struct {
			Devices        int
			ByStatus       map[string]int `json:"by_status"`
			TopIssues      []struct{ Rule, Level string; Devices int } `json:"top_issues"`
			CollectEnabled bool                                          `json:"collect_enabled"`
		}
	}
	h.do("GET", "/api/v1/health/summary", nil, 200, &sum)
	if sum.Data.Devices != 1 || sum.Data.ByStatus["critical"] != 1 || !sum.Data.CollectEnabled || len(sum.Data.TopIssues) == 0 ||
		sum.Data.TopIssues[0].Rule != "disk_low" || sum.Data.TopIssues[0].Devices != 1 {
		t.Fatalf("summary %+v", sum.Data)
	}

	// Newly critical goes to the notifier once (audited), not again on the next run.
	if err := h.app.Health.Evaluate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := h.app.Health.Evaluate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := auditCount(h, "device.health_critical", "device:"+ada.id); n != 1 {
		t.Fatalf("health_critical audited %d times", n)
	}

	// A malformed inventory is refused (audited failure); the stored one stays.
	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "system.inventory", "target": map[string]any{"device_ids": []string{ada.id}}}, 201, &sch)
	run2 := ada.nextTask(t)
	if _, _, err := ada.taskCmd(h, "task-fetch v1 "+run2, ""); err != nil {
		t.Fatal(err)
	}
	if out, _, err := ada.taskCmd(h, "task-result v1 "+run2+" done 0", `RH-INVENTORY-V1 {"v":1,"os_name":`); err != nil || out != "ok\n" {
		t.Fatalf("bad result: %q %v", out, err)
	}
	h.do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 200, &rep)
	if len(rep.Data.History) != 1 || rep.Data.Latest.RunID != run {
		t.Fatalf("a malformed inventory replaced the stored one: %+v", rep.Data.Latest)
	}
	if !auditHas(t, h, "device.inventory", "failure") {
		t.Fatal("malformed inventory not audited as a failure")
	}

	// Collection off: the schedule ends (audited); the facts stay.
	setCollect(t, h, false)
	h.do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 200, &rep)
	if rep.Data.CollectEnabled || rep.Data.Latest == nil {
		t.Fatalf("after off: %+v", rep.Data)
	}
	if auditAny(h, "task.delete") < 1 {
		t.Fatal("stopping the collection schedule not audited")
	}

	// Deleting the device deletes its inventories.
	h.do("DELETE", "/api/v1/devices/"+ada.id, nil, 204, nil)
	found := false
	h.app.Store.View(func(st *model.State) { _, found = st.DeviceHealth[ada.id] })
	if found {
		t.Fatal("inventory kept after the device was deleted")
	}
}

func TestHealthDeniedPaths(t *testing.T) {
	h := start(t)
	ops, lab := newGroup(t, h, "Ops"), newGroup(t, h, "Lab")
	ada := enrolTaskDevice(t, h, ops, "ada-laptop", "agent v2 os=linux ver=2 tasks=catalog")
	lab1 := enrolTaskDevice(t, h, lab, "lab-box", "")
	var op, viewer struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops}}, 201, &op)
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "role": "viewer", "group_ids": []string{lab}}, 201, &viewer)
	asOp, asViewer := h.as(op.Data.ID), h.as(viewer.Data.ID)

	// Group scoping: another group's device is 404 (never 403); own group is readable, by a viewer too.
	asOp.do("GET", "/api/v1/devices/"+lab1.id+"/health", nil, 404, nil)
	asViewer.do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 404, nil)
	asOp.do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 200, nil)
	asViewer.do("GET", "/api/v1/devices/"+lab1.id+"/health", nil, 200, nil)
	asOp.do("GET", "/api/v1/devices/dev_nosuchdevice/health", nil, 404, nil)
	var sum struct{ Data struct{ Devices int } }
	asViewer.do("GET", "/api/v1/health/summary", nil, 200, &sum)
	if sum.Data.Devices != 1 {
		t.Fatalf("viewer summary counts %d devices (another group's leaked?)", sum.Data.Devices)
	}

	// Collection is admin-only: an operator cannot switch it (and nothing is made).
	var s struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &s)
	asOp.do("PATCH", "/api/v1/settings", map[string]any{"health_collect": true}, 403, nil, "If-Match", s.Data.ETag)
	asOp.do("GET", "/api/v1/settings", nil, 403, nil)
	h.do("GET", "/api/v1/tasks/schedules", nil, 200, nil)
	if n := auditAny(h, "task.create"); n != 0 {
		t.Fatalf("an operator's refused toggle made %d schedules", n)
	}
	// Thresholds are validated.
	h.do("PATCH", "/api/v1/settings", map[string]any{"health_disk_crit_pct": 20}, 400, nil, "If-Match", s.Data.ETag)
	h.do("PATCH", "/api/v1/settings", map[string]any{"health_offline_warn_days": 0}, 400, nil, "If-Match", s.Data.ETag)

	// Only the server targets every device.
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "system.inventory", "target": map[string]any{"all": true}}, 400, nil)
	h.do("POST", "/api/v1/tasks/preview", map[string]any{"task": "system.inventory", "target": map[string]any{"all": true}}, 400, nil)

	// The system schedule: admins see it but cannot pause or stop it from Tasks; operators do not see it.
	setCollect(t, h, true)
	ada.nextTask(t)
	var scheds struct {
		Data []struct {
			ID string
		}
	}
	h.do("GET", "/api/v1/tasks/schedules", nil, 200, &scheds)
	if len(scheds.Data) != 1 {
		t.Fatalf("schedules %+v", scheds.Data)
	}
	id := scheds.Data[0].ID
	h.do("POST", "/api/v1/tasks/schedules/"+id+"/pause", nil, 409, nil)
	h.do("DELETE", "/api/v1/tasks/schedules/"+id, nil, 409, nil)
	setOperatorsRun(t, h, true)
	asOp.do("GET", "/api/v1/tasks/schedules/"+id, nil, 404, nil)
	asOp.do("POST", "/api/v1/tasks/schedules/"+id+"/pause", nil, 404, nil)
	// Its runs inherit the schedule's authorization, so only admins retry or cancel them.
	sysRuns := runsOf(t, h, "schedule_id="+id)
	if len(sysRuns) != 1 || sysRuns[0].DeviceID != ada.id || sysRuns[0].Task != "system.inventory" {
		t.Fatalf("system runs %+v", sysRuns)
	}
	asOp.do("POST", "/api/v1/tasks/runs/"+sysRuns[0].ID+"/cancel", nil, 403, nil)
	h.do("POST", "/api/v1/tasks/runs/"+sysRuns[0].ID+"/cancel", nil, 200, nil)
	asOp.do("POST", "/api/v1/tasks/runs/"+sysRuns[0].ID+"/retry", nil, 403, nil)
	h.do("POST", "/api/v1/tasks/runs/"+sysRuns[0].ID+"/retry", nil, 201, nil)
	var opScheds struct{ Data []struct{ ID string } }
	asOp.do("GET", "/api/v1/tasks/schedules", nil, 200, &opScheds)
	if len(opScheds.Data) != 0 {
		t.Fatalf("operator sees the fleet schedule: %+v", opScheds.Data)
	}
	// A device at level off gets no run and says why on its health page.
	var rep healthRec
	h.do("GET", "/api/v1/devices/"+lab1.id+"/health", nil, 200, &rep)
	if rep.Data.Inventory != "tasks_off" || rep.Data.InventoryWhy == "" {
		t.Fatalf("lab-box: %+v", rep.Data)
	}
	if rs := runsOf(t, h, "device_id="+lab1.id); len(rs) != 0 {
		t.Fatalf("an ineligible device got runs: %+v", rs)
	}
	// Turning it on twice keeps one schedule; the job keeps it too.
	setCollect(t, h, true)
	if err := h.app.Health.Evaluate(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.do("GET", "/api/v1/tasks/schedules", nil, 200, &scheds)
	live := 0
	for range scheds.Data {
		live++
	}
	if live != 1 {
		t.Fatalf("%d schedules after toggling on twice", live)
	}
}
