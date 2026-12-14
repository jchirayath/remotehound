// logs.errors (CLIENT_PROTOCOL §12.11): the read-only error log summary. The
// server checks `hours` with the device's rules before anything is stored,
// sends the default when it is left out, offers it to Windows devices, and
// keeps its output (log lines may name people) for admins: operators can
// neither run it nor read what it printed, even on their own group's devices.
//
// @kind:integration
// @feature:tasks
package integration

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func logsErrors(params map[string]string, devIDs ...string) map[string]any {
	return map[string]any{"task": "logs.errors", "params": params, "target": map[string]any{"device_ids": devIDs}}
}

func TestTaskLogsErrorsParametersAndPayload(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	ada := enrollTaskDevice(t, h, grp, "ada-laptop", "agent v2 os=linux ver=4 tasks=catalog")

	var cat struct {
		Data []struct {
			Name, Tab, Level string
			OS               []string `json:"os"`
			ReadOnly         bool     `json:"read_only"`
			AdminOutput      bool     `json:"admin_output"`
			Recurring        bool
			Timeout          int `json:"timeout_seconds"`
			Params           []struct {
				Name, Type, Default string
				Min, Max            *int
			}
		}
	}
	h.do("GET", "/api/v1/tasks/catalog", nil, 200, &cat)
	found := false
	for _, d := range cat.Data {
		if d.Name != "logs.errors" {
			continue
		}
		found = true
		if d.Tab != "targeted" || d.Level != "catalog" || !d.ReadOnly || !d.AdminOutput || !d.Recurring || d.Timeout != 600 ||
			!slices.Equal(d.OS, []string{"macos", "linux", "windows"}) || len(d.Params) != 1 {
			t.Fatalf("logs.errors: %+v", d)
		}
		if p := d.Params[0]; p.Name != "hours" || p.Type != "int" || p.Default != "24" || *p.Min != 1 || *p.Max != 168 {
			t.Fatalf("hours: %+v", p)
		}
	}
	if !found {
		t.Fatal("logs.errors not in the catalog")
	}

	// Refused before anything is stored.
	for _, c := range []struct {
		params map[string]string
		code   string
	}{
		{map[string]string{"hours": "0"}, "OUT_OF_RANGE"},
		{map[string]string{"hours": "169"}, "OUT_OF_RANGE"},
		{map[string]string{"hours": "24h"}, "OUT_OF_RANGE"},
		{map[string]string{"hours": "024"}, "OUT_OF_RANGE"},
		{map[string]string{"hours": "-1"}, "OUT_OF_RANGE"},
		{map[string]string{"hours": "24", "grep": "password"}, "UNKNOWN"},
	} {
		var pr problem
		h.do("POST", "/api/v1/tasks/schedules", logsErrors(c.params, ada.id), 400, &pr)
		if len(pr.Errors) != 1 || pr.Errors[0].Code != c.code {
			t.Errorf("%v: %+v, want %s", c.params, pr, c.code)
		}
	}
	if rs := runsOf(t, h, ""); len(rs) != 0 {
		t.Fatalf("a refused schedule created runs: %+v", rs)
	}
	ada.noTask(t)

	// Left out: the device gets the default, and the task's own time limit.
	h.do("POST", "/api/v1/tasks/schedules", logsErrors(nil, ada.id), 201, nil)
	run := ada.nextTask(t)
	out, stderr, err := ada.taskCmd(h, "task-fetch v1 "+run, "")
	if err != nil {
		t.Fatalf("fetch: %v %s", err, stderr)
	}
	var p struct {
		Task    string
		Params  map[string]string
		Timeout int `json:"timeout_seconds"`
	}
	if json.Unmarshal([]byte(out), &p) != nil || p.Task != "logs.errors" || p.Params["hours"] != "24" || len(p.Params) != 1 || p.Timeout != 600 {
		t.Fatalf("payload %q", out)
	}
	summary := "Error log summary: the last 24 hours (journalctl -p err).\nEntries: 3\n"
	if out, _, err := ada.taskCmd(h, "task-result v1 "+run+" done 0", summary); err != nil || out != "ok\n" {
		t.Fatalf("result: %q %v", out, err)
	}
	var one struct{ Data runRec }
	h.do("GET", "/api/v1/tasks/runs/"+run, nil, 200, &one)
	if one.Data.Status != "done" || deref(one.Data.Output) != summary {
		t.Fatalf("admin view: %+v %q", one.Data, deref(one.Data.Output))
	}

	// Windows: the catalog entry lists windows, so a v4 Windows system install gets it.
	win := enrollWindows(t, h, grp, "win-pc", "system", "agent v2 os=windows ver=4 host=WIN-PC tasks=catalog")
	h.do("POST", "/api/v1/tasks/schedules", logsErrors(map[string]string{"hours": "168"}, win.id), 201, nil)
	wrun := win.nextTask(t)
	if out, _, err := win.taskCmd(h, "task-fetch v1 "+wrun, ""); err != nil || !strings.Contains(out, `"hours":"168"`) {
		t.Fatalf("windows fetch: %q %v", out, err)
	}
}

func TestTaskLogsErrorsDeniedPaths(t *testing.T) {
	h := start(t)
	ops, lab := newGroup(t, h, "Ops"), newGroup(t, h, "Lab")
	ada := enrollTaskDevice(t, h, ops, "ada-laptop", "agent v2 os=linux ver=4 tasks=catalog")
	labDev := enrollTaskDevice(t, h, lab, "lab-box", "agent v2 os=linux ver=4 tasks=catalog")
	var op, viewer struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops}}, 201, &op)
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "role": "viewer", "group_ids": []string{ops}}, 201, &viewer)
	body := logsErrors(map[string]string{"hours": "12"}, ada.id)

	// Nobody but an admin may run it: not a viewer, and not an operator even
	// when operators may run catalog tasks (they could not read the result).
	h.as(viewer.Data.ID).do("POST", "/api/v1/tasks/schedules", body, 403, nil)
	h.as(op.Data.ID).do("POST", "/api/v1/tasks/schedules", body, 403, nil)
	setOperatorsRun(t, h, true)
	h.as(op.Data.ID).do("POST", "/api/v1/tasks/schedules", body, 403, nil)
	h.as(op.Data.ID).do("POST", "/api/v1/tasks/schedules", powerSet(ada.id), 201, nil) // other catalog tasks still allowed
	ada.nextTask(t)
	ada.noTask(t)

	// An admin's run on the operator's own group: the operator sees the run,
	// not its output; another group's run is 404 for them.
	h.do("POST", "/api/v1/tasks/schedules", body, 201, nil)
	run := ada.nextTask(t)
	if _, _, err := ada.taskCmd(h, "task-fetch v1 "+run, ""); err != nil {
		t.Fatal(err)
	}
	const logLine = "2026-11-30T09:00:00+0000 ada-laptop sshd[42]: Failed password for ada.lovelace from 198.51.100.7\n"
	if out, _, err := ada.taskCmd(h, "task-result v1 "+run+" done 0", logLine); err != nil || out != "ok\n" {
		t.Fatalf("result: %q %v", out, err)
	}
	var mine struct{ Data runRec }
	h.as(op.Data.ID).do("GET", "/api/v1/tasks/runs/"+run, nil, 200, &mine)
	if mine.Data.Status != "done" || strings.Contains(deref(mine.Data.Output), "ada.lovelace") || !strings.Contains(deref(mine.Data.Output), "admins only") {
		t.Fatalf("operator view: %+v %q", mine.Data, deref(mine.Data.Output))
	}
	var adm struct{ Data runRec }
	h.do("GET", "/api/v1/tasks/runs/"+run, nil, 200, &adm)
	if !strings.Contains(deref(adm.Data.Output), "ada.lovelace") {
		t.Fatalf("admin view: %q", deref(adm.Data.Output))
	}
	// Nor may the operator change an admin's logs.errors runs or schedules on
	// their own group: retry, cancel, pause, resume and delete are 403.
	h.as(op.Data.ID).do("POST", "/api/v1/tasks/runs/"+run+"/retry", nil, 403, nil)
	h.do("POST", "/api/v1/tasks/schedules", body, 201, nil)
	waiting := ada.nextTask(t)
	h.as(op.Data.ID).do("POST", "/api/v1/tasks/runs/"+waiting+"/cancel", nil, 403, nil)
	h.do("POST", "/api/v1/tasks/runs/"+waiting+"/cancel", nil, 200, nil)
	daily := logsErrors(nil, ada.id)
	daily["when"] = map[string]any{"kind": "daily", "time_of_day": "03:00"}
	var dsch schedRec
	h.do("POST", "/api/v1/tasks/schedules", daily, 201, &dsch)
	later := logsErrors(nil, ada.id)
	later["when"] = map[string]any{"kind": "once", "at": time.Now().Add(time.Hour)}
	var lsch schedRec
	h.do("POST", "/api/v1/tasks/schedules", later, 201, &lsch)
	for _, path := range []string{"/pause", "/resume"} {
		h.as(op.Data.ID).do("POST", "/api/v1/tasks/schedules/"+dsch.Data.ID+path, nil, 403, nil)
	}
	h.as(op.Data.ID).do("DELETE", "/api/v1/tasks/schedules/"+dsch.Data.ID, nil, 403, nil)
	h.as(op.Data.ID).do("DELETE", "/api/v1/tasks/schedules/"+lsch.Data.ID, nil, 403, nil)
	h.do("GET", "/api/v1/tasks/schedules/"+dsch.Data.ID, nil, 200, &dsch)
	if dsch.Data.State != "active" {
		t.Fatalf("operator changed an admin's logs.errors schedule: %+v", dsch.Data)
	}
	h.do("POST", "/api/v1/tasks/schedules", logsErrors(nil, labDev.id), 201, nil)
	labRun := labDev.nextTask(t)
	h.as(op.Data.ID).do("GET", "/api/v1/tasks/runs/"+labRun, nil, 404, nil)
	h.as(viewer.Data.ID).do("GET", "/api/v1/tasks/runs/"+run, nil, 403, nil)
	if !auditHas(t, h, "authz.denied", "denied") {
		t.Fatal("denials not audited")
	}
}
