// Security scans end to end in-process (ADR-0025): an admin starts
// security.scan, the device fetches it over the real tunnel and task login
// with the tools Settings allows at that moment, and its report shows on the
// device for admins only. Confirmed malware quarantines; a YARA match does
// not, and a clean scan clears nothing. Plus the denied paths: operators and
// viewers, other groups (404), no step-up, tools that are not allowed, and a
// report printed by another task. The audit log and Health name no subject.
//
// @kind:integration
// @feature:security-scan
package integration

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"

	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/secscan"
)

const scanAgent = "agent v2 os=linux ver=18 tasks=catalog"

type scanFinding struct {
	ID, Area, Severity, Title, Why, Fix, Subject, Status string
	SeenAt                                               time.Time `json:"seen_at"`
	Count                                                int
}

type scanRec struct {
	Data struct {
		DeviceID   string `json:"device_id"`
		State      string
		Complete   bool
		Level      int
		Counts     secscan.Counts
		ComparedAt *time.Time `json:"compared_at"`
		Latest     *struct {
			RunID     string `json:"run_id"`
			RunStatus string `json:"run_status"`
			Findings  []scanFinding
			Coverage  []struct{ Area, Title, Status, Reason string }
			Tools     []struct{ ID, Version string }
			Dropped   []string
		}
		Findings []scanFinding
		Expired  int
		Refused  *struct {
			RunID     string `json:"run_id"`
			Level     int
			RunStatus string `json:"run_status"`
			Reason    string
		}
		Resolved []scanFinding
		History  []struct {
			RunID string `json:"run_id"`
			State string
		}
	}
}

func scanOf(t *testing.T, h *harness, id string) scanRec {
	t.Helper()
	var rec scanRec
	h.do("GET", "/api/v1/devices/"+id+"/scan", nil, 200, &rec)
	return rec
}

func scanBody(params map[string]string, id string) map[string]any {
	return map[string]any{"task": "security.scan", "params": params, "target": map[string]any{"device_ids": []string{id}}}
}

type scanPayload struct {
	Task    string
	Params  map[string]string
	Timeout int `json:"timeout_seconds"`
}

// scanCmd is taskCmd for commands sent right after one another. The server
// takes one task login of a device at a time, and a new one can come before it
// let go of the last: it then closes without an answer, and the device tries
// again, as a real one does.
func scanCmd(h *harness, d *taskDevice, cmd, stdin string) (out, stderr string, err error) {
	for range 5 {
		out, stderr, err = d.taskCmd(h, cmd, stdin)
		if out != "" || stderr != "" || !errors.Is(err, io.EOF) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return out, stderr, err
}

func fetchRun(t *testing.T, h *harness, d *taskDevice) (string, scanPayload) {
	t.Helper()
	run := d.nextTask(t)
	out, stderr, err := scanCmd(h, d, "task-fetch v1 "+run, "")
	if err != nil {
		t.Fatalf("fetch: %v %s", err, stderr)
	}
	var p scanPayload
	if err := json.Unmarshal([]byte(out), &p); err != nil {
		t.Fatalf("payload %q: %v", out, err)
	}
	return run, p
}

func sendResult(t *testing.T, h *harness, d *taskDevice, run, output string) {
	t.Helper()
	if out, _, err := scanCmd(h, d, "task-result v1 "+run+" done 0", output); err != nil || out != "ok\n" {
		t.Fatalf("result: %q %v", out, err)
	}
}

// scanReport is a complete Linux report of run at level with these f lines.
func scanReport(run string, level int, findings ...string) string {
	ls := []string{fmt.Sprintf(`{"t":"head","v":1,"level":%d,"window_days":7,"started_unix":%d,"baseline":"known","tools":""}`, level, time.Now().Unix())}
	for _, a := range secscan.Areas(level, "linux") {
		ls = append(ls, `{"t":"cover","a":"`+a+`","s":"ok"}`)
	}
	ls = append(append(ls, findings...), fmt.Sprintf(`{"t":"end","f":%d,"capped":false}`, len(findings)))
	return "Checking sign-ins\n" + secscan.Marker + run + " " + strings.Join(ls, "\n"+secscan.Marker+run+" ") + "\n"
}

// scan starts a scan of d at level and answers it with these findings.
func scan(t *testing.T, h *harness, d *taskDevice, level int, findings ...string) string {
	t.Helper()
	h.do("POST", "/api/v1/tasks/schedules", scanBody(map[string]string{"level": fmt.Sprint(level)}, d.id), 201, nil)
	run, p := fetchRun(t, h, d)
	if p.Task != "security.scan" || p.Timeout != secscan.Timeout(level) {
		t.Fatalf("payload %+v", p)
	}
	sendResult(t, h, d, run, scanReport(run, level, findings...))
	return run
}

const (
	fSignin = `{"t":"f","id":"signin.success_after_failures","sub":"ada.lovelace from 198.51.100.7","n":12}`
	fTemp   = `{"t":"f","id":"persist.temp_path","sub":"/tmp/.hidden/updater"}`
	fUID0   = `{"t":"f","id":"account.uid0","sub":"toor2"}`
	fYara   = `{"t":"f","id":"malware.yara","sub":"Evil_Rule in /home/ada.lovelace/x.bin"}`
	fEicar  = `{"t":"f","id":"malware.detected","sub":"clamav|Eicar-Test-Signature|unknown","last_unix":%d}`
)

// scanSecrets are the subjects above: in no audit record, and not in Health.
var scanSecrets = []string{"ada.lovelace", "198.51.100.7", "/tmp/.hidden", "toor2", "Evil_Rule", "x.bin", "temp_path", "uid0"}

func TestScanReportForAdmins(t *testing.T) {
	h := start(t)
	ops, lab := newGroup(t, h, "Ops"), newGroup(t, h, "Lab")
	ada := enrollTaskDevice(t, h, ops, "ada-box", scanAgent)
	lab1 := enrollTaskDevice(t, h, lab, "lab-box", "")
	if rec := scanOf(t, h, ada.id); rec.Data.State != "none" || rec.Data.Latest != nil || rec.Data.Resolved == nil || rec.Data.History == nil {
		t.Fatalf("before: %+v", rec.Data)
	}

	run := scan(t, h, ada, 1, fSignin, fTemp, fUID0)
	rec := scanOf(t, h, ada.id)
	if rec.Data.State != "findings" || !rec.Data.Complete || rec.Data.Level != 1 || rec.Data.Counts != (secscan.Counts{Critical: 1, High: 2}) ||
		rec.Data.Latest.RunID != run || len(rec.Data.Latest.Findings) != 3 || len(rec.Data.Latest.Coverage) != 4 || rec.Data.ComparedAt != nil {
		t.Fatalf("after: %+v", rec.Data)
	}
	if f := rec.Data.Latest.Findings[0]; f.ID != "account.uid0" || f.Severity != "critical" || f.Area != "account" || f.Title == "" || f.Why == "" || f.Fix == "" || f.Subject != "toor2" || f.Status != "new" {
		t.Fatalf("finding: %+v", f)
	}

	// Who may read it: admins. 403 in the group, 404 outside it. The same for
	// the run's output and the catalog.
	var op, viewer struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops}}, 201, &op)
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "role": "viewer", "group_ids": []string{ops}}, 201, &viewer)
	for _, u := range []*harness{h.as(op.Data.ID), h.as(viewer.Data.ID)} {
		u.do("GET", "/api/v1/devices/"+ada.id+"/scan", nil, 403, nil)
		u.do("GET", "/api/v1/devices/"+lab1.id+"/scan", nil, 404, nil)
		u.do("GET", "/api/v1/devices/dev_nosuchdevice/scan", nil, 404, nil)
		u.do("GET", "/api/v1/security-scan/catalog", nil, 403, nil)
	}
	if !auditHas(t, h, "authz.denied", "denied") {
		t.Error("the refusal was not audited")
	}
	var one struct{ Data runRec }
	h.as(op.Data.ID).do("GET", "/api/v1/tasks/runs/"+run, nil, 200, &one)
	if o := deref(one.Data.Output); strings.Contains(o, "ada.lovelace") || !strings.Contains(o, "admins only") {
		t.Errorf("an operator reads the output: %q", o)
	}
	h.do("GET", "/api/v1/tasks/runs/"+run, nil, 200, &one)
	if o := deref(one.Data.Output); o != "Checking sign-ins\nReport: 9 lines, removed from this output.\n" {
		t.Errorf("stored output: %q", o)
	}

	// Health shows how many, to everyone who sees the device.
	var hr healthRec
	h.as(viewer.Data.ID).do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 200, &hr)
	i := slices.IndexFunc(hr.Data.Issues, func(x struct {
		Rule, Level, Title, Reason, Fix string
		FixTask                         *struct {
			Task      string
			Params    map[string]string
			Available bool
		} `json:"fix_task"`
	}) bool {
		return x.Rule == "scan_findings"
	})
	if i < 0 || hr.Data.Issues[i].Level != "critical" || !strings.Contains(hr.Data.Issues[i].Reason, "1 critical and 2 high") {
		t.Fatalf("health: %+v", hr.Data.Issues)
	}

	// Audited once, with counts.
	at := lastAudit(t, h, "device.scan")
	if auditCount(h, "device.scan", "device:"+ada.id) != 1 || at["outcome"] != "success" || at["critical"] != 1.0 || at["high"] != 2.0 || at["level"] != 1.0 || at["run_id"] != run {
		t.Fatalf("audit: %v", at)
	}
	noSubjects(t, h, ada.id)

	// The next scan: what is new, still there and resolved.
	scan(t, h, ada, 1, fUID0, `{"t":"f","id":"account.new_user","sub":"eve"}`)
	rec = scanOf(t, h, ada.id)
	st := map[string]string{}
	for _, f := range append(rec.Data.Latest.Findings, rec.Data.Resolved...) {
		st[f.ID] = f.Status
	}
	if !maps.Equal(st, map[string]string{"account.uid0": "existing", "account.new_user": "new", "signin.success_after_failures": "resolved", "persist.temp_path": "resolved"}) || rec.Data.ComparedAt == nil {
		t.Fatalf("compared: %v", st)
	}

	// The last 5 are kept, and they go with the device.
	for range 5 {
		scan(t, h, ada, 1)
	}
	if rec = scanOf(t, h, ada.id); len(rec.Data.History) != 5 || rec.Data.State != "ok" {
		t.Fatalf("history: %+v", rec.Data.History)
	}
	h.do("DELETE", "/api/v1/devices/"+ada.id, nil, 204, nil)
	h.app.Store.View(func(st *model.State) {
		if len(st.DeviceScans) != 0 {
			t.Error("the reports outlived the device")
		}
	})
}

// noSubjects fails when the audit log, or the device's health, holds
// anything a finding was about.
func noSubjects(t *testing.T, h *harness, id string) {
	t.Helper()
	for what, path := range map[string]string{"audit": "/api/v1/audit?page_size=500", "health": "/api/v1/devices/" + id + "/health", "fleet health": "/api/v1/devices"} {
		body := h.raw("GET", path)
		if body == "" {
			t.Fatalf("%s: no body", what)
		}
		for _, s := range scanSecrets {
			if strings.Contains(body, s) {
				t.Errorf("%s names %q", what, s)
			}
		}
	}
}

func TestScanQuarantinesOnlyConfirmedMalware(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	ada := enrollTaskDevice(t, h, ops, "ada-box", scanAgent)

	// A YARA match, an odd sign-in and a weak setting do not quarantine.
	scan(t, h, ada, 3, fYara, fSignin, fUID0)
	if rec := postureOf(t, h, ada.id); rec.Data.AtRisk || rec.Data.State != "unknown" {
		t.Fatalf("quarantined without confirmed malware: %+v", rec.Data)
	}

	// A posture report first, to see that the scan leaves it alone.
	checkNow(t, h, ada.id)
	prun := runPosture(t, h, ada, postureLine(""))

	eicar := func(ago time.Duration) string { return fmt.Sprintf(fEicar, time.Now().Add(-ago).Unix()) }
	scan(t, h, ada, 2, eicar(time.Hour))
	rec := postureOf(t, h, ada.id)
	if !rec.Data.AtRisk || len(rec.Data.Findings) != 1 || rec.Data.Findings[0].Threat.Name != "Eicar-Test-Signature" || rec.Data.Findings[0].Threat.Source != "clamav" {
		t.Fatalf("a ClamAV detection did not quarantine: %+v", rec.Data)
	}
	if len(rec.Data.History) != 1 || rec.Data.Latest.RunID != prun {
		t.Fatalf("the scan replaced the posture report: %+v", rec.Data.Latest)
	}
	if auditCount(h, "device.posture_at_risk", "device:"+ada.id) != 1 || auditCount(h, "device.posture", "device:"+ada.id) != 1 {
		t.Error("the quarantine is not audited once")
	}
	if st, body := h.call("POST", "/api/v1/devices/"+ada.id+"/connect", map[string]any{"service": "ssh"}); st != 409 || code(body) != "DEVICE_AT_RISK" {
		t.Fatalf("connect: %d %v", st, body)
	}

	// A clean scan clears nothing.
	scan(t, h, ada, 2)
	if rec := postureOf(t, h, ada.id); !rec.Data.AtRisk || len(rec.Data.Findings) != 1 {
		t.Fatalf("a clean scan lifted the quarantine: %+v", rec.Data)
	}
	noSubjects(t, h, ada.id)

	// Cleared by an admin: the same detection in a later scan stays
	// acknowledged, though ClamAV gives it the time of that scan.
	a := wt.New(wt.ES256)
	pk := registerPasskey(t, h, a, "Ada key")
	if err := h.app.Store.Update(func(st *model.State) error { st.Passkeys[pk].CreatedAt = time.Now().Add(-25 * time.Hour); return nil }); err != nil {
		t.Fatal(err)
	}
	confirmed(t, h, a, "POST", "/api/v1/devices/"+ada.id+"/posture/clear", map[string]any{"note": "Test file, removed."}, "device.posture_clear", 200)
	scan(t, h, ada, 2, eicar(time.Minute))
	if rec := postureOf(t, h, ada.id); rec.Data.AtRisk {
		t.Fatal("an acknowledged detection quarantined again")
	}

	// On a device with cloud files the malware area never settles a finding,
	// though its scan is complete. Clear does.
	cloud := func() {
		t.Helper()
		h.do("POST", "/api/v1/tasks/schedules", scanBody(map[string]string{"level": "2"}, ada.id), 201, nil)
		run, _ := fetchRun(t, h, ada)
		sendResult(t, h, ada, run, strings.Replace(scanReport(run, 2), `"a":"malware","s":"ok"`, `"a":"malware","s":"partial","r":"cloud_files"`, 1))
	}
	scan(t, h, ada, 2, `{"t":"f","id":"malware.detected","sub":"clamav|Win.Other-1|active"}`)
	cloud()
	if rec := scanOf(t, h, ada.id); !rec.Data.Complete || rec.Data.Counts.Critical != 1 || rec.Data.Findings[0].Status != "not_rechecked" {
		t.Fatalf("with cloud files: %+v", rec.Data)
	}
	confirmed(t, h, a, "POST", "/api/v1/devices/"+ada.id+"/posture/clear", map[string]any{"note": "Removed."}, "device.posture_clear", 200)
	if rec := scanOf(t, h, ada.id); rec.Data.State != "ok" || len(rec.Data.Findings) != 0 {
		t.Fatalf("after Clear: %+v", rec.Data)
	}
	cloud()
	if rec := scanOf(t, h, ada.id); rec.Data.State != "ok" {
		t.Fatalf("it came back: %+v", rec.Data)
	}

	// A name on the ignore list never does.
	patchAs(t, h, "/api/v1/settings", map[string]any{"posture_ignore": []string{"PUA.Test-1"}})
	scan(t, h, ada, 2, `{"t":"f","id":"malware.detected","sub":"clamav|PUA.Test-1|active"}`)
	if rec := postureOf(t, h, ada.id); rec.Data.AtRisk {
		t.Fatal("an ignored name quarantined")
	}
}

func TestScanToolsAndLevelFollowSettings(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	ada := enrollTaskDevice(t, h, ops, "ada-box", scanAgent)
	var set struct {
		Data struct {
			ETag  string
			Level int      `json:"security_scan_level"`
			Tools []string `json:"security_scan_tools"`
		}
	}
	all := secscan.ToolIDs()
	h.do("GET", "/api/v1/settings", nil, 200, &set)
	if set.Data.Level != 1 || !slices.Equal(set.Data.Tools, all) {
		t.Fatalf("defaults: %+v", set.Data)
	}

	// Without params: the default level, every allowed tool.
	h.do("POST", "/api/v1/tasks/schedules", scanBody(nil, ada.id), 201, nil)
	run, p := fetchRun(t, h, ada)
	if !maps.Equal(p.Params, map[string]string{"level": "1", "tools": "clamav,lynis,trivy,yara"}) || p.Timeout != 900 {
		t.Fatalf("defaults: %+v", p)
	}
	sendResult(t, h, ada, run, scanReport(run, 1))

	// A daily schedule without tools: what Settings allow at each fetch.
	// Nothing is filled in on the schedule or the run.
	body := scanBody(map[string]string{"level": "3"}, ada.id)
	body["when"] = map[string]any{"kind": "daily", "time_of_day": "03:00", "window_minutes": 1440}
	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", body, 201, &sch)
	picked := scanBody(map[string]string{"level": "2", "tools": "lynis,clamav"}, ada.id)
	picked["when"] = body["when"]
	var sub schedRec
	h.do("POST", "/api/v1/tasks/schedules", picked, 201, &sub)
	due := func(id string) (string, scanPayload) {
		t.Helper()
		if err := h.app.Store.Update(func(st *model.State) error {
			at := time.Now().Add(-time.Minute)
			st.TaskSchedules[id].NextRunAt = &at
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := h.app.Tasks.Tick(t.Context()); err != nil {
			t.Fatal(err)
		}
		return fetchRun(t, h, ada)
	}
	stored := func(id, run string, want map[string]string) {
		t.Helper()
		h.app.Store.View(func(st *model.State) {
			if got := st.TaskSchedules[id].Params; !maps.Equal(got, want) {
				t.Errorf("schedule stores %v, want %v", got, want)
			}
			if got := st.TaskRuns[run].Params; !maps.Equal(got, want) {
				t.Errorf("run stores %v, want %v", got, want)
			}
		})
	}
	patchAs(t, h, "/api/v1/settings", map[string]any{"security_scan_tools": []string{"yara", "clamav", "yara"}})
	run, p = due(sch.Data.ID)
	if p.Params["tools"] != "clamav,yara" || p.Params["level"] != "3" || p.Timeout != 10800 {
		t.Fatalf("after a change of Settings: %+v", p)
	}
	stored(sch.Data.ID, run, map[string]string{"level": "3"})
	if v := getLive(t, h, run); v.TimeoutSeconds != 10800 {
		t.Errorf("the run's view says %d s", v.TimeoutSeconds)
	}
	if at := lastAudit(t, h, "task.run_fetch"); at["tools"] != "clamav,yara" || at["level"] != "3" {
		t.Errorf("fetch audit: %v", at)
	}
	sendResult(t, h, ada, run, scanReport(run, 3))

	// A picked list is stored as picked and cut at the fetch.
	run, p = due(sub.Data.ID)
	if p.Params["tools"] != "clamav" || p.Timeout != 3600 {
		t.Fatalf("picked: %+v", p)
	}
	sendResult(t, h, ada, run, scanReport(run, 2))

	// None allowed: an explicit empty list stays one, also after a restart.
	patchAs(t, h, "/api/v1/settings", map[string]any{"security_scan_tools": []string{}, "security_scan_level": 2})
	h.do("GET", "/api/v1/settings", nil, 200, &set)
	if set.Data.Tools == nil || len(set.Data.Tools) != 0 || set.Data.Level != 2 {
		t.Fatalf("empty: %+v", set.Data)
	}
	var raw []byte
	h.app.Store.View(func(st *model.State) { raw, _ = json.Marshal(st.Settings) })
	var back model.Settings
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	back.HealthDefaults()
	back.FillDefaults()
	if len(secscan.Allowed(&back)) != 0 {
		t.Fatal("an empty list turned into all tools after a store load")
	}
	run, p = due(sch.Data.ID)
	if _, ok := p.Params["tools"]; ok {
		t.Fatalf("tools sent though none are allowed: %+v", p)
	}
	sendResult(t, h, ada, run, scanReport(run, 3))

	// Asking for a tool that is not allowed gets none, and does not turn into
	// "left out" when Settings allow it again.
	var one schedRec
	h.do("POST", "/api/v1/tasks/schedules", scanBody(map[string]string{"tools": "trivy"}, ada.id), 201, &one)
	patchAs(t, h, "/api/v1/settings", map[string]any{"security_scan_tools": all})
	run, p = fetchRun(t, h, ada)
	if !maps.Equal(p.Params, map[string]string{"level": "2"}) {
		t.Fatalf("a tool that was not allowed: %+v", p)
	}
	stored(one.Data.ID, run, map[string]string{"level": "2", "tools": ""})

	// Unknown tools are refused, in a run and in Settings.
	h.do("POST", "/api/v1/tasks/schedules", scanBody(map[string]string{"tools": "netcat"}, ada.id), 400, nil)
	h.do("GET", "/api/v1/settings", nil, 200, &set)
	for _, bad := range []map[string]any{{"security_scan_tools": []string{"netcat"}}, {"security_scan_level": 0}, {"security_scan_level": 4}} {
		h.do("PATCH", "/api/v1/settings", bad, 400, nil, "If-Match", set.Data.ETag)
	}

	// The catalog for the console.
	var cat struct{ Data secscan.CatalogView }
	h.do("GET", "/api/v1/security-scan/catalog", nil, 200, &cat)
	if cat.Data.DefaultLevel != 2 || len(cat.Data.Levels) != 3 || cat.Data.Levels[2].TimeoutSeconds != 10800 || len(cat.Data.Tools) != len(all) || !cat.Data.Tools[0].Allowed {
		t.Fatalf("catalog: %+v", cat.Data)
	}
}

func TestScanDeniedPaths(t *testing.T) {
	h := start(t)
	ops, lab := newGroup(t, h, "Ops"), newGroup(t, h, "Lab")
	ada := enrollTaskDevice(t, h, ops, "ada-box", scanAgent)
	old := enrollTaskDevice(t, h, ops, "old-box", "agent v2 os=linux ver=17 tasks=catalog")
	lab1 := enrollTaskDevice(t, h, lab, "lab-box", scanAgent)
	var op struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops}}, 201, &op)
	asOp := h.as(op.Data.ID)

	// Operators never run it, also when they may run catalog tasks.
	setOperatorsRun(t, h, true)
	asOp.do("POST", "/api/v1/tasks/schedules", scanBody(nil, ada.id), 403, nil)
	asOp.do("POST", "/api/v1/tasks/schedules", scanBody(nil, lab1.id), 403, nil)
	var s struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &s)
	asOp.do("PATCH", "/api/v1/settings", map[string]any{"security_scan_level": 3}, 403, nil, "If-Match", s.Data.ETag)

	// A client that does not know the task gets no run.
	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", scanBody(nil, old.id), 201, &sch)
	if rs := runsOf(t, h, "schedule_id="+sch.Data.ID); len(rs) != 1 || rs[0].Status != "not_eligible" || !strings.Contains(rs[0].Reason, "v18") {
		t.Fatalf("client 17: %+v", rs)
	}

	// Another task that prints a report, with malware: ignored.
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "logs.errors", "target": map[string]any{"device_ids": []string{ada.id}}}, 201, nil)
	run, _ := fetchRun(t, h, ada)
	sendResult(t, h, ada, run, scanReport(run, 1, `{"t":"f","id":"malware.detected","sub":"clamav|Eicar|active"}`))
	if rec := scanOf(t, h, ada.id); rec.Data.State != "none" {
		t.Fatalf("another task's output counted as a scan: %+v", rec.Data)
	}
	// A report of another level, and one with another run's ID: refused and audited.
	h.do("POST", "/api/v1/tasks/schedules", scanBody(map[string]string{"level": "1"}, ada.id), 201, nil)
	run, _ = fetchRun(t, h, ada)
	sendResult(t, h, ada, run, scanReport(run, 3, fUID0))
	h.do("POST", "/api/v1/tasks/schedules", scanBody(map[string]string{"level": "1"}, ada.id), 201, nil)
	run2, _ := fetchRun(t, h, ada)
	sendResult(t, h, ada, run2, scanReport(run, 1, fUID0))
	if rec := scanOf(t, h, ada.id); rec.Data.State != "none" {
		t.Fatalf("a refused report was stored: %+v", rec.Data)
	}
	if rf := scanOf(t, h, ada.id).Data.Refused; rf == nil || rf.RunID != run2 || rf.Reason != "no_report" || rf.Level != 1 {
		t.Errorf("the refusal is not shown: %+v", rf)
	}
	if auditCountOutcome(h, "device.scan", "failure") != 2 {
		t.Error("refused reports are not audited")
	}
	if rec := postureOf(t, h, ada.id); rec.Data.AtRisk {
		t.Error("output that is not a report quarantined")
	}

	// A report that leaves things out is incomplete, never clean.
	h.do("POST", "/api/v1/tasks/schedules", scanBody(map[string]string{"level": "1"}, ada.id), 201, nil)
	run, _ = fetchRun(t, h, ada)
	sendResult(t, h, ada, run, strings.Replace(scanReport(run, 1), `"a":"signin","s":"ok"`, `"a":"signin","s":"unavailable","r":"no_log"`, 1))
	if rec := scanOf(t, h, ada.id); rec.Data.State != "incomplete" || rec.Data.Complete {
		t.Fatalf("partial: %+v", rec.Data)
	}
	var hr healthRec
	h.do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 200, &hr)
	found := false
	for _, is := range hr.Data.Issues {
		found = found || is.Rule == "scan_incomplete" && is.Level == "info"
	}
	if !found {
		t.Errorf("health: %+v", hr.Data.Issues)
	}

	// So is one the device capped, with every area ok: in the card, in the
	// audit log and in Health.
	h.do("POST", "/api/v1/tasks/schedules", scanBody(map[string]string{"level": "1"}, ada.id), 201, nil)
	run, _ = fetchRun(t, h, ada)
	sendResult(t, h, ada, run, strings.Replace(scanReport(run, 1), `"capped":false`, `"capped":true`, 1))
	if rec := scanOf(t, h, ada.id); rec.Data.State != "incomplete" || rec.Data.Complete {
		t.Fatalf("capped: %+v", rec.Data)
	}
	if at := lastAudit(t, h, "device.scan"); at["complete"] != false || at["capped"] != true || at["areas_not_covered"] != 0.0 {
		t.Errorf("capped: audit %v", at)
	}
	if b := h.raw("GET", "/api/v1/devices/"+ada.id+"/health"); !strings.Contains(b, "found more than a report can hold") {
		t.Errorf("capped: health %s", b)
	}

	// More packages than the client lists is no gap: complete, and Health is quiet.
	h.do("POST", "/api/v1/tasks/schedules", scanBody(map[string]string{"level": "3"}, ada.id), 201, nil)
	run, _ = fetchRun(t, h, ada)
	var pkgs []string
	for i := range 40 {
		pkgs = append(pkgs, fmt.Sprintf(`{"t":"f","id":"vuln.package","sub":"pkg%d 1.0: CVE-2026-%d","sev":"low"}`, i, 1000+i))
	}
	sendResult(t, h, ada, run, strings.Replace(scanReport(run, 3, pkgs...), `"a":"vuln","s":"ok"`, `"a":"vuln","s":"partial","r":"top_only"`, 1))
	if rec := scanOf(t, h, ada.id); rec.Data.State != "findings" || !rec.Data.Complete || len(rec.Data.Latest.Findings) != 40 {
		t.Fatalf("top_only: state %s, complete %v", rec.Data.State, rec.Data.Complete)
	}
	if at := lastAudit(t, h, "device.scan"); at["complete"] != true || at["capped"] != false || at["areas_not_covered"] != 0.0 {
		t.Errorf("top_only: audit %v", at)
	}
	if b := h.raw("GET", "/api/v1/devices/"+ada.id+"/health"); strings.Contains(b, "scan_incomplete") {
		t.Errorf("top_only: health %s", b)
	}

	// Trivy does not support the system: the same, and the card's data says
	// that the area was skipped. A tool that could not be downloaded is a gap.
	for _, c := range []struct {
		cover    string
		complete bool
	}{{`"s":"skipped","r":"unsupported_os"`, true}, {`"s":"unavailable","r":"download_failed"`, false}} {
		h.do("POST", "/api/v1/tasks/schedules", scanBody(map[string]string{"level": "3"}, ada.id), 201, nil)
		run, _ = fetchRun(t, h, ada)
		sendResult(t, h, ada, run, strings.Replace(scanReport(run, 3), `"a":"vuln","s":"ok"`, `"a":"vuln",`+c.cover, 1))
		if rec := scanOf(t, h, ada.id); rec.Data.Complete != c.complete {
			t.Errorf("%s: complete %v", c.cover, rec.Data.Complete)
		}
		if at := lastAudit(t, h, "device.scan"); at["complete"] != c.complete {
			t.Errorf("%s: audit %v", c.cover, at)
		}
		if b := h.raw("GET", "/api/v1/devices/"+ada.id+"/health"); strings.Contains(b, "scan_incomplete") == c.complete {
			t.Errorf("%s: health %s", c.cover, b)
		}
		b := h.raw("GET", "/api/v1/devices/"+ada.id+"/scan")
		if c.complete && !strings.Contains(b, `"status":"skipped","reason":"unsupported_os","note":true`) {
			t.Errorf("the card cannot say that vulnerabilities were not checked: %s", b)
		}
	}

	// With a passkey registered, starting a scan and changing its settings
	// ask for it.
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")
	st, body := h.call("POST", "/api/v1/tasks/schedules", scanBody(nil, ada.id))
	if _, _, action := stepUpChallenge(t, st, body); action != "task.run" {
		t.Fatalf("action %q", action)
	}
	ada.noTask(t)
	for _, p := range []map[string]any{{"security_scan_level": 3}, {"security_scan_tools": []string{}}} {
		h.do("GET", "/api/v1/settings", nil, 200, &s)
		st, out := h.call("PATCH", "/api/v1/settings", p, "If-Match", s.Data.ETag)
		if _, _, action := stepUpChallenge(t, st, out); action != "settings.security" {
			t.Fatalf("%v: action %q", p, action)
		}
	}
}

// A scan that did not finish still reported: its findings count, its malware
// quarantines, and it never reads as complete. Nothing it, a lower level or a
// refused report left out makes an earlier finding go away.
func TestScanFindingsStandUntilLookedForAgain(t *testing.T) {
	for _, status := range []string{"timed_out 124", "failed 1", "interrupted -1"} {
		t.Run(status, func(t *testing.T) {
			h := start(t)
			ada := enrollTaskDevice(t, h, newGroup(t, h, "Ops"), "ada-box", scanAgent)
			begin := func(level string) string {
				t.Helper()
				h.do("POST", "/api/v1/tasks/schedules", scanBody(map[string]string{"level": level}, ada.id), 201, nil)
				run, _ := fetchRun(t, h, ada)
				return run
			}
			run := begin("3")
			out := scanReport(run, 3, fYara, fmt.Sprintf(fEicar, time.Now().Unix()))
			if o, _, err := scanCmd(h, ada, "task-result v1 "+run+" "+status, out); err != nil || o != "ok\n" {
				t.Fatalf("result %q %v", o, err)
			}
			word, _, _ := strings.Cut(status, " ")
			rec := scanOf(t, h, ada.id)
			if rec.Data.State != "findings" || rec.Data.Complete || rec.Data.Latest.RunStatus != word || rec.Data.Counts != (secscan.Counts{Critical: 1, High: 1}) {
				t.Fatalf("stored: %+v", rec.Data)
			}
			if p := postureOf(t, h, ada.id); !p.Data.AtRisk || len(p.Data.Findings) != 1 {
				t.Fatalf("its malware did not quarantine: %+v", p.Data)
			}

			// Other malware on a device at risk: on record, and nothing else changes.
			scan(t, h, ada, 3, fYara, `{"t":"f","id":"malware.detected","sub":"clamav|Win.Other-1|active"}`)
			if at := lastAudit(t, h, "device.posture_at_risk"); at["already"] != true || !strings.Contains(fmt.Sprint(at["findings"]), "Win.Other-1") || strings.Contains(fmt.Sprint(at["findings"]), "Eicar") {
				t.Errorf("audit: %v", at)
			}
			if n := auditCount(h, "device.posture_at_risk", "device:"+ada.id); n != 2 {
				t.Errorf("%d records", n)
			}

			// An empty level 1 scan did not look for either.
			scan(t, h, ada, 1)
			rec = scanOf(t, h, ada.id)
			if rec.Data.State != "findings" || !rec.Data.Complete || len(rec.Data.Latest.Findings) != 0 || len(rec.Data.Findings) != 2 || rec.Data.Findings[0].Status != "not_rechecked" || rec.Data.Findings[0].SeenAt.IsZero() {
				t.Fatalf("after level 1: %+v", rec.Data)
			}
			if b := h.raw("GET", "/api/v1/devices/"+ada.id+"/health"); !strings.Contains(b, "scan_findings") || !strings.Contains(b, "not checked again since") {
				t.Errorf("health: %s", b)
			}
			noSubjects(t, h, ada.id)

			// 30 days without a check: the YARA match and the malware stay, a
			// startup item does not, in the card and in Health alike.
			if err := h.app.Store.Update(func(st *model.State) error {
				sc := st.DeviceScans[ada.id]
				sc.Open = append(sc.Open, model.ScanOpen{ScanFinding: model.ScanFinding{ID: "persist.temp_path", Subject: "/tmp/.hidden/updater"}, Level: 3})
				for i := range sc.Open {
					sc.Open[i].SeenAt = time.Now().Add(-30*24*time.Hour - time.Minute)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if rec = scanOf(t, h, ada.id); rec.Data.Expired != 1 || len(rec.Data.Findings) != 2 || rec.Data.Counts != (secscan.Counts{Critical: 1, High: 1}) {
				t.Errorf("expired: %+v", rec.Data)
			}
			if b := h.raw("GET", "/api/v1/devices/"+ada.id+"/health"); !strings.Contains(b, "1 critical and 1 high findings from earlier scans") {
				t.Errorf("health: %s", b)
			}

			// A refused report: the result shown is not current.
			run = begin("1")
			sendResult(t, h, ada, run, "no report\n")
			rec = scanOf(t, h, ada.id)
			if rec.Data.Refused == nil || rec.Data.Refused.Reason != "no_report" || rec.Data.Complete || len(rec.Data.Findings) != 2 {
				t.Fatalf("refused: %+v", rec.Data)
			}
			if b := h.raw("GET", "/api/v1/devices/"+ada.id+"/health"); !strings.Contains(b, "scan_incomplete") {
				t.Errorf("health: %s", b)
			}
			// The next good one looked everywhere: all gone, and the refusal with it.
			scan(t, h, ada, 3)
			if rec = scanOf(t, h, ada.id); rec.Data.State != "ok" || rec.Data.Refused != nil || len(rec.Data.Resolved) != 3 {
				t.Fatalf("after level 3: %+v", rec.Data)
			}
		})
	}
}

// A Windows device gets no YARA, whatever was picked, and its level 3 scan is
// complete without it.
func TestScanOnWindowsHasNoYara(t *testing.T) {
	h := start(t)
	pc := enrollTaskDevice(t, h, newGroup(t, h, "Ops"), "pc", "agent v2 os=windows ver=13 tasks=catalog")
	if err := h.app.Store.Update(func(st *model.State) error { st.Devices[pc.id].OS = "windows"; return nil }); err != nil {
		t.Fatal(err)
	}
	for picked, want := range map[string]string{"": "hayabusa", "yara,hayabusa": "hayabusa", "yara": ""} {
		params := map[string]string{"level": "3"}
		if picked != "" {
			params["tools"] = picked
		}
		h.do("POST", "/api/v1/tasks/schedules", scanBody(params, pc.id), 201, nil)
		run, p := fetchRun(t, h, pc)
		if p.Params["tools"] != want {
			t.Errorf("picked %q: sent %v", picked, p.Params)
		}
		ls := []string{fmt.Sprintf(`{"t":"head","v":1,"level":3,"window_days":7,"started_unix":%d,"baseline":"known","tools":""}`, time.Now().Unix())}
		for _, a := range []string{"signin", "account", "persist", "config", "malware", "events"} {
			ls = append(ls, `{"t":"cover","a":"`+a+`","s":"ok"}`)
		}
		sendResult(t, h, pc, run, secscan.Marker+run+" "+strings.Join(append(ls, `{"t":"end","f":0,"capped":false}`), "\n"+secscan.Marker+run+" ")+"\n")
		if rec := scanOf(t, h, pc.id); rec.Data.State != "ok" || !rec.Data.Complete || rec.Data.Latest.RunID != run {
			t.Errorf("picked %q: %+v", picked, rec.Data)
		}
	}
	if b := h.raw("GET", "/api/v1/devices/"+pc.id+"/health"); strings.Contains(b, "scan_incomplete") {
		t.Errorf("health: %s", b)
	}
}

// Findings are kept in the device's reports only, never in the output of the
// run: whatever its status, for a hostile or oversized report, and for a
// result delivered twice.
func TestScanOutputIsStoredWithoutFindings(t *testing.T) {
	line := func(run, obj string) string { return secscan.Marker + run + " " + obj + "\n" }
	for name, c := range map[string]struct {
		status string
		out    func(run string) string
	}{
		"done":               {"done 0", func(run string) string { return scanReport(run, 1, fSignin, fTemp, fUID0) }},
		"failed":             {"failed 1", func(run string) string { return scanReport(run, 1, fSignin) }},
		"timed out":          {"timed_out 124", func(run string) string { return "Checking\n" + line(run, fSignin) }},
		"interrupted":        {"interrupted -1", func(run string) string { return strings.TrimSpace(line(run, fSignin)) }},
		"refused":            {"refused -1", func(run string) string { return line(run, fSignin) }},
		"no head, other run": {"done 0", func(run string) string { return line("run_other1234567", fSignin) + line(run, fTemp) }},
		"not at the start":   {"done 0", func(run string) string { return "x\r" + line(run, fSignin) + " \t" + line(run, fTemp) }},
		"a long line":        {"done 0", func(run string) string { return line(run, strings.Repeat(fSignin, 500)) }},
		"sent too much":      {"done 0", func(run string) string { return strings.Repeat(line(run, fSignin), 4000) }},
		// What a runner's tail leaves: the limit exactly, starting inside a report line.
		"cut at the start": {"done 0", func(run string) string {
			l := line(run, fSignin)
			s := strings.Repeat(l, 4000)
			rest := (256<<10)/len(l)*len(l) + len(l)/2
			return s[len(s)-rest:] + strings.Repeat("x", max(0, 256<<10-rest))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h := start(t) // its own server: one address may open only so many connections at once
			ada := enrollTaskDevice(t, h, newGroup(t, h, "Ops"), "ada-box", scanAgent)
			h.do("POST", "/api/v1/tasks/schedules", scanBody(map[string]string{"level": "1"}, ada.id), 201, nil)
			run, _ := fetchRun(t, h, ada)
			for range 2 { // the device sends it again when the answer got lost
				out, _, err := scanCmd(h, ada, "task-result v1 "+run+" "+c.status, c.out(run))
				if out == "ok\n" && errors.Is(err, io.EOF) {
					err = nil // the server answered at its limit, before all that was sent too much was written
				}
				if err != nil || out != "ok\n" {
					t.Fatalf("result %q %v", out, err)
				}
			}
			stored, view := h.app.Tasks.Output(run), h.raw("GET", "/api/v1/tasks/runs/"+run)
			if !strings.Contains(stored, " lines, removed from this output.") {
				t.Error("no line in place of the report")
			}
			for _, s := range append([]string{"RH-SCAN-V1", "after_failures"}, scanSecrets...) {
				if strings.Contains(stored, s) || strings.Contains(view, s) {
					t.Errorf("the stored output or the run holds %q", s)
				}
			}
			// Parsed from the original, and once, though it was sent twice.
			want := 0
			if name == "done" || name == "failed" {
				want = 1
			}
			rec := scanOf(t, h, ada.id)
			if len(rec.Data.History) != want || (name == "done" && rec.Data.Counts != (secscan.Counts{Critical: 1, High: 2})) ||
				(want == 0 && name != "refused") != (rec.Data.Refused != nil) {
				t.Errorf("reports: %+v, counts %+v", rec.Data.History, rec.Data.Counts)
			}
			noSubjects(t, h, ada.id)
		})
	}
}

// The job drops what a deleted device left behind.
func TestScanRetentionJob(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	ada := enrollTaskDevice(t, h, grp, "ada-box", "")
	if err := h.app.Store.Update(func(st *model.State) error {
		for _, id := range []string{ada.id, "dev_gone"} {
			st.DeviceScans[id] = &model.DeviceScan{DeviceID: id, Reports: []model.ScanReport{{RunID: "run_x", Level: 1}}}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second has nothing to do
		if err := h.app.Scans.Prune(t.Context()); err != nil && err != store.ErrNoChange {
			t.Fatal(err)
		}
	}
	h.app.Store.View(func(st *model.State) {
		if len(st.DeviceScans) != 1 || st.DeviceScans[ada.id] == nil {
			t.Errorf("%+v", st.DeviceScans)
		}
	})
}
