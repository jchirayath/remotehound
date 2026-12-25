// Device tasks end to end in-process (ADR-0007): the real app, API and
// tunnel server, with real SSH clients playing the device — the watchdog's
// `agent v2` tunnel and the runner's `<device>+task` login — plus the denied
// paths (other groups, other devices' runs, level off, v1 clients).
//
// @kind:integration
// @feature:tasks
package integration

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/model"
)

type taskDevice struct {
	id     string
	signer ssh.Signer
	lines  chan string
	client *ssh.Client
}

// enrollTaskDevice enrolls a system-scope Linux device and logs it in with
// agentArgs (e.g. "agent v2 os=linux tasks=catalog"); "" leaves it offline.
func enrollTaskDevice(t *testing.T, h *harness, groupID, name, agentLine string) *taskDevice {
	t.Helper()
	var settings struct {
		Data struct {
			ETag string `json:"etag"`
		}
	}
	h.do("GET", "/api/v1/settings", nil, 200, &settings)
	h.do("PATCH", "/api/v1/settings", map[string]any{"public_url": h.srv.URL, "ssh_public_host": "127.0.0.1",
		"ssh_public_port": h.app.Tunnel.Addr().(*net.TCPAddr).Port}, 200, nil, "If-Match", settings.Data.ETag)
	var enr struct{ Data struct{ Code string } }
	h.do("POST", "/api/v1/enrollments", map[string]any{"name": name, "group_id": groupID}, 201, &enr)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	sp, _ := ssh.NewPublicKey(pub)
	var res struct {
		Data struct {
			DeviceID string `json:"device_id"`
		} `json:"data"`
	}
	h.do("POST", "/api/v1/enroll", map[string]any{"code": enr.Data.Code, "public_key": string(ssh.MarshalAuthorizedKey(sp)), "hostname": name, "os": "linux",
		"services": []map[string]any{{"kind": "ssh", "remote_port": 22}}, "install_scope": "system"}, 201, &res)
	d := &taskDevice{id: res.Data.DeviceID, signer: signer, lines: make(chan string, 32)}
	if agentLine != "" {
		d.connect(t, h, agentLine)
	}
	return d
}

func (d *taskDevice) connect(t *testing.T, h *harness, agentLine string) {
	t.Helper()
	cl, err := sshDial(h, d.id, d.signer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cl.Close() })
	d.client = cl
	sess, _ := cl.NewSession()
	sess.Stdin = strings.NewReader("")
	out, _ := sess.StdoutPipe()
	if err := sess.Start(agentLine + " services=ssh:22"); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(out)
	if !sc.Scan() || !strings.HasPrefix(sc.Text(), "ok "+d.id) {
		t.Fatalf("agent login: %q", sc.Text())
	}
	go func() {
		for sc.Scan() {
			if l := sc.Text(); l != "ping" {
				d.lines <- l
			}
		}
	}()
	for i := 0; i < 200; i++ { // Connected (presence + level) is written just before "ok"
		if dev := deviceOf(t, h, d.id); dev.AgentProtocol > 0 || !strings.HasPrefix(agentLine, "agent v2") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// taskCmd is the runner's login: one command, its stdout, stderr and error.
func (d *taskDevice) taskCmd(h *harness, cmd string, stdin string) (string, string, error) {
	cl, err := sshDial(h, d.id+"+task", d.signer)
	if err != nil {
		return "", "", err
	}
	defer cl.Close()
	sess, err := cl.NewSession()
	if err != nil {
		return "", "", err
	}
	var o, e bytes.Buffer
	sess.Stdout, sess.Stderr, sess.Stdin = &o, &e, strings.NewReader(stdin)
	err = sess.Run(cmd)
	return o.String(), e.String(), err
}

func (d *taskDevice) nextTask(t *testing.T) string {
	t.Helper()
	select {
	case l := <-d.lines:
		run, ok := strings.CutPrefix(l, "task ")
		if !ok {
			t.Fatalf("control line %q", l)
		}
		return run
	case <-time.After(5 * time.Second):
		t.Fatal("no task line")
	}
	return ""
}

func (d *taskDevice) noTask(t *testing.T) {
	t.Helper()
	select {
	case l := <-d.lines:
		t.Fatalf("unexpected control line %q", l)
	case <-time.After(300 * time.Millisecond):
	}
}

type runRec struct {
	ID, Status, Reason, Task string
	DeviceID                 string  `json:"device_id"`
	ExitCode                 *int    `json:"exit_code"`
	Output                   *string `json:"output"`
}

func runsOf(t *testing.T, h *harness, query string) []runRec {
	t.Helper()
	var r struct{ Data []runRec }
	h.do("GET", "/api/v1/tasks/runs?"+query, nil, 200, &r)
	return r.Data
}

type schedRec struct {
	Data struct {
		ID, State    string
		PausedReason string     `json:"paused_reason"`
		NextRunAt    *time.Time `json:"next_run_at"`
		Counts       map[string]int
		HasSecret    bool `json:"has_secret"`
	}
}

func newGroup(t *testing.T, h *harness, name string) string {
	var g struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": name}, 201, &g)
	return g.Data.ID
}

func powerSet(devIDs ...string) map[string]any {
	return map[string]any{"task": "power.set", "params": map[string]string{"on": "ac", "sleep_minutes": "10"},
		"target": map[string]any{"device_ids": devIDs}}
}

func TestTaskRunsEndToEndOverTheTunnel(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	ada := enrollTaskDevice(t, h, grp, "ada-laptop", "agent v2 os=linux ver=1 tasks=catalog")

	if dv := deviceOf(t, h, ada.id); dv.AgentProtocol != 2 || dv.TaskLevel != "catalog" {
		t.Fatalf("device level %d %q", dv.AgentProtocol, dv.TaskLevel)
	}
	var dview struct {
		Data struct {
			TaskEffective string `json:"task_effective"`
		}
	}
	h.do("GET", "/api/v1/devices/"+ada.id, nil, 200, &dview)
	if dview.Data.TaskEffective != "catalog" {
		t.Fatalf("view: %+v", dview.Data)
	}

	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", powerSet(ada.id), 201, &sch)
	run := ada.nextTask(t)
	runs := runsOf(t, h, "schedule_id="+sch.Data.ID)
	if len(runs) != 1 || runs[0].ID != run || runs[0].Status != "sent" {
		t.Fatalf("runs: %+v (line %s)", runs, run)
	}
	out, stderr, err := ada.taskCmd(h, "task-fetch v1 "+run, "")
	if err != nil {
		t.Fatalf("fetch: %v %s", err, stderr)
	}
	var p struct {
		RunID        string `json:"run_id"`
		Task         string
		Params       map[string]string
		DeadlineUnix int64 `json:"deadline_unix"`
		Timeout      int   `json:"timeout_seconds"`
	}
	if json.Unmarshal([]byte(out), &p) != nil || p.RunID != run || p.Params["sleep_minutes"] != "10" || p.DeadlineUnix < time.Now().Unix() || p.Timeout != 1800 {
		t.Fatalf("payload %q", out)
	}
	// Fetched once: a second fetch is not-found.
	if _, stderr, err := ada.taskCmd(h, "task-fetch v1 "+run, ""); err == nil || strings.TrimSpace(stderr) != "not-found" {
		t.Fatalf("second fetch: %q %v", stderr, err)
	}
	// Longer than a log field (8 KiB) and multi-line: the result lines a task
	// prints last must be stored, line breaks and all (Azure gate 2026-12-01).
	secretLog := "applied; token=abcdefghijklmnopqrstuvwxyz0123456789\n" +
		strings.Repeat("package manager output\r\n", 800) + "installed: chrome git\n"
	if out, _, err := ada.taskCmd(h, "task-result v1 "+run+" done 0", secretLog); err != nil || out != "ok\n" {
		t.Fatalf("result: %q %v", out, err)
	}
	// At-least-once: the same result again is acknowledged, stored once.
	if out, _, err := ada.taskCmd(h, "task-result v1 "+run+" failed 1", "late copy"); err != nil || out != "ok\n" {
		t.Fatalf("repeat result: %q %v", out, err)
	}
	var one struct{ Data runRec }
	h.do("GET", "/api/v1/tasks/runs/"+run, nil, 200, &one)
	if one.Data.Status != "done" || one.Data.ExitCode == nil || *one.Data.ExitCode != 0 || one.Data.Output == nil ||
		!strings.HasPrefix(*one.Data.Output, "applied") || strings.Contains(*one.Data.Output, "abcdefghijklmnop") ||
		!strings.HasSuffix(*one.Data.Output, "\ninstalled: chrome git\n") || strings.Count(*one.Data.Output, "\n") != 802 {
		t.Fatalf("stored run: %+v %q", one.Data, deref(one.Data.Output))
	}
	if auditCount(h, "task.run_result", "task_run:"+run) != 1 || auditCount(h, "task.create", "task:"+sch.Data.ID) != 1 ||
		auditCount(h, "task.run_fetch", "task_run:"+run) != 2 { // the fetch, and the refused second one
		t.Fatal("audit trail incomplete")
	}
	h.do("GET", "/api/v1/tasks/schedules/"+sch.Data.ID, nil, 200, &sch)
	if sch.Data.State != "finished" || sch.Data.Counts["done"] != 1 {
		t.Fatalf("schedule %+v", sch.Data)
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func TestTaskDeniedPathsAcrossDevicesAndLevels(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	ada := enrollTaskDevice(t, h, grp, "ada-laptop", "agent v2 os=linux tasks=catalog")
	bob := enrollTaskDevice(t, h, grp, "lovelace-desk", "agent v2 os=linux tasks=catalog")
	off := enrollTaskDevice(t, h, grp, "level-off", "agent v2 os=linux tasks=off")
	old := enrollTaskDevice(t, h, grp, "old-client", "agent v1 os=linux tasks=custom")

	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", powerSet(ada.id, off.id, old.id), 201, &sch)
	run := ada.nextTask(t)

	// Another device asking for Ada's run: the same answer as an unknown one.
	for _, cmd := range []string{"task-fetch v1 " + run, "task-result v1 " + run + " done 0"} {
		if _, stderr, err := bob.taskCmd(h, cmd, "x"); err == nil || strings.TrimSpace(stderr) != "not-found" {
			t.Fatalf("other device %q: %q %v", cmd, stderr, err)
		}
	}
	// Level off and v1: not eligible, never sent anything.
	off.noTask(t)
	old.noTask(t)
	reasons := map[string]string{}
	for _, r := range runsOf(t, h, "schedule_id="+sch.Data.ID) {
		reasons[r.DeviceID] = r.Status + ": " + r.Reason
	}
	if !strings.Contains(reasons[off.id], "not_eligible: the device's task level is off") ||
		!strings.Contains(reasons[old.id], "not_eligible: the client is too old") {
		t.Fatalf("reasons %v", reasons)
	}
	// The v1 device asking for tasks anyway is refused by the tunnel.
	if _, stderr, err := old.taskCmd(h, "task-fetch v1 "+run, ""); err == nil || !strings.Contains(stderr, "agent v2") {
		t.Fatalf("v1 fetch: %q %v", stderr, err)
	}
	if _, stderr, err := off.taskCmd(h, "task-fetch v1 "+run, ""); err == nil || !strings.Contains(stderr, "tasks are off") {
		t.Fatalf("level-off fetch: %q %v", stderr, err)
	}
	// A shell or pty on the task login is still refused.
	cl, err := sshDial(h, ada.id+"+task", ada.signer)
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := cl.NewSession()
	if sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}) == nil || sess.Shell() == nil {
		t.Fatal("pty or shell on a task login")
	}
	cl.Close()
	// Unknown commands on the task login.
	if _, _, err := ada.taskCmd(h, "agent v2 os=linux", ""); err == nil {
		t.Fatal("agent line accepted on a task login")
	}
	// The console can only lower the level: "custom" is refused, "off" cancels waiting runs.
	h.do("PUT", "/api/v1/devices/"+bob.id+"/tasks", map[string]any{"cap": "custom"}, 400, nil)
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "power.set", "params": map[string]string{"on": "ac", "sleep_minutes": "5"},
		"target": map[string]any{"device_ids": []string{bob.id}}, "when": map[string]any{"kind": "once", "at": time.Now().Add(time.Hour)}}, 201, nil)
	h.do("PUT", "/api/v1/devices/"+bob.id+"/tasks", map[string]any{"cap": "off"}, 200, nil)
	var dv struct {
		Data struct {
			TaskEffective string `json:"task_effective"`
			TaskCap       string `json:"task_cap"`
		}
	}
	h.do("GET", "/api/v1/devices/"+bob.id, nil, 200, &dv)
	if dv.Data.TaskEffective != "off" || dv.Data.TaskCap != "off" || auditCount(h, "device.task_cap", "device:"+bob.id) != 1 {
		t.Fatalf("cap: %+v", dv.Data)
	}
	var p struct {
		Data struct {
			NotEligible []struct{ Reason string } `json:"not_eligible"`
		}
	}
	h.do("POST", "/api/v1/tasks/preview", map[string]any{"task": "power.set", "target": map[string]any{"device_ids": []string{bob.id}}}, 200, &p)
	if len(p.Data.NotEligible) != 1 || !strings.Contains(p.Data.NotEligible[0].Reason, "paused for this device in the console") {
		t.Fatalf("preview %+v", p.Data)
	}
}

func TestTaskAuthzOperatorsAndGroups(t *testing.T) {
	h := start(t)
	ops, other := newGroup(t, h, "Ops"), newGroup(t, h, "Lab")
	ada := enrollTaskDevice(t, h, ops, "ada-laptop", "agent v2 os=linux tasks=custom")
	lab := enrollTaskDevice(t, h, other, "lab-box", "agent v2 os=linux tasks=catalog")
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops}}, 201, &u)
	op := h.as(u.Data.ID)

	var labSch schedRec
	h.do("POST", "/api/v1/tasks/schedules", powerSet(lab.id), 201, &labSch)
	labRun := lab.nextTask(t)

	// Other group: 404 on runs and schedules, absent from lists.
	op.do("GET", "/api/v1/tasks/runs/"+labRun, nil, 404, nil)
	op.do("GET", "/api/v1/tasks/schedules/"+labSch.Data.ID, nil, 404, nil)
	op.do("POST", "/api/v1/tasks/runs/"+labRun+"/cancel", nil, 404, nil)
	op.do("POST", "/api/v1/tasks/schedules/"+labSch.Data.ID+"/pause", nil, 404, nil)
	if rs := runsOf(t, op, ""); len(rs) != 0 {
		t.Fatalf("operator sees other group's runs: %+v", rs)
	}
	// Without the setting an operator cannot run anything, nor touch scripts.
	op.do("POST", "/api/v1/tasks/schedules", powerSet(ada.id), 403, nil)
	op.do("GET", "/api/v1/tasks/scripts", nil, 403, nil)
	op.do("POST", "/api/v1/tasks/scripts", map[string]any{"name": "x", "body": "echo hi"}, 403, nil)
	op.do("PUT", "/api/v1/devices/"+lab.id+"/tasks", map[string]any{"cap": "off"}, 404, nil)
	op.do("GET", "/api/v1/tasks/catalog", nil, 200, nil)

	// With it: catalog tasks on their own group only; never custom scripts.
	var settings struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &settings)
	h.do("PATCH", "/api/v1/settings", map[string]any{"tasks_operators_run": true}, 200, nil, "If-Match", settings.Data.ETag)
	var me struct {
		Data struct{ Permissions []string }
	}
	op.do("GET", "/api/v1/me", nil, 200, &me)
	if !strings.Contains(strings.Join(me.Data.Permissions, ","), "tasks.run") {
		t.Fatalf("operator permissions %v", me.Data.Permissions)
	}
	op.do("POST", "/api/v1/tasks/schedules", powerSet(lab.id), 400, nil)
	op.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "power.set", "params": map[string]string{"on": "ac", "sleep_minutes": "1"},
		"target": map[string]any{"group_id": other}}, 400, nil)
	op.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "power.set", "params": map[string]string{"on": "ac", "sleep_minutes": "1"},
		"target": map[string]any{"tag": "anything"}}, 201, nil) // a tag resolves inside their groups only
	lab.noTask(t)
	op.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "client.update", "target": map[string]any{"device_ids": []string{ada.id}}}, 403, nil)
	op.do("POST", "/api/v1/tasks/schedules", powerSet(ada.id), 201, nil)
	ada.nextTask(t)
	if !auditHas(t, h, "authz.denied", "denied") {
		t.Fatal("denials not audited")
	}
}

// A one-time user.add whose whole window passed while the server was down
// never runs, and drops its sealed password then, not 90 days later.
func TestMissedOneTimeTaskDropsItsPassword(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	ada := enrollTaskDevice(t, h, grp, "ada-laptop", "agent v2 os=linux tasks=catalog")
	body := map[string]any{"task": "user.add", "params": map[string]string{"username": "ada"}, "secret": "Ada-Lovelace-1815!",
		"target": map[string]any{"device_ids": []string{ada.id}}, "when": map[string]any{"kind": "once", "at": time.Now().Add(time.Hour)}}
	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", body, 201, &sch)
	if err := h.app.Store.Update(func(st *model.State) error {
		past := time.Now().Add(-48 * time.Hour) // as if the server was down through the window
		st.TaskSchedules[sch.Data.ID].NextRunAt = &past
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.app.Tasks.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	var left string
	h.app.Store.View(func(st *model.State) { left = st.TaskSchedules[sch.Data.ID].SealedSecret })
	if left != "" {
		t.Fatal("a one-time task that can no longer run kept its sealed password")
	}
}

// Retention also removes run output left behind by an earlier purge that
// failed half-way (no run of that ID exists), and says so in its audit record.
func TestTaskRetentionSweepsOrphanOutput(t *testing.T) {
	h := start(t)
	if err := h.app.Tasks.Blobs.Put("task-output", "run_orphan00001", []byte("left behind")); err != nil {
		t.Fatal(err)
	}
	if err := h.app.Tasks.Purge(context.Background()); err != nil {
		t.Fatal(err)
	}
	if left, _ := h.app.Tasks.Blobs.List("task-output"); len(left) != 0 {
		t.Fatalf("orphan output kept: %v", left)
	}
	wantAudit(t, h, "task.retention", "tasks", 1)
}

func TestTaskUserAddPasswordIsDeliveredOnce(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	ada := enrollTaskDevice(t, h, grp, "ada-laptop", "agent v2 os=linux tasks=catalog")
	const pw = "Ada-Lovelace-1815!"
	body := map[string]any{"task": "user.add", "params": map[string]string{"username": "ada", "full_name": "Ada Lovelace"}, "secret": pw,
		"target": map[string]any{"device_ids": []string{ada.id}}}
	// Recurring user.add is refused, as is a bad username.
	bad := map[string]any{"task": "user.add", "params": map[string]string{"username": "Ada;rm"}, "secret": pw, "target": map[string]any{"device_ids": []string{ada.id}}}
	h.do("POST", "/api/v1/tasks/schedules", bad, 400, nil)
	rec := map[string]any{"task": "user.add", "params": map[string]string{"username": "ada"}, "secret": pw, "target": map[string]any{"device_ids": []string{ada.id}},
		"when": map[string]any{"kind": "daily", "time_of_day": "03:00"}}
	h.do("POST", "/api/v1/tasks/schedules", rec, 400, nil)

	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", body, 201, &sch)
	run := ada.nextTask(t)
	out, _, err := ada.taskCmd(h, "task-fetch v1 "+run, "")
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Secret string `json:"secret_b64"`
	}
	_ = json.Unmarshal([]byte(out), &p)
	if got, _ := base64.StdEncoding.DecodeString(p.Secret); string(got) != pw {
		t.Fatalf("secret %q", got)
	}
	// Wiped: not in the state file, not in the API, retry refused.
	b, _ := os.ReadFile(filepath.Join(h.app.Cfg.DataDir, "state.json"))
	if bytes.Contains(b, []byte(pw)) || bytes.Contains(b, []byte(p.Secret)) {
		t.Fatal("password in state.json")
	}
	var st model.State
	_ = json.Unmarshal(b, &st)
	if st.TaskRuns[run].SealedSecret != "" || st.TaskSchedules[sch.Data.ID].SealedSecret != "" {
		t.Fatal("sealed password kept after delivery")
	}
	ada.taskCmd(h, "task-result v1 "+run+" failed 1", "useradd: failed")
	h.do("POST", "/api/v1/tasks/runs/"+run+"/retry", nil, 409, nil)
	var aud struct {
		Data []struct{ Attrs map[string]any }
	}
	h.do("GET", "/api/v1/audit?page_size=500", nil, 200, &aud)
	ab, _ := json.Marshal(aud)
	if bytes.Contains(ab, []byte(pw)) {
		t.Fatal("password in the audit log")
	}
}

func TestTaskConcurrencyStopOnFailureCancelRetry(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	var devs []*taskDevice
	var ids []string
	for i := 1; i <= 4; i++ {
		d := enrollTaskDevice(t, h, grp, "ada-"+strconv.Itoa(i), "agent v2 os=linux tasks=catalog")
		devs, ids = append(devs, d), append(ids, d.id)
	}
	body := powerSet(ids...)
	body["concurrency"], body["stop_failure_pct"] = 2, 50
	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", body, 201, &sch)
	runs := runsOf(t, h, "schedule_id="+sch.Data.ID)
	var pending []string
	sent := 0
	for _, r := range runs {
		switch r.Status {
		case "sent":
			sent++
		case "pending":
			pending = append(pending, r.ID)
		}
	}
	if sent != 2 || len(pending) != 2 {
		t.Fatalf("concurrency 2: %+v", runs)
	}
	// Cancel one waiting run (twice: the second is a state conflict).
	h.do("POST", "/api/v1/tasks/runs/"+pending[0]+"/cancel", nil, 200, nil)
	h.do("POST", "/api/v1/tasks/runs/"+pending[0]+"/cancel", nil, 409, nil)
	// Both sent devices fail: 2 of 2 finished > 50% → the rollout pauses.
	failed := 0
	for _, d := range devs {
		select {
		case l := <-d.lines:
			run := strings.TrimPrefix(l, "task ")
			d.taskCmd(h, "task-fetch v1 "+run, "")
			if out, _, err := d.taskCmd(h, "task-result v1 "+run+" failed 3", "boom"); err != nil || out != "ok\n" {
				t.Fatalf("result %q %v", out, err)
			}
			failed++
		case <-time.After(300 * time.Millisecond):
		}
	}
	if failed != 2 {
		t.Fatalf("%d devices got a run", failed)
	}
	h.app.Tasks.Tick(context.Background())
	h.do("GET", "/api/v1/tasks/schedules/"+sch.Data.ID, nil, 200, &sch)
	if sch.Data.State != "paused" || !strings.Contains(sch.Data.PausedReason, "2 of 2 finished runs failed") {
		t.Fatalf("not paused: %+v", sch.Data)
	}
	var one struct{ Data runRec }
	h.do("GET", "/api/v1/tasks/runs/"+pending[1], nil, 200, &one)
	if one.Data.Status != "pending" {
		t.Fatalf("a paused rollout sent its next run: %+v", one.Data)
	}
	var newRun struct{ Data runRec }
	h.do("POST", "/api/v1/tasks/runs/"+pending[0]+"/retry", nil, 201, &newRun)
	if newRun.Data.Status != "pending" || auditCount(h, "task.retry", "task_run:"+newRun.Data.ID) != 1 {
		t.Fatalf("retry %+v", newRun.Data)
	}
	h.do("POST", "/api/v1/tasks/runs/"+newRun.Data.ID+"/retry", nil, 409, nil) // not finished
	h.do("POST", "/api/v1/tasks/schedules/"+sch.Data.ID+"/resume", nil, 200, nil)
	h.do("DELETE", "/api/v1/tasks/schedules/"+sch.Data.ID, nil, 204, nil)
	for _, r := range runsOf(t, h, "schedule_id="+sch.Data.ID) {
		if r.Status == "pending" {
			t.Fatalf("pending run after stop: %+v", r)
		}
	}
	if auditCount(h, "task.pause", "task:"+sch.Data.ID) != 1 || auditCount(h, "task.delete", "task:"+sch.Data.ID) != 1 {
		t.Fatal("pause/stop not audited")
	}
}

func TestTaskWindowMissedAndRecurring(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	offline := enrollTaskDevice(t, h, grp, "ada-away", "agent v2 os=linux tasks=catalog")
	offline.client.Close()
	for i := 0; i < 200 && h.app.Tunnel.Online(offline.id); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	body := powerSet(offline.id)
	body["when"] = map[string]any{"kind": "once", "window_minutes": 30}
	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", body, 201, &sch)
	if rs := runsOf(t, h, "schedule_id="+sch.Data.ID); len(rs) != 1 || rs[0].Status != "pending" {
		t.Fatalf("offline run %+v", rs)
	}
	h.app.Tasks.Now = func() time.Time { return time.Now().Add(31 * time.Minute) }
	h.app.Tasks.Tick(context.Background())
	if rs := runsOf(t, h, "schedule_id="+sch.Data.ID); rs[0].Status != "missed" {
		t.Fatalf("not missed: %+v", rs)
	}
	h.app.Tasks.Now = nil

	weekly := powerSet(offline.id)
	weekly["when"] = map[string]any{"kind": "weekly", "weekday": 6, "time_of_day": "03:30", "timezone": "Europe/London"}
	h.do("POST", "/api/v1/tasks/schedules", weekly, 201, &sch)
	if sch.Data.NextRunAt == nil || sch.Data.NextRunAt.In(mustLoc(t, "Europe/London")).Weekday() != time.Saturday || sch.Data.State != "active" {
		t.Fatalf("weekly %+v", sch.Data)
	}
	weekly["when"] = map[string]any{"kind": "weekly", "weekday": 6, "time_of_day": "25:00"}
	h.do("POST", "/api/v1/tasks/schedules", weekly, 400, nil)
}

func mustLoc(t *testing.T, name string) *time.Location {
	l, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestTaskCustomScriptsNeedLevelCustom(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	cat := enrollTaskDevice(t, h, grp, "ada-catalog", "agent v2 os=linux tasks=catalog")
	cus := enrollTaskDevice(t, h, grp, "ada-custom", "agent v2 os=linux tasks=custom")
	script := "#!/bin/sh\n# remotehound: idempotent\necho hello from $(hostname)\n"
	var sc struct {
		Data struct {
			ID       string
			Versions []struct {
				SHA256     string
				Idempotent bool
			}
		}
	}
	h.do("POST", "/api/v1/tasks/scripts", map[string]any{"name": "Hello", "body": script}, 201, &sc)
	if len(sc.Data.Versions) != 1 || !sc.Data.Versions[0].Idempotent || len(sc.Data.Versions[0].SHA256) != 64 {
		t.Fatalf("script %+v", sc.Data)
	}
	h.do("POST", "/api/v1/tasks/scripts", map[string]any{"name": "Big", "body": strings.Repeat("#", 64<<10+1)}, 400, nil)
	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "script", "script_id": sc.Data.ID,
		"target": map[string]any{"device_ids": []string{cat.id, cus.id}}}, 201, &sch)
	cat.noTask(t)
	run := cus.nextTask(t)
	out, _, err := cus.taskCmd(h, "task-fetch v1 "+run, "")
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		B64 string `json:"script_b64"`
		Sum string `json:"script_sha256"`
	}
	_ = json.Unmarshal([]byte(out), &p)
	if body, _ := base64.StdEncoding.DecodeString(p.B64); string(body) != script || p.Sum != sc.Data.Versions[0].SHA256 {
		t.Fatalf("payload %q", out)
	}
	for _, r := range runsOf(t, h, "schedule_id="+sch.Data.ID) {
		if r.DeviceID == cat.id && (r.Status != "not_eligible" || !strings.Contains(r.Reason, "needs task level custom")) {
			t.Fatalf("catalog device run %+v", r)
		}
	}
	h.do("DELETE", "/api/v1/tasks/scripts/"+sc.Data.ID, nil, 409, nil) // still in use
	// client.update carries the server's update script, hash-checked by the runner.
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "client.update", "target": map[string]any{"device_ids": []string{cus.id}}}, 201, nil)
	urun := cus.nextTask(t)
	out, _, _ = cus.taskCmd(h, "task-fetch v1 "+urun, "")
	_ = json.Unmarshal([]byte(out), &p)
	ub, _ := base64.StdEncoding.DecodeString(p.B64)
	_, packed, _ := strings.Cut(string(ub), "\n#DATA\n")
	gz, _ := base64.StdEncoding.DecodeString(strings.ReplaceAll(packed, "\n", ""))
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatalf("update script not packed (%d bytes): %v", len(ub), err)
	}
	ub, _ = io.ReadAll(zr)
	if !bytes.Contains(ub, []byte("RH_UPDATE='1'")) || bytes.Contains(ub, []byte("__RH_BASE_URL__")) {
		t.Fatalf("update script not rendered (%d bytes)", len(ub))
	}
}

func TestTaskDeviceReconnectGetsWaitingRun(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	ada := enrollTaskDevice(t, h, grp, "ada-laptop", "agent v2 os=linux tasks=catalog")
	ada.client.Close()
	for i := 0; i < 200 && h.app.Tunnel.Online(ada.id); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", powerSet(ada.id), 201, &sch)
	ada.lines = make(chan string, 32)
	ada.connect(t, h, "agent v2 os=linux tasks=catalog")
	// The scheduler job is not running in the harness: tick as the job would after Wake.
	h.app.Tasks.Tick(context.Background())
	if run := ada.nextTask(t); !strings.HasPrefix(run, "run_") {
		t.Fatal(run)
	}
	_ = strconv.Itoa
}
