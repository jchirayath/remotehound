package integration

// Windows device tasks (CLIENT_PROTOCOL §12.9): a system-wide script install
// whose watchdog logs in with agent v2 runs catalog tasks that list windows;
// a per-user install, an agent v1 watchdog and tasks that do not list windows
// stay refused, over the real tunnel and task login.
//
// @kind:integration
// @feature:tasks

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/tasks"
)

// enrollWindows is enrollTaskDevice for a Windows device with the given install
// scope, logged in with agentLine.
func enrollWindows(t *testing.T, h *harness, grp, name, scope, agentLine string) *taskDevice {
	t.Helper()
	d := enrollTaskDevice(t, h, grp, name, "")
	_ = h.app.Store.Update(func(st *model.State) error {
		st.Devices[d.id].OS = "windows"
		st.Devices[d.id].InstallScope = scope
		return nil
	})
	d.connect(t, h, agentLine)
	return d
}

// windowsTask makes the catalog entry list windows for this test (the
// catalog's own Windows entries are maintained in catalog.go).
func windowsTask(t *testing.T, name string) {
	t.Helper()
	def := tasks.Lookup(name)
	if def == nil {
		t.Fatalf("no catalog task %s", name)
	}
	if slices.Contains(def.OS, "windows") {
		return
	}
	orig := def.OS
	def.OS = append(slices.Clone(orig), "windows")
	t.Cleanup(func() { def.OS = orig })
}

func TestTaskWindowsSystemInstallGetsTheRun(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	windowsTask(t, "software.update")
	win := enrollWindows(t, h, grp, "win-pc", "system", "agent v2 os=windows ver=3 host=WIN-PC tasks=catalog")

	var dview struct {
		Data struct {
			TaskLevel     string `json:"task_level"`
			TaskEffective string `json:"task_effective"`
		}
	}
	h.do("GET", "/api/v1/devices/"+win.id, nil, 200, &dview)
	if dview.Data.TaskLevel != "catalog" || dview.Data.TaskEffective != "catalog" {
		t.Fatalf("Windows device level: %+v", dview.Data)
	}
	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "software.update", "target": map[string]any{"device_ids": []string{win.id}}}, 201, &sch)
	run := win.nextTask(t)
	out, stderr, err := win.taskCmd(h, "task-fetch v1 "+run, "")
	if err != nil {
		t.Fatalf("fetch: %v %s", err, stderr)
	}
	var p struct {
		RunID string `json:"run_id"`
		Task  string
	}
	if json.Unmarshal([]byte(out), &p) != nil || p.RunID != run || p.Task != "software.update" {
		t.Fatalf("payload %q", out)
	}
	if out, _, err := win.taskCmd(h, "task-result v1 "+run+" done 0", "Nothing to update with on this computer (Chocolatey is not installed).\n"); err != nil || out != "ok\n" {
		t.Fatalf("result: %q %v", out, err)
	}
	var one struct{ Data runRec }
	h.do("GET", "/api/v1/tasks/runs/"+run, nil, 200, &one)
	if one.Data.Status != "done" {
		t.Fatalf("stored run %+v", one.Data)
	}

	// The server still checks the task's OS list: power.set does not run on Windows.
	var pv struct {
		Data struct {
			NotEligible []struct{ DeviceID, Reason string } `json:"not_eligible"`
		}
	}
	h.do("POST", "/api/v1/tasks/preview", map[string]any{"task": "power.set", "target": map[string]any{"device_ids": []string{win.id}}}, 200, &pv)
	if len(pv.Data.NotEligible) != 1 || !strings.Contains(pv.Data.NotEligible[0].Reason, "does not run on windows") {
		t.Fatalf("power.set on Windows: %+v", pv.Data)
	}
}

func TestTaskWindowsDeniedPaths(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	windowsTask(t, "software.update")
	user := enrollWindows(t, h, grp, "win-user", "user", "agent v2 os=windows ver=3 tasks=catalog")
	v1 := enrollWindows(t, h, grp, "win-old", "system", "agent v1 os=windows ver=2")
	custom := enrollWindows(t, h, grp, "win-custom", "system", "agent v2 os=windows ver=3 tasks=custom")

	var pv struct {
		Data struct {
			NotEligible []struct {
				DeviceID string `json:"device_id"`
				Reason   string
			} `json:"not_eligible"`
		}
	}
	h.do("POST", "/api/v1/tasks/preview", map[string]any{"task": "software.update", "target": map[string]any{"device_ids": []string{user.id, v1.id}}}, 200, &pv)
	reasons := map[string]string{}
	for _, n := range pv.Data.NotEligible {
		reasons[n.DeviceID] = n.Reason
	}
	if !strings.Contains(reasons[user.id], "one user only") || !strings.Contains(reasons[v1.id], "agent v2 needed") {
		t.Fatalf("not eligible: %+v", pv.Data)
	}
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "software.update", "target": map[string]any{"device_ids": []string{user.id, v1.id}}}, 201, nil)
	user.noTask(t)
	v1.noTask(t)
	// The task login: per-user (agent v2 but not eligible) gets not-found; an
	// agent v1 tunnel is refused before any lookup.
	if _, stderr, err := user.taskCmd(h, "task-fetch v1 run_aaaaaaaa", ""); err == nil || strings.TrimSpace(stderr) != "not-found" {
		t.Fatalf("per-user fetch: %q %v", stderr, err)
	}
	if _, stderr, err := v1.taskCmd(h, "task-fetch v1 run_aaaaaaaa", ""); err == nil || !strings.Contains(stderr, "no live agent v2 tunnel") {
		t.Fatalf("agent v1 fetch: %q %v", stderr, err)
	}
	// A Windows device reporting custom is held to catalog: no custom scripts.
	var dview struct {
		Data struct {
			TaskEffective string `json:"task_effective"`
		}
	}
	h.do("GET", "/api/v1/devices/"+custom.id, nil, 200, &dview)
	if dview.Data.TaskEffective != "catalog" {
		t.Fatalf("Windows custom effective %q", dview.Data.TaskEffective)
	}
}
