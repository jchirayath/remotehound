// Device tasks: authorization is re-checked at every occurrence, dispatch and
// fetch, not only when a schedule is created (ADR-0007, THREAT_MODEL S6).
//
// @kind:integration
// @feature:tasks
package integration

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/model"
)

func patchAs(t *testing.T, h *harness, path string, body map[string]any) {
	t.Helper()
	var cur struct {
		Data struct {
			ETag string `json:"etag"`
		}
	}
	h.do("GET", path, nil, 200, &cur)
	h.do("PATCH", path, body, 200, nil, "If-Match", cur.Data.ETag)
}

func setOperatorsRun(t *testing.T, h *harness, on bool) {
	t.Helper()
	var s struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &s)
	h.do("PATCH", "/api/v1/settings", map[string]any{"tasks_operators_run": on}, 200, nil, "If-Match", s.Data.ETag)
}

// An operator's future schedule stops (paused, audited, no runs) once the
// operator may no longer run it.
func TestTaskOperatorScheduleStopsWhenTheirAccessChanges(t *testing.T) {
	cases := []struct {
		name   string
		revoke func(t *testing.T, h *harness, uid, grp string)
		reason string
	}{
		{"demoted", func(t *testing.T, h *harness, uid, _ string) {
			patchAs(t, h, "/api/v1/users/"+uid, map[string]any{"role": "viewer"})
		}, "may no longer run this task"},
		{"removed from the group", func(t *testing.T, h *harness, uid, _ string) {
			patchAs(t, h, "/api/v1/users/"+uid, map[string]any{"group_ids": []string{}})
		}, "no longer in any of its groups"},
		{"disabled", func(t *testing.T, h *harness, uid, _ string) {
			patchAs(t, h, "/api/v1/users/"+uid, map[string]any{"disabled": true})
		}, "is disabled"},
		{"setting turned off", func(t *testing.T, h *harness, _, _ string) {
			setOperatorsRun(t, h, false)
		}, "operators may no longer run tasks"},
		{"deleted", func(t *testing.T, h *harness, uid, _ string) {
			h.do("DELETE", "/api/v1/users/"+uid, nil, 204, nil)
		}, "was deleted"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := start(t)
			grp := newGroup(t, h, "Ops")
			ada := enrollTaskDevice(t, h, grp, "ada-laptop", "agent v2 os=linux tasks=catalog")
			var u struct{ Data struct{ ID string } }
			h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{grp}}, 201, &u)
			setOperatorsRun(t, h, true)
			op := h.as(u.Data.ID)
			body := powerSet(ada.id)
			body["when"] = map[string]any{"kind": "once", "at": time.Now().Add(time.Hour)}
			var sch schedRec
			op.do("POST", "/api/v1/tasks/schedules", body, 201, &sch)
			// A second, "now" schedule whose run waits for an offline device.
			ada.client.Close()
			for i := 0; i < 200 && h.app.Tunnel.Online(ada.id); i++ {
				time.Sleep(10 * time.Millisecond)
			}
			var now schedRec
			op.do("POST", "/api/v1/tasks/schedules", powerSet(ada.id), 201, &now)

			c.revoke(t, h, u.Data.ID, grp)
			ada.lines = make(chan string, 32)
			ada.connect(t, h, "agent v2 os=linux tasks=catalog")
			h.app.Tasks.Now = func() time.Time { return time.Now().Add(61 * time.Minute) }
			defer func() { h.app.Tasks.Now = nil }()
			// Run the tick as if from someone's request: the automatic events stay the system's.
			asAdmin := authz.WithActor(context.Background(), &authz.Actor{UserID: meID(h), Role: model.RoleAdmin})
			if err := h.app.Tasks.Tick(asAdmin); err != nil {
				t.Fatal(err)
			}
			ada.noTask(t)
			if rs := runsOf(t, h, "schedule_id="+sch.Data.ID); len(rs) != 0 {
				t.Fatalf("revoked operator's schedule created runs: %+v", rs)
			}
			for _, id := range []string{sch.Data.ID, now.Data.ID} {
				var got schedRec
				h.do("GET", "/api/v1/tasks/schedules/"+id, nil, 200, &got)
				if got.Data.State != "paused" || !strings.Contains(got.Data.PausedReason, c.reason) {
					t.Fatalf("schedule %s: %+v", id, got.Data)
				}
				if auditCount(h, "task.schedule_paused", "task:"+id) != 1 {
					t.Fatal("automatic pause not audited")
				}
				var aud struct {
					Data []struct {
						Resource string
						UserID   string `json:"user_id"`
					}
				}
				h.do("GET", "/api/v1/audit?page_size=500&event=task.schedule_paused", nil, 200, &aud)
				for _, e := range aud.Data {
					if e.Resource == "task:"+id && e.UserID != "" {
						t.Fatalf("automatic pause attributed to %s", e.UserID)
					}
				}
			}
			// The waiting run can no longer be fetched.
			run := runsOf(t, h, "schedule_id="+now.Data.ID)[0].ID
			if _, stderr, err := ada.taskCmd(h, "task-fetch v1 "+run, ""); err == nil || strings.TrimSpace(stderr) != "not-found" {
				t.Fatalf("fetch after revocation: %q %v", stderr, err)
			}
		})
	}
}

// A device that moved out of the operator's groups after its run was made
// gets nothing: the run ends not eligible.
func TestTaskRunEndsWhenDeviceLeavesTheOperatorsGroups(t *testing.T) {
	h := start(t)
	ops, lab := newGroup(t, h, "Ops"), newGroup(t, h, "Lab")
	ada := enrollTaskDevice(t, h, ops, "ada-laptop", "agent v2 os=linux tasks=catalog")
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops}}, 201, &u)
	setOperatorsRun(t, h, true)
	ada.client.Close()
	for i := 0; i < 200 && h.app.Tunnel.Online(ada.id); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	var sch schedRec
	h.as(u.Data.ID).do("POST", "/api/v1/tasks/schedules", powerSet(ada.id), 201, &sch)
	run := runsOf(t, h, "schedule_id="+sch.Data.ID)[0]
	if run.Status != "pending" {
		t.Fatalf("run %+v", run)
	}
	patchAs(t, h, "/api/v1/devices/"+ada.id, map[string]any{"group_id": lab})
	ada.lines = make(chan string, 32)
	ada.connect(t, h, "agent v2 os=linux tasks=catalog")
	// Even a fetch before the scheduler notices is refused and ends the run.
	if _, stderr, err := ada.taskCmd(h, "task-fetch v1 "+run.ID, ""); err == nil || strings.TrimSpace(stderr) != "not-found" {
		t.Fatalf("fetch after the move: %q %v", stderr, err)
	}
	h.app.Tasks.Tick(context.Background())
	ada.noTask(t)
	var one struct{ Data runRec }
	h.do("GET", "/api/v1/tasks/runs/"+run.ID, nil, 200, &one)
	if one.Data.Status != "not_eligible" || !strings.Contains(one.Data.Reason, "no longer in a group") {
		t.Fatalf("run after the move: %+v", one.Data)
	}
	if auditCount(h, "task.run_ended", "task_run:"+run.ID) != 1 {
		t.Fatal("ended run not audited")
	}
}

func TestTaskConsoleLimitAndOperatorLimits(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	ada := enrollTaskDevice(t, h, grp, "ada-laptop", "agent v2 os=linux tasks=catalog")
	bob := enrollTaskDevice(t, h, grp, "lovelace-desk", "agent v2 os=linux tasks=catalog")
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{grp}}, 201, &u)
	op := h.as(u.Data.ID)
	// An admin pauses Ada: an operator of her group cannot lift or loosen it...
	h.do("PUT", "/api/v1/devices/"+ada.id+"/tasks", map[string]any{"cap": "off"}, 200, nil)
	op.do("PUT", "/api/v1/devices/"+ada.id+"/tasks", map[string]any{"cap": ""}, 403, nil)
	op.do("PUT", "/api/v1/devices/"+ada.id+"/tasks", map[string]any{"cap": "catalog"}, 403, nil)
	// ...but may make a limit stricter.
	op.do("PUT", "/api/v1/devices/"+bob.id+"/tasks", map[string]any{"cap": "catalog"}, 200, nil)
	op.do("PUT", "/api/v1/devices/"+bob.id+"/tasks", map[string]any{"cap": "off"}, 200, nil)
	op.do("PUT", "/api/v1/devices/"+bob.id+"/tasks", map[string]any{"cap": ""}, 403, nil)
	// Operators never add users, even when allowed to run catalog tasks.
	setOperatorsRun(t, h, true)
	h.do("PUT", "/api/v1/devices/"+bob.id+"/tasks", map[string]any{"cap": ""}, 200, nil)
	op.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "user.add", "params": map[string]string{"username": "eve", "admin": "true"},
		"secret": "longenough1", "target": map[string]any{"device_ids": []string{bob.id}}}, 403, nil)
	bob.noTask(t)
}

func TestTaskUserScopeAndUnreportedInstallsAreNotEligible(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	userDev := enrollScoped(t, h, grp, "ada-user", "user")
	noScope := enrollScoped(t, h, grp, "ada-noscope", "")
	var p struct {
		Data struct {
			NotEligible []struct{ DeviceID, Reason string } `json:"not_eligible"`
		}
	}
	h.do("POST", "/api/v1/tasks/preview", map[string]any{"task": "power.set", "target": map[string]any{"device_ids": []string{userDev.id, noScope.id}}}, 200, &p)
	if len(p.Data.NotEligible) != 2 {
		t.Fatalf("preview %+v", p.Data)
	}
	for _, n := range p.Data.NotEligible {
		if !strings.Contains(n.Reason, "one user only") && !strings.Contains(n.Reason, "not reported as system-wide") {
			t.Fatalf("reason %q", n.Reason)
		}
	}
	userDev.noTask(t)
	if _, stderr, err := userDev.taskCmd(h, "task-fetch v1 run_aaaaaaaa", ""); err == nil || strings.TrimSpace(stderr) != "not-found" {
		t.Fatalf("user-scope fetch: %q %v", stderr, err)
	}
}

// enrollScoped is enrollTaskDevice with another install_scope claim.
func enrollScoped(t *testing.T, h *harness, grp, name, scope string) *taskDevice {
	t.Helper()
	d := enrollTaskDevice(t, h, grp, name, "")
	_ = h.app.Store.Update(func(st *model.State) error {
		st.Devices[d.id].InstallScope = scope
		return nil
	})
	d.connect(t, h, "agent v2 os=linux tasks=custom")
	return d
}

func TestTaskFetchedRunWithoutResultEndsInterrupted(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	ada := enrollTaskDevice(t, h, grp, "ada-laptop", "agent v2 os=linux tasks=catalog")
	var sch schedRec
	body := powerSet(ada.id)
	body["concurrency"] = 1
	h.do("POST", "/api/v1/tasks/schedules", body, 201, &sch)
	run := ada.nextTask(t)
	if _, _, err := ada.taskCmd(h, "task-fetch v1 "+run, ""); err != nil {
		t.Fatal(err)
	}
	h.app.Tasks.Now = func() time.Time { return time.Now().Add(7 * time.Hour) }
	defer func() { h.app.Tasks.Now = nil }()
	h.app.Tasks.Tick(context.Background())
	var one struct{ Data runRec }
	h.do("GET", "/api/v1/tasks/runs/"+run, nil, 200, &one)
	if one.Data.Status != "interrupted" || !strings.Contains(one.Data.Reason, "no result") {
		t.Fatalf("lost run %+v", one.Data)
	}
	// A late result for it is acknowledged and ignored (at-least-once).
	if out, _, err := ada.taskCmd(h, "task-result v1 "+run+" done 0", "late"); err != nil || out != "ok\n" {
		t.Fatalf("late result %q %v", out, err)
	}
}

// Saved sets are group-scoped like everything else in tasks: another group's
// set is 404 (and stays), a viewer cannot create or delete one, and an
// operator cannot save or delete one at all (deleting takes tasks.run on
// every device in the set; tasks.run is admin-only). A set they can see is
// 403, never 404.
func TestTaskSetsAreGroupScoped(t *testing.T) {
	h := start(t)
	ops, lab := newGroup(t, h, "Ops"), newGroup(t, h, "Lab")
	ada := enrollTaskDevice(t, h, ops, "ada-laptop", "")
	box := enrollTaskDevice(t, h, lab, "lab-box", "")
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops}}, 201, &u)
	op := h.as(u.Data.ID)
	h.do("POST", "/api/v1/users", map[string]any{"email": "view@example.com", "role": "viewer", "group_ids": []string{ops}}, 201, &u)
	viewer := h.as(u.Data.ID)
	setOperatorsRun(t, h, true)

	type setRec struct{ Data struct{ ID string } }
	var labSet, opsSet, other, mixed setRec
	h.do("POST", "/api/v1/tasks/sets", map[string]any{"name": "mixed", "device_ids": []string{ada.id, box.id}}, 201, &mixed)
	h.do("POST", "/api/v1/tasks/sets", map[string]any{"name": "lab", "device_ids": []string{box.id}}, 201, &labSet)
	h.do("POST", "/api/v1/tasks/sets", map[string]any{"name": "ops", "device_ids": []string{ada.id}}, 201, &opsSet)
	h.do("POST", "/api/v1/tasks/sets", map[string]any{"name": "other", "device_ids": []string{ada.id}}, 201, &other)
	ids := func(c *harness) []string {
		var l struct{ Data []struct{ ID string } }
		c.do("GET", "/api/v1/tasks/sets", nil, 200, &l)
		out := []string{}
		for _, s := range l.Data {
			out = append(out, s.ID)
		}
		return out
	}

	if got := ids(op); strings.Contains(strings.Join(got, ","), labSet.Data.ID) || len(got) != 3 {
		t.Fatalf("operator lists %v", got)
	}
	op.do("DELETE", "/api/v1/tasks/sets/"+labSet.Data.ID, nil, 404, nil)
	op.do("DELETE", "/api/v1/tasks/sets/set_missing", nil, 404, nil)
	if got := ids(h); !strings.Contains(strings.Join(got, ","), labSet.Data.ID) {
		t.Fatalf("other group's set deleted: %v", got)
	}
	// Saving sets takes tasks.run (admins): refused, whichever devices it names.
	op.do("POST", "/api/v1/tasks/sets", map[string]any{"name": "x", "device_ids": []string{box.id}}, 403, nil)
	op.do("POST", "/api/v1/tasks/sets", map[string]any{"name": "x", "device_ids": []string{ada.id, box.id}}, 403, nil)
	// Their own group's set is visible but still not theirs to delete.
	op.do("DELETE", "/api/v1/tasks/sets/"+opsSet.Data.ID, nil, 403, nil)

	viewer.do("POST", "/api/v1/tasks/sets", map[string]any{"name": "x", "device_ids": []string{ada.id}}, 403, nil)
	viewer.do("DELETE", "/api/v1/tasks/sets/"+opsSet.Data.ID, nil, 403, nil)
	// A set across two groups is visible through the one device they see, and
	// refused with 403 because they may not run tasks on all of it; it stays.
	if st, b := op.call("DELETE", "/api/v1/tasks/sets/"+mixed.Data.ID, nil); st != 403 || code(b) != "AUTH_FORBIDDEN" {
		t.Fatalf("operator deletes a set spanning another group: %d %v", st, b)
	}
	if got := ids(h); !strings.Contains(strings.Join(got, ","), mixed.Data.ID) {
		t.Fatalf("refused delete removed the set: %v", got)
	}
	h.do("DELETE", "/api/v1/tasks/sets/"+mixed.Data.ID, nil, 204, nil)

	h.do("DELETE", "/api/v1/tasks/sets/"+opsSet.Data.ID, nil, 204, nil)
	h.do("DELETE", "/api/v1/tasks/sets/"+labSet.Data.ID, nil, 204, nil)
	h.do("DELETE", "/api/v1/tasks/sets/"+other.Data.ID, nil, 204, nil)
	if got := ids(h); len(got) != 0 {
		t.Fatalf("sets left: %v", got)
	}
}
