// Passkey step-up (ADR-0009) on device tasks, notification channels,
// enrollment codes and device services: each is gated, every authorization
// and validation refusal comes before the passkey prompt, and read-only
// catalog tasks are exempt.
//
// @kind:integration
// @feature:passkeys
// @feature:tasks
package integration

import (
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

func deviceGroup(t *testing.T, h *harness, id string) string {
	t.Helper()
	var d struct {
		Data struct {
			GroupID string `json:"group_id"`
		}
	}
	h.do("GET", "/api/v1/devices/"+id, nil, 200, &d)
	return d.Data.GroupID
}

// storeRun adds a finished run straight to the store (a retry needs one).
func storeRun(t *testing.T, h *harness, id, deviceID, groupID, task, status string) {
	t.Helper()
	now := time.Now().UTC()
	if err := h.app.Store.Update(func(st *model.State) error {
		st.TaskRuns[id] = &model.TaskRun{Meta: model.Meta{ID: id, CreatedAt: now, UpdatedAt: now, Version: 1}, DeviceID: deviceID, GroupID: groupID,
			Task: task, Params: map[string]string{}, Status: status, Occurrence: now, Deadline: now.Add(time.Hour), FinishedAt: &now}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func countSchedules(h *harness) int {
	n := 0
	h.app.Store.View(func(st *model.State) { n = len(st.TaskSchedules) })
	return n
}

func TestStepUpGatesDeviceTasks(t *testing.T) {
	h := start(t)
	dev := newDevice(t, h, "ada-laptop")
	grp := deviceGroup(t, h, dev)
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")

	// Scheduling a task that changes the device ("run now" included) needs a
	// confirmation, and nothing is stored before it.
	st, b := h.call("POST", "/api/v1/tasks/schedules", powerSet(dev))
	id, ch, action := stepUpChallenge(t, st, b)
	if action != "task.run" || countSchedules(h) != 0 {
		t.Fatalf("action %q, %d schedules stored before confirming", action, countSchedules(h))
	}
	// Refusals come first: an invalid request is a 400, not a passkey prompt.
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "power.set", "params": map[string]string{"on": "ac"},
		"target": map[string]any{"device_ids": []string{dev}}}, 400, nil)
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "no.such.task", "target": map[string]any{"device_ids": []string{dev}}}, 400, nil)
	// Read-only catalog tasks only read facts: no confirmation.
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "system.inventory", "target": map[string]any{"device_ids": []string{dev}}}, 201, nil)
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "logs.errors", "target": map[string]any{"device_ids": []string{dev}}}, 201, nil)

	confirm(t, h, a, id, ch)
	var sch schedRec
	daily := powerSet(dev)
	daily["when"] = map[string]any{"kind": "daily", "time_of_day": "03:30"} // recurring: pause and resume below
	h.do("POST", "/api/v1/tasks/schedules", daily, 201, &sch)
	h.app.API.StepUp.RevokeSession(sessionSID(t, h))

	// Retry: a changing task is gated, a read-only one is not.
	storeRun(t, h, "run_failedpowerset01", dev, grp, "power.set", model.RunFailed)
	storeRun(t, h, "run_failedinventory1", dev, grp, "system.inventory", model.RunFailed)
	if _, _, action := askStepUp(t, h, "POST", "/api/v1/tasks/runs/run_failedpowerset01/retry"); action != "task.run" {
		t.Fatalf("retry action %q", action)
	}
	h.do("POST", "/api/v1/tasks/runs/run_failedinventory1/retry", nil, 201, nil)
	h.do("POST", "/api/v1/tasks/runs/run_doesnotexist0001/retry", nil, 404, nil) // 404 before any prompt

	// Pausing is not dangerous; resuming sends runs again and is.
	h.do("POST", "/api/v1/tasks/schedules/"+sch.Data.ID+"/pause", nil, 200, nil)
	if _, _, action := askStepUp(t, h, "POST", "/api/v1/tasks/schedules/"+sch.Data.ID+"/resume"); action != "task.run" {
		t.Fatalf("resume action %q", action)
	}

	// Custom scripts: adding one, and a new version, are gated; a bad body is a 400 first.
	h.do("POST", "/api/v1/tasks/scripts", map[string]any{"name": "", "body": "echo hi\n"}, 400, nil)
	st, b = h.call("POST", "/api/v1/tasks/scripts", map[string]any{"name": "Hello", "body": "#!/bin/sh\necho hi\n"})
	id, ch, action = stepUpChallenge(t, st, b)
	if action != "task.script" {
		t.Fatalf("script action %q", action)
	}
	confirm(t, h, a, id, ch)
	var sc struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/tasks/scripts", map[string]any{"name": "Hello", "body": "#!/bin/sh\necho hi\n"}, 201, &sc)
	h.app.API.StepUp.RevokeSession(sessionSID(t, h))
	h.do("POST", "/api/v1/tasks/scripts/scr_doesnotexist0001/versions", map[string]any{"body": "#!/bin/sh\necho 2\n"}, 404, nil)
	st, b = h.call("POST", "/api/v1/tasks/scripts/"+sc.Data.ID+"/versions", map[string]any{"body": "#!/bin/sh\necho 2\n"})
	if _, _, action := stepUpChallenge(t, st, b); action != "task.script" {
		t.Fatalf("script version action %q", action)
	}
}

func TestStepUpGatesChannelsEnrollmentAndServices(t *testing.T) {
	h := start(t)
	h.app.Notifier.HTTP = &capDoer{}
	dev := newDevice(t, h, "ada-desk")
	fixturePW := "fixture-" + dev // a throwaway service login, made per run
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")

	// A notification channel: an invalid one is refused before the prompt.
	h.do("POST", "/api/v1/notifications/channels", map[string]any{"kind": "ntfy", "label": "x", "url": "not a url"}, 400, nil)
	st, b := h.call("POST", "/api/v1/notifications/channels", map[string]any{"kind": "ntfy", "label": "Phone", "url": "https://ntfy.sh/ada-alerts"})
	if _, _, action := stepUpChallenge(t, st, b); action != "notify.channel_create" {
		t.Fatalf("channel action %q", action)
	}
	// An enrollment code: an unknown group is refused first.
	h.do("POST", "/api/v1/enrollments", map[string]any{"name": "x", "group_id": "grp_doesnotexist0001"}, 400, nil)
	st, b = h.call("POST", "/api/v1/enrollments", map[string]any{"name": "new-laptop"})
	if _, _, action := stepUpChallenge(t, st, b); action != "enrollment.create" {
		t.Fatalf("enrollment action %q", action)
	}
	// A device service: a bad option and an unknown device are refused first.
	h.do("PUT", "/api/v1/devices/"+dev+"/services/rdp", map[string]any{"remote_port": 3389, "options": map[string]string{"ignore-cert": "true"}}, 400, nil)
	h.do("PUT", "/api/v1/devices/dev_doesnotexist0001/services/rdp", map[string]any{"remote_port": 3389}, 404, nil)
	st, b = h.call("PUT", "/api/v1/devices/"+dev+"/services/rdp", map[string]any{"remote_port": 3389, "username": "ada", "password": fixturePW})
	id, ch, action := stepUpChallenge(t, st, b)
	if action != "device.service" {
		t.Fatalf("service action %q", action)
	}
	confirm(t, h, a, id, ch)
	h.do("PUT", "/api/v1/devices/"+dev+"/services/rdp", map[string]any{"remote_port": 3389, "username": "ada", "password": fixturePW}, 200, nil)
	if n := auditCountOutcome(h, "device.service.upsert", "success"); n != 1 {
		t.Fatalf("device.service.upsert recorded %d times", n)
	}
	// The labels are served to the UI.
	labels := map[string]bool{}
	for _, x := range meStepUp(t, h)["actions"].([]any) {
		labels[x.(map[string]any)["id"].(string)] = true
	}
	for _, want := range []string{"task.run", "task.script", "notify.channel_create", "enrollment.create", "device.service", "device.rdp_certificate", "device.service_certificate"} {
		if !labels[want] {
			t.Errorf("/me stepup.actions lacks %s", want)
		}
	}
}

// Denied paths under policy "required": a refusal (403 role, 404 other
// group) wins over STEPUP_NO_PASSKEY, so the gate never leaks that a
// resource exists and never asks for a passkey for something refused anyway.
func TestStepUpDeniedPathsComeBeforeThePrompt(t *testing.T) {
	h := start(t)
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")
	id, ch, _ := stepUpChallenge(t, 403, setPolicy(t, h, "required", 403))
	confirm(t, h, a, id, ch)
	setPolicy(t, h, "required", 200)

	mine := newDevice(t, h, "ops-box")
	myGrp := deviceGroup(t, h, mine)
	other := newDevice(t, h, "hr-box")
	otherGrp := deviceGroup(t, h, other)
	storeRun(t, h, "run_otherfailed00001", other, otherGrp, "power.set", model.RunFailed)
	var op struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{myGrp}}, 201, &op)
	o := h.as(op.Data.ID)

	wantCode := func(st int, body map[string]any, status int, c string) {
		t.Helper()
		if st != status || code(body) != c {
			t.Fatalf("want %d %s, got %d %v", status, c, st, body)
		}
	}
	// Tasks: operators may not run them (Settings off): 403, not a prompt.
	st, b := o.call("POST", "/api/v1/tasks/schedules", powerSet(mine))
	wantCode(st, b, 403, "AUTH_FORBIDDEN")
	st, b = o.call("POST", "/api/v1/tasks/runs/run_otherfailed00001/retry", nil)
	wantCode(st, b, 404, "TASK_NOT_FOUND")
	setOperatorsRun(t, h, true)
	// Now allowed on their own group: the gate is reached (no passkey: blocked);
	// read-only stays exempt; the other group's device is still refused first.
	st, b = o.call("POST", "/api/v1/tasks/schedules", powerSet(mine))
	wantCode(st, b, 403, "STEPUP_NO_PASSKEY")
	o.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "system.inventory", "target": map[string]any{"device_ids": []string{mine}}}, 201, nil)
	st, b = o.call("POST", "/api/v1/tasks/schedules", powerSet(other))
	wantCode(st, b, 400, "VALIDATION_FAILED")
	st, b = o.call("POST", "/api/v1/tasks/scripts", map[string]any{"name": "x", "body": "#!/bin/sh\n"})
	wantCode(st, b, 403, "AUTH_FORBIDDEN")

	// Enrollment codes: only into their own groups.
	st, b = o.call("POST", "/api/v1/enrollments", map[string]any{"name": "x", "group_id": otherGrp})
	wantCode(st, b, 403, "AUTH_FORBIDDEN")
	st, b = o.call("POST", "/api/v1/enrollments", map[string]any{"name": "x", "group_id": myGrp})
	wantCode(st, b, 403, "STEPUP_NO_PASSKEY")

	// Services: another group's device is 404; their own reaches the gate.
	st, b = o.call("PUT", "/api/v1/devices/"+other+"/services/ssh", map[string]any{"remote_port": 22})
	wantCode(st, b, 404, "DEVICE_NOT_FOUND")
	st, b = o.call("PUT", "/api/v1/devices/"+mine+"/services/ssh", map[string]any{"remote_port": 22})
	wantCode(st, b, 403, "STEPUP_NO_PASSKEY")

	// Channels are admin-only.
	st, b = o.call("POST", "/api/v1/notifications/channels", map[string]any{"kind": "ntfy", "label": "x", "url": "https://ntfy.sh/x"})
	wantCode(st, b, 403, "AUTH_FORBIDDEN")
}

// Re-enabling a disabled device is a dangerous action like disabling it
// (step-up action device.enable): it lets the device's key back in. It follows
// the step-up policy exactly as disable does, and every authorization refusal
// (404 another group's, 403 a viewer who can see it) comes before any prompt.
func TestStepUpGatesDeviceEnable(t *testing.T) {
	h := start(t)
	dev := newDevice(t, h, "ada-laptop")
	grp := deviceGroup(t, h, dev)
	path := "/api/v1/devices/" + dev
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")
	id, ch, _ := askStepUp(t, h, "POST", path+"/disable")
	confirm(t, h, a, id, ch)
	h.do("POST", path+"/disable", nil, 200, nil)
	h.app.API.StepUp.RevokeSession(sessionSID(t, h)) // the confirmation is used up

	// Refusals first: nobody is asked for a passkey for an action that fails.
	other := newGroup(t, h, "Other")
	if st, b := person(h, "out@example.com", "operator", other).call("POST", path+"/enable", nil); st != 404 || code(b) != "DEVICE_NOT_FOUND" {
		t.Fatalf("other group's operator: %d %v", st, b)
	}
	if st, b := person(h, "view@example.com", "viewer", grp).call("POST", path+"/enable", nil); st != 403 || code(b) != "AUTH_FORBIDDEN" {
		t.Fatalf("viewer: %d %v", st, b)
	}

	// An admin with a passkey (policy "admins") confirms, and nothing changes before.
	st, b := h.call("POST", path+"/enable", nil)
	id, ch, action := stepUpChallenge(t, st, b)
	if action != "device.enable" || deviceOf(t, h, dev).Status != model.DeviceDisabled {
		t.Fatalf("action %q, status %s", action, deviceOf(t, h, dev).Status)
	}
	confirm(t, h, a, id, ch)
	h.do("POST", path+"/enable", nil, 200, nil)
	if deviceOf(t, h, dev).Status != model.DeviceActive {
		t.Fatal("not enabled after the confirmation")
	}

	// It is listed with the other dangerous actions (/api/v1/me).
	var me struct {
		Data struct {
			StepUp struct {
				Actions []struct{ ID string } `json:"actions"`
			} `json:"stepup"`
		}
	}
	h.do("GET", "/api/v1/me", nil, 200, &me)
	found := false
	for _, x := range me.Data.StepUp.Actions {
		found = found || x.ID == "device.enable"
	}
	if !found {
		t.Fatalf("device.enable not among the step-up actions: %+v", me.Data.StepUp.Actions)
	}
}
