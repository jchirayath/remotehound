// Automatic client updates end to end in-process (ADR-0023): the settings,
// the canary getting the signed version over the real tunnel, a failure that
// pauses the rollout and mails the admins, an admin's resume, the soak and the
// first batch; then the denied paths of every new mutation.
//
// @kind:integration
// @feature:settings @feature:tasks
package integration

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/clientupdate"
	"github.com/jchirayath/remotehound/internal/model"
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

type rolloutRec struct {
	Data struct {
		Auto     bool
		Canaries []struct{ ID, Name string }
		Rollouts []struct {
			ID, Phase      string
			PausedReason   string `json:"paused_reason"`
			WaitingFor     string `json:"waiting_for"`
			Version, Batch int
			Paused         bool
			PausedBy       string `json:"paused_by"`
			Counts         map[string]int
		}
		Devices []struct{ ID, State, Reason string }
	}
}

func getRollouts(t *testing.T, h *harness) rolloutRec {
	t.Helper()
	var v rolloutRec
	h.do("GET", "/api/v1/client-updates/rollouts", nil, 200, &v)
	return v
}

func rolloutTick(t *testing.T, h *harness) {
	t.Helper()
	if err := h.app.Rollouts.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// autoSetup: two catalog devices on client v7 that trust the admin's key,
// client v8 uploaded and offered.
func autoSetup(t *testing.T, h *harness) (grp string, ada, bob *taskDevice) {
	t.Helper()
	grp = newGroup(t, h, "Ops")
	key, line := signKey(t)
	id := clientupdate.KeyID(&key.PublicKey)
	putKeys(t, h, 200, line)
	patchSettings(t, h, map[string]any{"client_updates_offer": true, "client_updates_signer": "own"}, 200)
	v8, _ := signedClient(t, 8, "release", key)
	h.do("POST", "/api/v1/client-updates/versions", v8, 201, nil)
	ada = enrollTaskDevice(t, h, grp, "ada-laptop", "agent v2 os=linux ver=7 tasks=catalog updates="+id)
	bob = enrollTaskDevice(t, h, grp, "bob-laptop", "agent v2 os=linux ver=7 tasks=catalog updates="+id)
	return grp, ada, bob
}

func TestAutomaticClientUpdatesEndToEnd(t *testing.T) {
	h, m := startWithMail(t)
	_, ada, bob := autoSetup(t, h)

	// Off by default; on needs a canary the admin can see.
	if v := getRollouts(t, h); v.Data.Auto || len(v.Data.Rollouts) != 0 {
		t.Fatalf("defaults: %+v", v.Data)
	}
	patchSettings(t, h, map[string]any{"client_updates_auto": true}, 400)
	patchSettings(t, h, map[string]any{"client_updates_canaries": []string{"dev_doesnotexist000"}}, 400)
	patchSettings(t, h, map[string]any{"client_updates_soak_hours": 0}, 400)
	patchSettings(t, h, map[string]any{"client_updates_batch": 51}, 400)
	patchSettings(t, h, map[string]any{"client_updates_auto": true, "client_updates_canaries": []string{ada.id},
		"client_updates_soak_hours": 1, "client_updates_batch": 1}, 200)
	if n := auditCountOutcome(h, "settings.update", "success"); n == 0 {
		t.Fatal("not audited")
	}

	// The canary first, with exactly the signed version.
	rolloutTick(t, h)
	run := ada.nextTask(t)
	bob.noTask(t)
	v := getRollouts(t, h)
	if len(v.Data.Rollouts) != 1 || v.Data.Rollouts[0].Phase != "canary" || v.Data.Rollouts[0].Version != 8 ||
		v.Data.Rollouts[0].Counts["updating"] != 1 || v.Data.Rollouts[0].Counts["waiting"] != 1 {
		t.Fatalf("canary phase: %+v", v.Data.Rollouts)
	}
	out, _, err := ada.taskCmd(h, "task-fetch v1 "+run, "")
	if err != nil {
		t.Fatal(err)
	}
	var p struct{ Task string }
	if json.Unmarshal([]byte(out), &p); p.Task != "client.signed" {
		t.Fatalf("payload task %q", p.Task)
	}

	// It fails: the rollout pauses by itself and the admins get an email.
	if out, _, err := ada.taskCmd(h, "task-result v1 "+run+" failed 1", "boom"); err != nil || out != "ok\n" {
		t.Fatalf("result: %v %q", err, out)
	}
	rolloutTick(t, h)
	v = getRollouts(t, h)
	ro := v.Data.Rollouts[0]
	if !ro.Paused || ro.PausedBy != "system" || !strings.Contains(ro.PausedReason, "ada-laptop") || ro.Counts["failed"] != 1 {
		t.Fatalf("not paused: %+v", ro)
	}
	if err := h.app.Notifier.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	mailed := false
	for _, msg := range m.all() {
		mailed = mailed || strings.Contains(msg.subject, "Automatic client updates paused at client v8") && strings.Contains(msg.body, "ada-laptop")
	}
	if !mailed {
		t.Fatalf("no pause email: %+v", m.all())
	}
	h.do("POST", "/api/v1/client-updates/rollouts/"+ro.ID+"/pause", nil, 409, nil) // already paused

	// An admin resumes it: the canary is tried again, and this time it works.
	h.do("POST", "/api/v1/client-updates/rollouts/"+ro.ID+"/resume", nil, 200, nil)
	run = ada.nextTask(t)
	if _, _, err := ada.taskCmd(h, "task-fetch v1 "+run, ""); err != nil {
		t.Fatal(err)
	}
	_ = h.app.Store.Update(func(st *model.State) error { st.Devices[ada.id].ClientVersion = "8"; return nil }) // the new watchdog connected
	if out, _, err := ada.taskCmd(h, "task-result v1 "+run+" done 0", ""); err != nil || out != "ok\n" {
		t.Fatalf("result: %v %q", err, out)
	}
	rolloutTick(t, h)
	if ro := getRollouts(t, h).Data.Rollouts[0]; ro.Phase != "soak" {
		t.Fatalf("after the canary: %+v", ro)
	}
	bob.noTask(t)

	// After the soak, the rest.
	_ = h.app.Store.Update(func(st *model.State) error { // an hour passes
		at := time.Now().UTC().Add(-61 * time.Minute)
		st.ClientRollouts[0].SoakFrom = &at
		return nil
	})
	rolloutTick(t, h)
	bob.nextTask(t)
	if ro := getRollouts(t, h).Data.Rollouts[0]; ro.Phase != "batches" || ro.Batch != 1 {
		t.Fatalf("after the soak: %+v", ro)
	}
	for _, ev := range []string{"client_update.rollout_start", "client_update.rollout_soak", "client_update.rollout_resume"} {
		if auditCountOutcome(h, ev, "success") != 1 {
			t.Errorf("%s not audited once", ev)
		}
	}
	if auditCountOutcome(h, "client_update.rollout_pause", "success") != 1 || auditCountOutcome(h, "client_update.rollout_wave", "success") != 3 {
		t.Error("pause or waves not audited")
	}
}

func TestAutomaticClientUpdatesDeniedPaths(t *testing.T) {
	h := start(t)
	grp, ada, _ := autoSetup(t, h)
	other := newGroup(t, h, "Elsewhere")
	patchSettings(t, h, map[string]any{"client_updates_auto": true, "client_updates_canaries": []string{ada.id}}, 200)
	rolloutTick(t, h)
	ro := getRollouts(t, h).Data.Rollouts[0].ID

	mk := func(email, role string, groups ...string) *harness {
		var u struct{ Data struct{ ID string } }
		h.do("POST", "/api/v1/users", map[string]any{"email": email, "role": role, "group_ids": groups}, 201, &u)
		return h.as(u.Data.ID)
	}
	for name, who := range map[string]*harness{
		"operator":             mk("op@example.com", "operator", grp),
		"viewer":               mk("viewer@example.com", "viewer", grp),
		"operator other group": mk("op2@example.com", "operator", other),
	} {
		who.do("GET", "/api/v1/client-updates/rollouts", nil, 403, nil)
		who.do("POST", "/api/v1/client-updates/rollouts/"+ro+"/pause", nil, 403, nil)
		who.do("POST", "/api/v1/client-updates/rollouts/"+ro+"/resume", nil, 403, nil)
		var st struct{ Data struct{ ETag string } }
		who.do("GET", "/api/v1/settings", nil, 403, &st)
		who.do("PATCH", "/api/v1/settings", map[string]any{"client_updates_auto": false}, 403, nil, "If-Match", `"1"`)
		who.do("PATCH", "/api/v1/settings", map[string]any{"client_updates_canaries": []string{}}, 403, nil, "If-Match", `"1"`)
		if v := getRollouts(t, h); !v.Data.Auto || v.Data.Rollouts[0].Paused {
			t.Fatalf("%s changed something", name)
		}
	}
	h.do("POST", "/api/v1/client-updates/rollouts/rol_doesnotexist0000/pause", nil, 404, nil)
	h.do("POST", "/api/v1/client-updates/rollouts/rol_doesnotexist0000/resume", nil, 404, nil)
	h.do("POST", "/api/v1/client-updates/rollouts/"+ro+"/resume", nil, 409, nil) // not paused

	// With a passkey, each change asks for it first and changes nothing before.
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")
	var set struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &set)
	for _, body := range []map[string]any{{"client_updates_auto": false}, {"client_updates_soak_hours": 2}, {"client_updates_batch": 5},
		{"client_updates_canaries": []string{}}} {
		st, b := h.call("PATCH", "/api/v1/settings", body, "If-Match", set.Data.ETag)
		if _, _, action := stepUpChallenge(t, st, b); action != "settings.security" {
			t.Fatalf("%v: action %q", body, action)
		}
	}
	st, b := h.call("POST", "/api/v1/client-updates/rollouts/"+ro+"/pause", nil)
	id, ch, action := stepUpChallenge(t, st, b)
	if action != "settings.client_updates" {
		t.Fatalf("pause: action %q", action)
	}
	if v := getRollouts(t, h); !v.Data.Auto || v.Data.Rollouts[0].Paused || v.Data.Rollouts[0].Version != 8 {
		t.Fatal("changed before the confirmation")
	}
	confirm(t, h, a, id, ch)
	h.do("POST", "/api/v1/client-updates/rollouts/"+ro+"/pause", nil, 200, nil)
	if v := getRollouts(t, h); !v.Data.Rollouts[0].Paused || v.Data.Rollouts[0].PausedBy == "system" || v.Data.Rollouts[0].PausedBy == "" {
		t.Fatalf("not paused by the admin: %+v", v.Data.Rollouts[0])
	}
	h.app.API.StepUp.RevokeSession(sessionSID(t, h))
	st, b = h.call("POST", "/api/v1/client-updates/rollouts/"+ro+"/resume", nil)
	if _, _, action := stepUpChallenge(t, st, b); action != "settings.client_updates" {
		t.Fatalf("resume: action %q", action)
	}
	if !getRollouts(t, h).Data.Rollouts[0].Paused {
		t.Fatal("resumed before the confirmation")
	}
}
