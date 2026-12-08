package tasks

// @feature:tasks

import (
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/model"
)

func TestCatalogValidation(t *testing.T) {
	ps := Lookup("power.set")
	if out, fe := ps.Validate(map[string]string{"on": "battery", "sleep_minutes": "15"}, ""); fe != nil || out["on"] != "battery" || out["sleep_minutes"] != "15" {
		t.Fatalf("valid power.set refused: %v %v", out, fe)
	}
	bad := []map[string]string{
		{"on": "solar", "sleep_minutes": "15"},       // enum
		{"on": "ac", "sleep_minutes": "181"},         // range
		{"on": "ac", "sleep_minutes": "-1"},          // range
		{"on": "ac", "sleep_minutes": "015"},         // not canonical
		{"on": "ac", "sleep_minutes": "1e2"},         // not an integer
		{"on": "ac"},                                 // at least one timer
		{"on": "ac", "sleep_minutes": "5", "x": "y"}, // unknown
	}
	for _, p := range bad {
		if _, fe := ps.Validate(p, ""); fe == nil {
			t.Errorf("accepted %v", p)
		}
	}
	ua := Lookup("user.add")
	if _, fe := ua.Validate(map[string]string{"username": "ada"}, "longenough"); fe != nil {
		t.Fatalf("user.add: %v", fe)
	}
	for _, c := range []struct {
		p      map[string]string
		secret string
	}{
		{map[string]string{"username": "Ada"}, "longenough"},
		{map[string]string{"username": "ada;rm"}, "longenough"},
		{map[string]string{"username": "ada", "full_name": "Ada $(id)"}, "longenough"},
		{map[string]string{"username": "ada"}, "short"},
		{map[string]string{"username": "ada"}, "has\nnewline!"},
		{map[string]string{"username": "ada"}, ""},
		{map[string]string{"username": "ada", "password": "x"}, "longenough"}, // the secret never travels in params
	} {
		if _, fe := ua.Validate(c.p, c.secret); fe == nil {
			t.Errorf("user.add accepted %v / %q", c.p, c.secret)
		}
	}
	if out, _ := Lookup("os.patch").Validate(nil, ""); out["restart"] != "never" || out["allow_battery"] != "false" {
		t.Fatalf("defaults %v", out)
	}
	if Lookup("nope") != nil || Lookup("script").Level != model.TaskLevelCustom || Lookup("client.update").Level != model.TaskLevelCustom {
		t.Fatal("catalog levels")
	}
}

// The pre-redaction cut never keeps the line it cut through (a secret split
// there would no longer match the redactor's patterns).
func TestBoundOutputDropsTheCutLine(t *testing.T) {
	in := []byte("password=hunter2-very-long-secret\nline two\ninstalled: git\n") // gitleaks:allow (redaction fixture)
	if out, cut := boundOutput(in, len(in)); cut || string(out) != string(in) {
		t.Fatalf("within the bound: %q %v", out, cut)
	}
	out, cut := boundOutput(in, len(in)-10) // the cut lands inside the password line
	if !cut || string(out) != "line two\ninstalled: git\n" {
		t.Fatalf("cut: %q %v", out, cut)
	}
	if out, cut := boundOutput([]byte(strings.Repeat("x", 100)), 10); !cut || len(out) != 0 {
		t.Fatalf("no line break after the cut: %q %v", out, cut)
	}
}

func TestIdempotentScriptHeader(t *testing.T) {
	if !IdempotentScript("#!/bin/sh\n  # remotehound: idempotent\necho") || IdempotentScript("echo '# remotehound: idempotent' x") {
		t.Fatal("header detection")
	}
}

func dev(mut func(*model.Device)) *model.Device {
	d := &model.Device{Status: model.DeviceActive, Transport: model.TransportScript, OS: "linux", InstallScope: "system", AgentProtocol: 2, TaskLevel: "catalog"}
	if mut != nil {
		mut(d)
	}
	return d
}

func TestEligibility(t *testing.T) {
	ps, sc := Lookup("power.set"), Lookup("script")
	cases := []struct {
		d    *model.Device
		def  *Def
		want string
	}{
		{dev(nil), ps, ""},
		{dev(nil), sc, "needs task level custom"},
		{dev(func(d *model.Device) { d.TaskLevel = "custom" }), sc, ""},
		{dev(func(d *model.Device) { d.TaskLevel = "custom"; d.TaskCap = "catalog" }), sc, "the console limits this device to catalog"},
		{dev(func(d *model.Device) { d.TaskCap = "off" }), ps, "paused for this device in the console"},
		{dev(func(d *model.Device) { d.TaskLevel = "" }), ps, "task level is off"},
		{dev(func(d *model.Device) { d.AgentProtocol = 1 }), ps, "agent v2 needed"},
		{dev(func(d *model.Device) { d.Transport = model.TransportManual }), ps, "typed connection"},
		{dev(func(d *model.Device) { d.Transport = model.TransportAttended }), ps, "typed connection"},
		{dev(func(d *model.Device) { d.InstallScope = "user" }), ps, "one user only"},
		{dev(func(d *model.Device) { d.OS = "windows" }), ps, "does not run on windows"},
		{dev(func(d *model.Device) { d.Status = model.DeviceDisabled }), ps, "disabled"},
		{dev(func(d *model.Device) { d.OS = "macos" }), Lookup("user.add"), "does not run on macos"},
		{nil, ps, "deleted"},
	}
	for i, c := range cases {
		ok, why := Eligible(c.d, c.def, &model.Settings{})
		if (c.want == "") != ok || !strings.Contains(why, c.want) {
			t.Errorf("case %d: %v %q, want %q", i, ok, why, c.want)
		}
	}
	// A client older than a task's MinClient refuses it as unknown, so the
	// server does not send it (security.posture: sh v10, Windows v6).
	pt := Lookup(PostureTask)
	for _, c := range []struct {
		os, version, want string
	}{
		{"linux", "10", ""},
		{"macos", "11", ""},
		{"linux", "9", "the client is v9; this task needs v10 or later"},
		{"windows", "6", ""},
		{"windows", "5", "the client is v5; this task needs v6 or later"},
		{"linux", "", "has not reported its client version"},
		{"linux", "v10", "has not reported its client version"},
	} {
		ok, why := Eligible(dev(func(d *model.Device) { d.OS, d.ClientVersion = c.os, c.version }), pt, &model.Settings{})
		if (c.want == "") != ok || !strings.Contains(why, c.want) {
			t.Errorf("posture on %s client %q: %v %q, want %q", c.os, c.version, ok, why, c.want)
		}
	}
	// A task without MinClient ignores the version.
	if ok, why := Eligible(dev(func(d *model.Device) { d.ClientVersion = "" }), ps, &model.Settings{}); !ok {
		t.Errorf("power.set with no client version: %q", why)
	}
	// The console can never raise a level.
	if l := dev(func(d *model.Device) { d.TaskCap = "custom" }).TaskEffective(); l != "catalog" {
		t.Fatalf("cap raised the level to %s", l)
	}
}

// Windows devices run tasks (CLIENT_PROTOCOL §12.9) when installed
// system-wide by the script with an agent v2 watchdog, and only tasks whose
// catalog entry lists windows. Everything else stays refused.
func TestWindowsEligibility(t *testing.T) {
	win := &Def{Name: "software.install", Level: model.TaskLevelCatalog, OS: []string{"linux", "macos", "windows"}}
	winCustom := &Def{Name: "script", Level: model.TaskLevelCustom, OS: []string{"linux", "macos", "windows"}}
	wdev := func(mut func(*model.Device)) *model.Device {
		return dev(func(d *model.Device) {
			d.OS = "windows"
			if mut != nil {
				mut(d)
			}
		})
	}
	cases := []struct {
		name string
		d    *model.Device
		def  *Def
		want string
	}{
		{"system-wide, script, agent v2, catalog", wdev(nil), win, ""},
		{"per-user install", wdev(func(d *model.Device) { d.InstallScope = "user" }), win, "one user only"},
		{"install scope not reported", wdev(func(d *model.Device) { d.InstallScope = "" }), win, "not reported as system-wide"},
		{"agent v1 watchdog (client 2)", wdev(func(d *model.Device) { d.AgentProtocol = 1 }), win, "agent v2 needed"},
		{"typed connection", wdev(func(d *model.Device) { d.Transport = model.TransportManual }), win, "typed connection"},
		{"level off", wdev(func(d *model.Device) { d.TaskLevel = "off" }), win, "task level is off"},
		{"a task that does not list windows", wdev(nil), Lookup("power.set"), "does not run on windows"},
		{"custom reported: capped at catalog", wdev(func(d *model.Device) { d.TaskLevel = "custom" }), winCustom, "needs task level custom (the device is at catalog)"},
	}
	for _, c := range cases {
		ok, why := Eligible(c.d, c.def, &model.Settings{})
		if (c.want == "") != ok || !strings.Contains(why, c.want) {
			t.Errorf("%s: %v %q, want %q", c.name, ok, why, c.want)
		}
	}
	if l := wdev(func(d *model.Device) { d.TaskLevel = "custom" }).TaskEffective(); l != model.TaskLevelCatalog {
		t.Fatalf("a Windows device reporting custom is effective %q, want catalog", l)
	}
	if l := wdev(func(d *model.Device) { d.InstallScope = "user" }).TaskEffective(); l != model.TaskLevelOff {
		t.Fatalf("a per-user Windows install is effective %q, want off", l)
	}
}

func TestNextOccurrence(t *testing.T) {
	after := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC) // a Sunday
	d := nextOccurrence(model.TaskWhen{Kind: "daily", TimeOfDay: "03:30", Timezone: "UTC"}, after)
	if !d.Equal(time.Date(2026, 11, 30, 3, 30, 0, 0, time.UTC)) {
		t.Fatalf("daily %v", d)
	}
	w := nextOccurrence(model.TaskWhen{Kind: "weekly", Weekday: 6, TimeOfDay: "03:30", Timezone: "UTC"}, after)
	if !w.Equal(time.Date(2026, 12, 5, 3, 30, 0, 0, time.UTC)) {
		t.Fatalf("weekly %v", w)
	}
	// Across a DST change the local time stays 03:30.
	ny, _ := time.LoadLocation("America/New_York")
	s := nextOccurrence(model.TaskWhen{Kind: "daily", TimeOfDay: "03:30", Timezone: "America/New_York"}, time.Date(2026, 3, 7, 5, 0, 0, 0, time.UTC))
	s2 := nextOccurrence(model.TaskWhen{Kind: "daily", TimeOfDay: "03:30", Timezone: "America/New_York"}, *s)
	if s.In(ny).Hour() != 3 || s2.In(ny).Hour() != 3 || s2.Sub(*s) != 23*time.Hour {
		t.Fatalf("DST %v %v", s.In(ny), s2.In(ny))
	}
	same := nextOccurrence(model.TaskWhen{Kind: "daily", TimeOfDay: "10:00", Timezone: "UTC"}, after)
	if !same.After(after) {
		t.Fatal("an occurrence equal to now must move to the next day")
	}
	// "every" (the posture schedule, ADR-0015): a fixed interval from the last run.
	if e := nextOccurrence(model.TaskWhen{Kind: "every", EveryHours: 6}, after); e == nil || !e.Equal(after.Add(6*time.Hour)) {
		t.Fatalf("every %v", e)
	}
	if e := nextOccurrence(model.TaskWhen{Kind: "every"}, after); e != nil {
		t.Fatalf("every 0 hours %v", e)
	}
}

// Users cannot make an "every" schedule; it is for server schedules only.
func TestValidWhenRefusesEvery(t *testing.T) {
	w := model.TaskWhen{Kind: "every", EveryHours: 1}
	if fe := validWhen(&w, time.Now(), &Def{Title: "x", Recurring: true}); len(fe) == 0 || fe[0].Pointer != "/when/kind" {
		t.Fatalf("every accepted: %+v", fe)
	}
	d := model.TaskWhen{Kind: "daily", TimeOfDay: "03:30", EveryHours: 1}
	if fe := validWhen(&d, time.Now(), &Def{Title: "x", Recurring: true}); len(fe) != 0 || d.EveryHours != 0 {
		t.Fatalf("daily with every_hours: %+v %+v", fe, d)
	}
}

func TestRetryableStatuses(t *testing.T) {
	for _, st := range []string{model.RunDone, model.RunNotEligible, model.RunPending, model.RunSent, model.RunRunning} {
		if Retryable(st) {
			t.Errorf("%s retryable", st)
		}
	}
	if !Retryable(model.RunFailed) || !Retryable(model.RunMissed) {
		t.Fatal("failed/missed must be retryable")
	}
}

// The server's health schedule (ADR-0010) skips its creator's re-check, so it
// must reach only parameterless inventory runs, only while the Setting is on,
// and the API can never target every device.
func TestHealthScheduleBypassIsNarrow(t *testing.T) {
	st := model.NewState()
	sch := &model.TaskSchedule{Meta: model.Meta{ID: "tsk_health1"}, Task: InventoryTask, System: model.SystemHealth, Target: model.TaskTarget{All: true}, CreatedBy: "usr_gone"}
	st.TaskSchedules[sch.ID] = sch
	st.Devices["dev_ada"] = &model.Device{Meta: model.Meta{ID: "dev_ada"}}
	run := func(task string, params map[string]string) *model.TaskRun {
		return &model.TaskRun{ScheduleID: sch.ID, DeviceID: "dev_ada", Task: task, Params: params}
	}
	if ok, _ := runAllowed(st, run(InventoryTask, nil)); ok {
		t.Fatal("allowed while health_collect is off")
	}
	st.Settings.HealthCollect = true
	if ok, why := runAllowed(st, run(InventoryTask, map[string]string{})); !ok {
		t.Fatalf("inventory refused: %s", why)
	}
	for _, r := range []*model.TaskRun{run("power.set", map[string]string{"on": "ac", "sleep_minutes": "0"}), run(InventoryTask, map[string]string{"x": "1"}), run("script", nil)} {
		if ok, _ := runAllowed(st, r); ok {
			t.Fatalf("the health schedule reached %s %v", r.Task, r.Params)
		}
	}
	sch.Task = "os.patch"
	if _, ok, _ := creatorScope(st, sch); ok {
		t.Fatal("a system schedule for another task must not be allowed")
	}
	if fe := validTarget(st, model.TaskTarget{All: true}); len(fe) == 0 {
		t.Fatal("the API must not target every device")
	}
}

// logs.errors (CLIENT_PROTOCOL §12.11): read-only, every OS, one parameter
// with the device's rule (hours 1–168, default 24), and only admins run it
// (its output quotes log lines, which only admins may read).
func TestLogsErrorsDefinition(t *testing.T) {
	le := Lookup(LogsErrorsTask)
	if le == nil || le.Tab != "targeted" || le.Level != model.TaskLevelCatalog || !le.ReadOnly || !le.AdminOutput || !le.Idempotent ||
		!le.Recurring || le.Restarts || le.TimeoutSeconds != 600 || strings.Join(le.OS, ",") != "macos,linux,windows" || le.HasSecret() {
		t.Fatalf("logs.errors definition: %+v", le)
	}
	if out, fe := le.Validate(nil, ""); fe != nil || out["hours"] != "24" || len(out) != 1 {
		t.Fatalf("default: %v %v", out, fe)
	}
	for _, v := range []string{"1", "24", "168"} {
		if out, fe := le.Validate(map[string]string{"hours": v}, ""); fe != nil || out["hours"] != v {
			t.Errorf("hours=%s refused: %v", v, fe)
		}
	}
	for _, v := range []string{"0", "169", "-1", "024", "24h", "1e2", " 24", "24;id"} {
		if _, fe := le.Validate(map[string]string{"hours": v}, ""); len(fe) != 1 || fe[0].Code != "OUT_OF_RANGE" {
			t.Errorf("hours=%q accepted: %v", v, fe)
		}
	}
	if _, fe := le.Validate(map[string]string{"filter": "x"}, ""); len(fe) != 1 || fe[0].Code != "UNKNOWN" {
		t.Errorf("unknown parameter accepted: %v", fe)
	}
	op := &authz.Actor{UserID: "u_op", Role: model.RoleOperator, GroupIDs: []string{"g1"}}
	admin := &authz.Actor{UserID: "u_ad", Role: model.RoleAdmin}
	if CanRun(op, le, true) || !CanRun(op, Lookup("power.set"), true) || !CanRun(admin, le, false) {
		t.Fatal("logs.errors: admins only, even when operators may run catalog tasks")
	}
}
