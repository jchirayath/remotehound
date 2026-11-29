package tasks

// @feature:tasks

import (
	"strings"
	"testing"
	"time"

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
		{dev(func(d *model.Device) { d.OS = "windows" }), ps, "Windows"},
		{dev(func(d *model.Device) { d.Status = model.DeviceDisabled }), ps, "disabled"},
		{dev(func(d *model.Device) { d.OS = "macos" }), Lookup("user.add"), "does not run on macos"},
		{nil, ps, "deleted"},
	}
	for i, c := range cases {
		ok, why := Eligible(c.d, c.def)
		if (c.want == "") != ok || !strings.Contains(why, c.want) {
			t.Errorf("case %d: %v %q, want %q", i, ok, why, c.want)
		}
	}
	// The console can never raise a level.
	if l := dev(func(d *model.Device) { d.TaskCap = "custom" }).TaskEffective(); l != "catalog" {
		t.Fatalf("cap raised the level to %s", l)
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
