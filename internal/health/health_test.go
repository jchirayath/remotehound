// Device health (ADR-0010): inventory parsing and its limits, the history,
// and the rules as table tests.
//
// @kind:unit
// @feature:health
package health

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/tasks"
)

var t0 = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

func ptr[T any](v T) *T { return &v }

func TestParseFullMacInventory(t *testing.T) {
	out := "Some facts could not be read: sharing\n" + Marker + `{"v":1,"disk_total_kb":500000000,"disk_free_kb":20000000,"os_name":"macOS","os_version":"14.6.1","os_build":"23G93",` +
		`"updates_pending":3,"updates_security":1,"updates_major":1,"boot_unix":1764316800,"uptime_seconds":86400,"battery_present":true,"battery_percent":87,` +
		`"battery_cycles":1042,"battery_condition":"Service Recommended","sleep_ac_minutes":30,"sleep_battery_minutes":10,"encryption":"on",` +
		`"firewall":"off","remote_login":"on","screen_sharing":"off","errors":"sharing_timeout"}` + "\n"
	inv, err := Parse([]byte(out), "run_abcdef", t0)
	if err != nil {
		t.Fatal(err)
	}
	if inv.OSName != "macOS" || inv.OSVersion != "14.6.1" || inv.OSBuild != "23G93" || *inv.UpdatesPending != 3 || *inv.UpdatesSecurity != 1 || inv.UpdatesMajor == nil || *inv.UpdatesMajor != 1 ||
		*inv.DiskTotalKB != 500000000 || *inv.DiskFreeKB != 20000000 || *inv.UptimeSeconds != 86400 || !inv.BootAt.Equal(time.Unix(1764316800, 0)) ||
		!*inv.BatteryPresent || *inv.BatteryPercent != 87 || *inv.BatteryCycles != 1042 || inv.BatteryCondition != "Service Recommended" ||
		*inv.SleepACMinutes != 30 || *inv.SleepBatteryMinutes != 10 || inv.Encryption != "on" || inv.Firewall != "off" || inv.RemoteLogin != "on" ||
		inv.ScreenSharing != "off" || len(inv.ProbeErrors) != 1 || inv.ProbeErrors[0] != "sharing_timeout" || len(inv.Dropped) != 0 ||
		inv.RunID != "run_abcdef" || !inv.CollectedAt.Equal(t0) {
		t.Fatalf("parsed %+v", inv)
	}
}

func TestParseRefusesWholeLine(t *testing.T) {
	big := Marker + `{"v":1,"os_name":"` + strings.Repeat("a", MaxLine) + `"}`
	many := `{"v":1`
	for i := 0; i < 70; i++ {
		many += `,"k` + strconv.Itoa(i) + `":1`
	}
	for name, out := range map[string]string{
		"no line":     "updated nothing\n",
		"too large":   big,
		"not json":    Marker + `{"v":1,`,
		"array":       Marker + `[1,2]`,
		"version 2":   Marker + `{"v":2,"os_name":"x"}`,
		"no version":  Marker + `{"os_name":"x"}`,
		"string v":    Marker + `{"v":"1"}`,
		"too many":    Marker + many + "}",
		"marker only": Marker,
		"trailing":    Marker + `{"v":1}xyz`,
		"two objects": Marker + `{"v":1}{"v":1}`,
	} {
		if _, err := Parse([]byte(out), "run_x", t0); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseDropsBadFactsKeepsGood(t *testing.T) {
	out := Marker + `{"v":1,"os_name":"macOS\u0000; rm -rf /","os_version":"14.6","updates_pending":-1,"updates_security":"3",` +
		`"disk_total_kb":1000,"disk_free_kb":2000,"battery_percent":101,"battery_present":"yes","battery_condition":"<script>",` +
		`"encryption":"maybe","firewall":"on","boot_unix":99999999999,"sleep_ac_minutes":1.5,"errors":"ok,BAD-ONE","future_fact":"ignored"}`
	inv, err := Parse([]byte(out), "run_x", t0)
	if err != nil {
		t.Fatal(err)
	}
	want := "battery_condition,battery_percent,battery_present,boot_unix,disk_free_kb,encryption,errors,os_name,sleep_ac_minutes,updates_pending,updates_security"
	if got := strings.Join(inv.Dropped, ","); got != want {
		t.Fatalf("dropped %q, want %q", got, want)
	}
	if inv.OSVersion != "14.6" || inv.Firewall != "on" || inv.OSName != "" || inv.UpdatesPending != nil || inv.DiskFreeKB != nil || *inv.DiskTotalKB != 1000 {
		t.Fatalf("kept %+v", inv)
	}
}

func TestParseTakesTheLastLine(t *testing.T) {
	out := Marker + `{"v":1,"os_version":"1"}` + "\r\n" + "noise\n" + Marker + `{"v":1,"os_version":"2"}` + "\r\n"
	inv, err := Parse([]byte(out), "run_x", t0)
	if err != nil || inv.OSVersion != "2" {
		t.Fatalf("%v %+v", err, inv)
	}
}

func TestRecordKeepsTenNewestAndSecuritySince(t *testing.T) {
	h := &model.DeviceHealth{DeviceID: "dev_a"}
	for i := 0; i < 13; i++ {
		inv := model.Inventory{CollectedAt: t0.Add(time.Duration(i) * time.Hour), RunID: "run_" + strconv.Itoa(i)}
		switch {
		case i < 3:
			inv.UpdatesSecurity = ptr(0)
		case i == 3 || i == 4:
			inv.UpdatesSecurity = ptr(2)
		case i == 5:
			// unknown: keeps what was known
		default:
			inv.UpdatesSecurity = ptr(1)
		}
		Record(h, inv)
		if i == 2 && h.SecuritySince != nil {
			t.Fatal("security since set while none pending")
		}
		if i == 5 && (h.SecuritySince == nil || !h.SecuritySince.Equal(t0.Add(3*time.Hour))) {
			t.Fatalf("security since %v after an unknown", h.SecuritySince)
		}
	}
	if len(h.History) != model.InventoryHistoryMax || h.History[0].RunID != "run_12" || h.Latest.RunID != "run_12" || h.History[9].RunID != "run_3" {
		t.Fatalf("history %d, first %s, last %s", len(h.History), h.History[0].RunID, h.History[len(h.History)-1].RunID)
	}
	if !h.SecuritySince.Equal(t0.Add(3 * time.Hour)) {
		t.Fatalf("security since %v", h.SecuritySince)
	}
	Record(h, model.Inventory{CollectedAt: t0.Add(20 * time.Hour), UpdatesSecurity: ptr(0)})
	if h.SecuritySince != nil {
		t.Fatal("a clean inventory must clear security since")
	}
}

// eligible is a system-scope Linux device at task level catalog on agent v2.
func eligible() *model.Device {
	return &model.Device{Meta: model.Meta{ID: "dev_ada"}, Name: "ada-laptop", OS: "linux", OSVersion: "22.04", Status: model.DeviceActive,
		Transport: model.TransportScript, InstallScope: "system", AgentProtocol: 2, TaskLevel: model.TaskLevelCatalog, ClientVersion: strconv.Itoa(CurrentClient("linux")),
		LastSeenAt: t0.Add(-time.Hour)}
}

func TestRules(t *testing.T) {
	settings := model.DefaultSettings("https://rh.example", "rh.example", 2222)
	since := t0.Add(-10 * 24 * time.Hour)
	fresh := func(f func(*model.Inventory)) *model.DeviceHealth {
		inv := model.Inventory{CollectedAt: t0.Add(-time.Hour), DiskTotalKB: ptr[int64](1000), DiskFreeKB: ptr[int64](500)}
		if f != nil {
			f(&inv)
		}
		return &model.DeviceHealth{Latest: &inv, History: []model.Inventory{inv}}
	}
	type tc struct {
		name    string
		dev     func(*model.Device)
		health  *model.DeviceHealth
		online  bool
		collect bool
		set     func(*model.Settings)
		rule    string // "" = no issue
		level   string
		fix     string // the fix task, if any
		nofix   bool   // the issue must offer no fix task
		status  string
		invSt   string
	}
	cases := []tc{
		{name: "all well", health: fresh(nil), online: true, status: OK, invSt: InvFresh},
		{name: "offline 3 days: fine", dev: func(d *model.Device) { d.LastSeenAt = t0.Add(-3 * 24 * time.Hour) }, status: OK, invSt: InvNone},
		{name: "offline 8 days: warning", dev: func(d *model.Device) { d.LastSeenAt = t0.Add(-8 * 24 * time.Hour) }, rule: RuleOffline, level: Warning},
		{name: "offline 31 days: critical", dev: func(d *model.Device) { d.LastSeenAt = t0.Add(-31 * 24 * time.Hour) }, rule: RuleOffline, level: Critical},
		{name: "offline threshold from settings", dev: func(d *model.Device) { d.LastSeenAt = t0.Add(-3 * 24 * time.Hour) },
			set: func(s *model.Settings) { s.HealthOfflineWarnDays = 2 }, rule: RuleOffline, level: Warning},
		{name: "online long ago seen: not offline", dev: func(d *model.Device) { d.LastSeenAt = t0.Add(-90 * 24 * time.Hour) }, online: true, status: OK},
		{name: "never seen: not offline", dev: func(d *model.Device) { d.LastSeenAt = time.Time{} }, status: OK},
		{name: "macOS 13: unsupported", dev: func(d *model.Device) { d.OS, d.OSVersion = "macos", "13.6.7" }, online: true, rule: RuleUnsupportedOS, level: Critical},
		{name: "macOS 15: supported", dev: func(d *model.Device) { d.OS, d.OSVersion = "macos", "15.1" }, online: true, status: OK},
		{name: "macOS version from inventory", dev: func(d *model.Device) { d.OS, d.OSVersion = "macos", "15.1" },
			health: fresh(func(i *model.Inventory) { i.OSVersion = "10.9.5" }), online: true, rule: RuleUnsupportedOS, level: Critical},
		{name: "linux old version: not judged", dev: func(d *model.Device) { d.OSVersion = "10" }, online: true, status: OK},
		{name: "security updates: warning with os.patch", health: fresh(func(i *model.Inventory) { i.UpdatesSecurity = ptr(2) }), online: true,
			rule: RuleSecurity, level: Warning, fix: "os.patch"},
		{name: "security updates 15 days: critical", health: func() *model.DeviceHealth {
			h := fresh(func(i *model.Inventory) { i.UpdatesSecurity = ptr(2) })
			h.SecuritySince = ptr(t0.Add(-15 * 24 * time.Hour))
			return h
		}(), online: true, rule: RuleSecurity, level: Critical, fix: "os.patch"},
		{name: "security updates 13 days: warning", health: func() *model.DeviceHealth {
			h := fresh(func(i *model.Inventory) { i.UpdatesSecurity = ptr(2) })
			h.SecuritySince = ptr(t0.Add(-13 * 24 * time.Hour))
			return h
		}(), online: true, rule: RuleSecurity, level: Warning},
		{name: "macOS upgrade on offer: info, never a fix task", dev: func(d *model.Device) { d.OS, d.OSVersion = "macos", "15.8.5" },
			health: fresh(func(i *model.Inventory) { i.UpdatesPending, i.UpdatesSecurity, i.UpdatesMajor = ptr(1), ptr(0), ptr(1) }), online: true,
			rule: RuleMacOSUpgrade, level: Info, nofix: true},
		{name: "macOS client 16 with security updates: no os.patch fix (it would install an upgrade)", dev: func(d *model.Device) {
			d.OS, d.OSVersion, d.ClientVersion = "macos", "15.8.3", "16"
		}, health: fresh(func(i *model.Inventory) { i.UpdatesSecurity = ptr(2) }), online: true, rule: RuleSecurity, level: Warning, nofix: true},
		{name: "macOS client 17 with security updates: os.patch fix", dev: func(d *model.Device) {
			d.OS, d.OSVersion, d.ClientVersion = "macos", "15.8.3", "17"
		}, health: fresh(func(i *model.Inventory) { i.UpdatesSecurity = ptr(2) }), online: true, rule: RuleSecurity, level: Warning, fix: "os.patch"},
		{name: "20 updates: fine", health: fresh(func(i *model.Inventory) { i.UpdatesPending = ptr(20) }), online: true, status: OK},
		{name: "21 updates: warning", health: fresh(func(i *model.Inventory) { i.UpdatesPending = ptr(21) }), online: true, rule: RuleUpdates, level: Warning, fix: "os.patch"},
		{name: "disk 10% free: fine", health: fresh(func(i *model.Inventory) { i.DiskFreeKB = ptr[int64](100) }), online: true, status: OK},
		{name: "disk 9% free: warning", health: fresh(func(i *model.Inventory) { i.DiskFreeKB = ptr[int64](90) }), online: true, rule: RuleDisk, level: Warning},
		{name: "disk 4% free: critical", health: fresh(func(i *model.Inventory) { i.DiskFreeKB = ptr[int64](40) }), online: true, rule: RuleDisk, level: Critical},
		{name: "battery Normal: fine", health: fresh(func(i *model.Inventory) { i.BatteryCondition = "Normal" }), online: true, status: OK},
		{name: "battery Service Recommended: warning", health: fresh(func(i *model.Inventory) { i.BatteryCondition = "Service Recommended" }), online: true,
			rule: RuleBattery, level: Warning},
		{name: "sleep on AC: warning with power.set", health: fresh(func(i *model.Inventory) { i.SleepACMinutes = ptr(10) }), online: true,
			rule: RuleSleepAC, level: Warning, fix: "power.set"},
		{name: "sleep on battery only: fine", health: fresh(func(i *model.Inventory) { i.SleepACMinutes, i.SleepBatteryMinutes = ptr(0), ptr(10) }), online: true, status: OK},
		{name: "client v1: info", dev: func(d *model.Device) { d.ClientVersion = "1" }, online: true, rule: RuleClientOld, level: Info, fix: "client.update"},
		{name: "client v1 while collecting: warning", dev: func(d *model.Device) { d.ClientVersion = "1" }, online: true, collect: true, health: fresh(nil),
			rule: RuleClientOld, level: Warning},
		{name: "client v9, posture checks off: info", dev: func(d *model.Device) { d.ClientVersion = "9" }, online: true, rule: RuleClientOld, level: Info},
		{name: "client v9 while posture checks are on: warning", dev: func(d *model.Device) { d.ClientVersion = "9" }, online: true,
			set: func(s *model.Settings) { s.PostureCollect = true }, rule: RuleClientOld, level: Warning},
		{name: "typed device: client not judged", dev: func(d *model.Device) { d.Transport, d.ClientVersion = model.TransportManual, "OpenSSH_9.6" }, online: true, status: OK, invSt: InvTasksOff},
		{name: "inventory 4 days old while collecting: warning", health: func() *model.DeviceHealth {
			h := fresh(nil)
			h.Latest.CollectedAt = t0.Add(-4 * 24 * time.Hour)
			return h
		}(), online: true, collect: true, rule: RuleInventoryStale, level: Warning, fix: InventoryTaskName, invSt: InvStale},
		{name: "inventory 4 days old, collection off: fine", health: func() *model.DeviceHealth {
			h := fresh(nil)
			h.Latest.CollectedAt = t0.Add(-4 * 24 * time.Hour)
			return h
		}(), online: true, status: OK, invSt: InvStale},
		{name: "no inventory 10 days into collection: warning", online: true, collect: true, rule: RuleInventoryStale, level: Warning, invSt: InvNone},
		{name: "tasks off: no stale warning, says why", dev: func(d *model.Device) { d.TaskLevel = model.TaskLevelOff }, online: true, collect: true,
			status: OK, invSt: InvTasksOff},
		{name: "disabled: nothing", dev: func(d *model.Device) { d.Status = model.DeviceDisabled; d.LastSeenAt = t0.Add(-90 * 24 * time.Hour) }, status: OK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := eligible()
			if c.dev != nil {
				c.dev(d)
			}
			s := settings
			if c.set != nil {
				c.set(&s)
			}
			in := Input{Device: d, Health: c.health, Settings: s, Online: c.online, Now: t0}
			if c.collect {
				in.CollectSince = &since
			}
			r := Evaluate(in)
			if c.status != "" && r.Status != c.status {
				t.Errorf("status %s, want %s (%+v)", r.Status, c.status, r.Issues)
			}
			if c.invSt != "" && r.Inventory != c.invSt {
				t.Errorf("inventory %s, want %s", r.Inventory, c.invSt)
			}
			if c.invSt == InvTasksOff && r.InventoryWhy == "" {
				t.Error("tasks off without a reason")
			}
			if c.rule == "" {
				if c.status == OK && len(r.Issues) != 0 {
					t.Errorf("issues %+v", r.Issues)
				}
				return
			}
			var got *Issue
			for i := range r.Issues {
				if r.Issues[i].Rule == c.rule {
					got = &r.Issues[i]
				}
			}
			if got == nil {
				t.Fatalf("no %s issue in %+v", c.rule, r.Issues)
			}
			if got.Level != c.level || got.Reason == "" || got.Fix == "" || got.Title == "" {
				t.Errorf("issue %+v, want level %s with reason and fix", got, c.level)
			}
			if c.nofix && got.FixTask != nil {
				t.Errorf("fix task %+v, want none", got.FixTask)
			}
			if c.fix != "" && (got.FixTask == nil || got.FixTask.Task != c.fix) {
				t.Errorf("fix task %+v, want %s", got.FixTask, c.fix)
			}
			if r.Status != r.Issues[0].Level || Rank(r.Issues[0].Level) < Rank(got.Level) {
				t.Errorf("status %s not the worst issue", r.Status)
			}
		})
	}
}

const InventoryTaskName = "system.inventory"

func TestTitlesCarryNoDeviceText(t *testing.T) {
	// A device chooses its os_version (allow-listed, but free text): titles and
	// reasons, which reach the health digest email, carry only the parsed major.
	d := eligible()
	d.OS = "macos"
	inv := model.Inventory{CollectedAt: t0, OSVersion: "10.Call 555 now"}
	r := Evaluate(Input{Device: d, Health: &model.DeviceHealth{Latest: &inv}, Settings: model.DefaultSettings("", "", 22), Online: true, Now: t0})
	if len(r.Issues) != 1 || r.Issues[0].Title != "No security updates (macOS 10)" || strings.Contains(r.Issues[0].Reason, "Call") {
		t.Fatalf("%+v", r.Issues)
	}
}

func TestSleepFixIsPowerSetPrefilled(t *testing.T) {
	inv := model.Inventory{CollectedAt: t0, SleepACMinutes: ptr(10)}
	r := Evaluate(Input{Device: eligible(), Health: &model.DeviceHealth{Latest: &inv}, Settings: model.DefaultSettings("", "", 22), Online: true, Now: t0})
	f := r.Issues[0].FixTask
	if f.Task != "power.set" || f.Params["on"] != "ac" || f.Params["sleep_minutes"] != "0" || len(f.Params) != 2 || !f.Available {
		t.Fatalf("%+v", f)
	}
	if !strings.Contains(r.Issues[0].Reason, "drop its tunnel") {
		t.Fatal(r.Issues[0].Reason)
	}
	d := eligible()
	d.TaskLevel = model.TaskLevelOff
	r = Evaluate(Input{Device: d, Health: &model.DeviceHealth{Latest: &inv}, Settings: model.DefaultSettings("", "", 22), Online: true, Now: t0})
	if f := r.Issues[0].FixTask; f.Available || f.Why == "" {
		t.Fatalf("a device at level off cannot run the fix: %+v", f)
	}
}

func TestBriefCountsWarningsAndWorse(t *testing.T) {
	b := BriefOf(Report{Status: Critical, Issues: []Issue{{Level: Critical, Title: "a"}, {Level: Warning}, {Level: Info}}})
	if b.Status != Critical || b.Issues != 2 || b.Top != "a" {
		t.Fatalf("%+v", b)
	}
}

func TestCurrentClientFromTheEmbeddedScripts(t *testing.T) {
	if CurrentClient("macos") != CurrentClient("linux") || CurrentClient("windows") < 1 || CurrentClient("plan9") != 0 {
		t.Fatalf("sh %d, ps1 %d", CurrentClient("linux"), CurrentClient("windows"))
	}
	// The clients this server ships run every task in its catalog: a task's
	// MinClient can never be ahead of the embedded scripts.
	for _, def := range tasks.Catalog {
		for os, want := range def.MinClient {
			if got := CurrentClient(os); got < want {
				t.Errorf("%s needs %s client v%d; the server ships v%d", def.Name, os, want, got)
			}
		}
	}
}

func TestMacOSSupportMatchesTheUI(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "web", "ui", "lib", "format.js"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`MACOS_OLDEST_SUPPORTED = (\d+)`).FindSubmatch(b)
	if m == nil || string(m[1]) != strconv.Itoa(MacOSOldestSupported) {
		t.Fatalf("format.js says %s, health.MacOSOldestSupported is %d", m, MacOSOldestSupported)
	}
}
