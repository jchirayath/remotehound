package enroll

// @feature:provisioning

import (
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/model"
)

func TestProvisionCommandsShapeAndFailClosed(t *testing.T) {
	code := ids.ProvisionCode()
	with, un := ProvisionCommands("https://rh.example.com/", code, "linux", model.TaskLevelCatalog, false)
	if with != "curl -fsSL https://rh.example.com/e/"+code+" | sudo sh -s -- --tasks=catalog" {
		t.Errorf("linux with code: %q", with)
	}
	if un != `printf 'X-RemoteHound-Code: %s\n' "$RH_PROVISION_CODE" | curl -fsSL -H @- https://rh.example.com/e | sh -s -- --tasks=catalog` {
		t.Errorf("linux unattended: %q", un)
	}
	with, un = ProvisionCommands("https://rh.example.com", code, "windows", model.TaskLevelOff, false)
	if with != "irm https://rh.example.com/e/"+code+" | iex" {
		t.Errorf("windows with code: %q", with)
	}
	if un != "irm -Headers @{ 'X-RemoteHound-Code' = $env:RH_PROVISION_CODE } https://rh.example.com/e | iex" {
		t.Errorf("windows unattended: %q", un)
	}
	_, un = ProvisionCommands("https://rh.example.com", "", "windows", model.TaskLevelCatalog, false)
	if !strings.HasPrefix(un, "$env:RH_TASKS = 'catalog'; irm -Headers") {
		t.Errorf("windows unattended with tasks: %q", un)
	}
	_, un = ProvisionCommands("https://rh.example.com", "", "macos", model.TaskLevelOff, false)
	if !strings.HasSuffix(un, "/e | sh") {
		t.Errorf("macos unattended without tasks: %q", un)
	}
	// The unattended command never carries a code; a bad code gives no command.
	for _, os := range []string{"linux", "macos", "windows"} {
		w, u := ProvisionCommands("https://rh.example.com", code, os, model.TaskLevelOff, false)
		if strings.Contains(u, code) || u == "" || !strings.Contains(w, code) {
			t.Errorf("%s: with=%q unattended=%q", os, w, u)
		}
		if w, _ := ProvisionCommands("https://rh.example.com", "k7q2mx", os, "", false); w != "" {
			t.Errorf("%s: a one-time code made a provisioning command: %q", os, w)
		}
	}
	// A public URL failing the allow-list, or an unknown OS, gives nothing.
	for _, c := range []struct{ url, os string }{{"https://rh.example.com/'x'", "linux"}, {"http://rh.example.com", "linux"},
		{"https://rh.example.com/$(id)", "windows"}, {"https://rh.example.com", ""}, {"https://rh.example.com", "unknown"}} {
		if w, u := ProvisionCommands(c.url, code, c.os, "", false); w != "" || u != "" {
			t.Errorf("%+v: %q / %q", c, w, u)
		}
	}
}

func TestProvisioningCodeStateAndClaim(t *testing.T) {
	now := time.Now().UTC()
	x := model.NewState()
	x.Groups["grp_a"] = &model.Group{Meta: model.Meta{ID: "grp_a"}}
	p := &model.ProvisioningCode{GroupID: "grp_a", OS: "linux", MaxUses: 2, Uses: 1, ExpiresAt: now.Add(time.Hour)}
	if p.State(now) != model.ProvisionOpen {
		t.Fatalf("state %q", p.State(now))
	}
	if wrong, err := claimProvision(x, p, "linux", "web-1", now); wrong || err != nil {
		t.Fatalf("claim: %v %v", wrong, err)
	}
	if wrong, err := claimProvision(x, p, "windows", "web-1", now); !wrong || apierr.As(err).Code != apierr.CodeEnrollWrongOS {
		t.Fatalf("wrong OS: %v %v", wrong, err)
	}
	p.Uses = 2
	if p.State(now) != model.ProvisionUsedUp {
		t.Fatalf("state %q", p.State(now))
	}
	if _, err := claimProvision(x, p, "linux", "web-1", now); apierr.As(err).Code != apierr.CodeEnrollUsed || apierr.As(err).Status != 410 {
		t.Fatalf("used up: %v", err)
	}
	p.Uses, p.ExpiresAt = 0, now.Add(-time.Second)
	if p.State(now) != model.ProvisionExpired {
		t.Fatalf("state %q", p.State(now))
	}
	if _, err := claimProvision(x, p, "linux", "web-1", now); apierr.As(err).Code != apierr.CodeEnrollExpired {
		t.Fatalf("expired: %v", err)
	}
	// Its group deleted since: refused, never enrolled into a ghost group.
	p.ExpiresAt, p.GroupID = now.Add(time.Hour), "grp_gone"
	if _, err := claimProvision(x, p, "linux", "web-1", now); err == nil {
		t.Fatal("a code for a deleted group still enrolls")
	}
}

func TestReplaceOlderOnlyTouchesOfflineProvisionedSameMachine(t *testing.T) {
	x := model.NewState()
	x.ProvisioningCodes["prv_1"] = &model.ProvisioningCode{Meta: model.Meta{ID: "prv_1"}}
	x.ProvisioningCodes["prv_3"] = &model.ProvisioningCode{Meta: model.Meta{ID: "prv_3"}} // another live code
	dev := func(id, group, os, host, prov, status string) *model.Device {
		d := &model.Device{Meta: model.Meta{ID: id}, GroupID: group, OS: os, Hostname: host, ProvisioningCodeID: prov, Status: status}
		x.Devices[id] = d
		return d
	}
	nw := dev("dev_new", "grp_a", "windows", "avd-0", "prv_1", model.DeviceActive)
	dev("dev_old", "grp_a", "windows", "AVD-0.local", "prv_1", model.DeviceActive)    // replaced (case and .local ignored)
	dev("dev_oldcode", "grp_a", "windows", "avd-0", "prv_2", model.DeviceActive)      // replaced: its code (prv_2) was revoked — a rotation
	dev("dev_livecode", "grp_a", "windows", "avd-0", "prv_3", model.DeviceActive)     // another live code enrolled it: kept
	dev("dev_online", "grp_a", "windows", "avd-0", "prv_1", model.DeviceActive)       // online: kept
	dev("dev_human", "grp_a", "windows", "avd-0", "", model.DeviceActive)             // a person enrolled it: kept
	dev("dev_disabled", "grp_a", "windows", "avd-0", "prv_1", model.DeviceDisabled)   // an admin disabled it: kept
	dev("dev_othergroup", "grp_b", "windows", "avd-0", "prv_1", model.DeviceActive)   // another group: kept
	dev("dev_otheros", "grp_a", "linux", "avd-0", "prv_1", model.DeviceActive)        // another OS: kept
	dev("dev_otherhost", "grp_a", "windows", "avd-1", "prv_1", model.DeviceActive)    // another machine: kept
	dev("dev_placeholder", "grp_a", "windows", "device", "prv_1", model.DeviceActive) // placeholder names never match
	got := replaceOlder(x, nw, func(id string) bool { return id == "dev_online" })
	if len(got) != 2 || got[0].ID != "dev_old" || got[1].ID != "dev_oldcode" {
		t.Fatalf("replaced %+v", got)
	}
	for _, id := range []string{"dev_old", "dev_oldcode"} {
		if x.Devices[id] != nil {
			t.Errorf("%s still exists", id)
		}
	}
	for _, id := range []string{"dev_new", "dev_online", "dev_human", "dev_disabled", "dev_othergroup", "dev_otheros", "dev_otherhost", "dev_livecode", "dev_placeholder"} {
		if x.Devices[id] == nil {
			t.Errorf("%s was removed", id)
		}
	}
	// A new device with a placeholder hostname replaces nothing.
	ph := dev("dev_ph2", "grp_a", "windows", "device", "prv_1", model.DeviceActive)
	if got := replaceOlder(x, ph, func(string) bool { return false }); len(got) != 0 {
		t.Fatalf("placeholder replaced %+v", got)
	}
}

// Keep newest N (ADR-0011 addendum): the pool is this code's own active
// devices in its group and OS, ranked by enrollment time with the new device
// first; beyond N only offline ones not active in the last PoolRecentGuard go.
func TestTrimPoolKeepsTheNewestAndOnlyDeletesOldOfflineMembers(t *testing.T) {
	now := time.Now().UTC()
	x := model.NewState()
	p := &model.ProvisioningCode{Meta: model.Meta{ID: "prv_pool"}, GroupID: "grp_a", OS: "windows", KeepNewest: 3}
	x.ProvisioningCodes[p.ID] = p
	x.ProvisioningCodes["prv_live"] = &model.ProvisioningCode{Meta: model.Meta{ID: "prv_live"}}
	ago := func(h int) time.Time { return now.Add(-time.Duration(h) * time.Hour) }
	dev := func(id, group, os, prov, status string, created, seen time.Time) *model.Device {
		d := &model.Device{Meta: model.Meta{ID: id, CreatedAt: created}, GroupID: group, OS: os, Hostname: "avdh" + id[4:],
			ProvisioningCodeID: prov, Status: status, LastSeenAt: seen}
		x.Devices[id] = d
		return d
	}
	nw := dev("dev_new", "grp_a", "windows", "prv_pool", model.DeviceActive, now, time.Time{})
	dev("dev_p1", "grp_a", "windows", "prv_pool", model.DeviceActive, ago(1), ago(1))                      // 2nd newest: kept
	dev("dev_p2", "grp_a", "windows", "prv_pool", model.DeviceActive, ago(2), ago(2))                      // 3rd newest: kept
	dev("dev_p3", "grp_a", "windows", "prv_pool", model.DeviceActive, ago(3), ago(3))                      // beyond N, offline: deleted
	dev("dev_p4", "grp_a", "windows", "prv_pool", model.DeviceActive, ago(4), time.Time{})                 // beyond N, never connected: deleted
	dev("dev_on", "grp_a", "windows", "prv_pool", model.DeviceActive, ago(5), ago(5))                      // beyond N, online: kept
	dev("dev_recent", "grp_a", "windows", "prv_pool", model.DeviceActive, ago(6), now.Add(-5*time.Minute)) // seen 5 min ago: kept
	dev("dev_dis", "grp_a", "windows", "prv_pool", model.DeviceDisabled, ago(7), ago(7))                   // disabled: outside the pool
	dev("dev_live", "grp_a", "windows", "prv_live", model.DeviceActive, ago(8), ago(8))                    // another live code: kept
	dev("dev_revoked", "grp_a", "windows", "prv_gone", model.DeviceActive, ago(8), ago(8))                 // a revoked code: kept (not extended)
	dev("dev_human", "grp_a", "windows", "", model.DeviceActive, ago(8), ago(8))                           // a person enrolled it: kept
	dev("dev_grp", "grp_b", "windows", "prv_pool", model.DeviceActive, ago(8), ago(8))                     // moved to another group: kept
	dev("dev_os", "grp_a", "linux", "prv_pool", model.DeviceActive, ago(8), ago(8))                        // another OS: kept
	got := trimPool(x, p, nw, func(id string) bool { return id == "dev_on" }, poolActive, now)
	if len(got) != 2 || got[0].ID != "dev_p3" || got[1].ID != "dev_p4" {
		t.Fatalf("trimmed %+v", got)
	}
	for _, id := range []string{"dev_p3", "dev_p4"} {
		if x.Devices[id] != nil {
			t.Errorf("%s still exists", id)
		}
	}
	for _, id := range []string{"dev_new", "dev_p1", "dev_p2", "dev_on", "dev_recent", "dev_dis", "dev_live", "dev_revoked", "dev_human", "dev_grp", "dev_os"} {
		if x.Devices[id] == nil {
			t.Errorf("%s was removed", id)
		}
	}
	// Off, or a pool not yet over N: nothing.
	p.KeepNewest = 0
	if got := trimPool(x, p, nw, func(string) bool { return false }, poolActive, now); got != nil {
		t.Fatalf("off trimmed %+v", got)
	}
	p.KeepNewest = 100
	if got := trimPool(x, p, nw, func(string) bool { return false }, poolActive, now); got != nil {
		t.Fatalf("under N trimmed %+v", got)
	}
	// Presence unknown (every device counts as online): nothing.
	p.KeepNewest = 1
	if got := trimPool(x, p, nw, func(string) bool { return true }, poolActive, now); got != nil {
		t.Fatalf("presence unknown trimmed %+v", got)
	}
	// N = 1 keeps only the new device; the online and recent ones survive anyway.
	got = trimPool(x, p, nw, func(id string) bool { return id == "dev_on" }, poolActive, now)
	if len(got) != 2 || got[0].ID != "dev_p1" || got[1].ID != "dev_p2" || x.Devices["dev_on"] == nil || x.Devices["dev_recent"] == nil || x.Devices["dev_new"] == nil {
		t.Fatalf("N=1 trimmed %+v", got)
	}
}

// A burst of fresh enrollments (a leaked code) cannot push out a member that
// was enrolled or connected within PoolRecentGuard; one older than that goes.
func TestTrimPoolRecentGuard(t *testing.T) {
	now := time.Now().UTC()
	x := model.NewState()
	p := &model.ProvisioningCode{Meta: model.Meta{ID: "prv_pool"}, OS: "linux", KeepNewest: 2}
	x.ProvisioningCodes[p.ID] = p
	add := func(id string, created, seen time.Time) *model.Device {
		d := &model.Device{Meta: model.Meta{ID: id, CreatedAt: created}, OS: "linux", ProvisioningCodeID: p.ID, Status: model.DeviceActive, LastSeenAt: seen}
		x.Devices[id] = d
		return d
	}
	add("dev_real_fresh", now.Add(-10*time.Minute), time.Time{})             // enrolled 10 min ago, not connected yet
	add("dev_real_reboot", now.Add(-48*time.Hour), now.Add(-14*time.Minute)) // went offline 14 min ago
	add("dev_real_edge", now.Add(-48*time.Hour), now.Add(-PoolRecentGuard))  // exactly at the guard: trimmed
	add("dev_fake1", now.Add(-2*time.Second), time.Time{})
	add("dev_fake2", now.Add(-time.Second), time.Time{})
	nw := add("dev_fake3", now, time.Time{})
	got := trimPool(x, p, nw, func(string) bool { return false }, poolActive, now)
	// Pool newest first: fake3, fake2 | fake1, real_fresh, real_reboot, real_edge.
	if len(got) != 1 || got[0].ID != "dev_real_edge" {
		t.Fatalf("trimmed %+v", got)
	}
}

// After a server start, presence is unknown and clients reconnect with up to
// ~7.5 minutes of backoff: for PoolRecentGuard every device counts as
// recently active, so a leaked code cannot trim running hosts that have not
// reconnected yet. An unknown start trims nothing.
func TestPoolActiveCoversTheWindowAfterAStart(t *testing.T) {
	now := time.Now().UTC()
	mk := func() (*model.State, *model.ProvisioningCode, *model.Device) {
		x := model.NewState()
		p := &model.ProvisioningCode{Meta: model.Meta{ID: "prv_pool"}, OS: "linux", KeepNewest: 1}
		x.ProvisioningCodes[p.ID] = p
		// Up for days before a crash: LastSeenAt is its last login, 2 days ago.
		x.Devices["dev_up"] = &model.Device{Meta: model.Meta{ID: "dev_up", CreatedAt: now.Add(-72 * time.Hour)}, OS: "linux",
			ProvisioningCodeID: p.ID, Status: model.DeviceActive, LastSeenAt: now.Add(-48 * time.Hour)}
		nw := &model.Device{Meta: model.Meta{ID: "dev_new", CreatedAt: now}, OS: "linux", ProvisioningCodeID: p.ID, Status: model.DeviceActive}
		x.Devices[nw.ID] = nw
		return x, p, nw
	}
	off := func(string) bool { return false }
	for _, c := range []struct {
		name    string
		started time.Time
		trimmed bool
	}{
		{"started a minute ago", now.Add(-time.Minute), false},
		{"started just under the guard ago", now.Add(-PoolRecentGuard + time.Second), false},
		{"unknown start", time.Time{}, false},
		{"started 30 minutes ago", now.Add(-30 * time.Minute), true},
	} {
		x, p, nw := mk()
		s := &Service{StartedAt: c.started}
		got := trimPool(x, p, nw, off, s.poolActive(now), now)
		if (len(got) == 1) != c.trimmed {
			t.Errorf("%s: trimmed %+v", c.name, got)
		}
	}
}

// Both options on: hostname replace runs first, then the pool trim counts
// what is left (the replaced entry no longer takes a place).
func TestReplaceThenTrim(t *testing.T) {
	now := time.Now().UTC()
	x := model.NewState()
	p := &model.ProvisioningCode{Meta: model.Meta{ID: "prv_pool"}, GroupID: "grp_a", OS: "linux", Replace: true, KeepNewest: 2}
	x.ProvisioningCodes[p.ID] = p
	add := func(id, host string, h int) *model.Device {
		at := now.Add(-time.Duration(h) * time.Hour)
		d := &model.Device{Meta: model.Meta{ID: id, CreatedAt: at}, GroupID: "grp_a", OS: "linux",
			Hostname: host, ProvisioningCodeID: p.ID, Status: model.DeviceActive, LastSeenAt: at}
		x.Devices[id] = d
		return d
	}
	add("dev_same", "web-1", 1) // the same machine: replaced
	add("dev_b", "web-2", 2)    // 2nd place once dev_same is gone: kept
	add("dev_c", "web-3", 3)    // beyond N: trimmed
	nw := add("dev_new", "web-1", 0)
	off := func(string) bool { return false }
	gone := replaceOlder(x, nw, off)
	trimmed := trimPool(x, p, nw, off, poolActive, now)
	if len(gone) != 1 || gone[0].ID != "dev_same" || len(trimmed) != 1 || trimmed[0].ID != "dev_c" || x.Devices["dev_b"] == nil {
		t.Fatalf("replaced %+v, trimmed %+v", gone, trimmed)
	}
}
