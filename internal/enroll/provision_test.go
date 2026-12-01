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
		t.Fatal("a code for a deleted group still enrols")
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
