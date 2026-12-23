package model

// @feature:settings

import "testing"

func TestFillDefaultsOnlyFillsZeroValues(t *testing.T) {
	d := DefaultSettings("https://rh.example.com", "rh.example.com", 2222)
	if d.FirewallAutoAllowEnrollment || d.FirewallAutoAllowDays != 30 || d.FirewallAutoAllowProfile != "tunnel" {
		t.Fatalf("defaults: %+v", d)
	}
	if d.FillDefaults() {
		t.Fatal("defaults reported a change")
	}
	old := Settings{FirewallAutoAllowDays: 7} // a state file from before the other fields
	if !old.FillDefaults() || old.FirewallAutoAllowDays != 7 || old.FirewallAutoAllowProfile != "tunnel" {
		t.Fatalf("filled: %+v", old)
	}
}

// Services added on the device (ADR-0020; Windows client 8, ADR-0021 5e):
// system-wide script installs on macOS, Linux and Windows only. Certificate
// sign-in stays macOS and Linux.
func TestExtraSupported(t *testing.T) {
	for _, c := range []struct {
		os, scope, transport string
		extra, login         bool
	}{
		{"linux", "system", TransportScript, true, true},
		{"macos", "system", TransportScript, true, true},
		{"windows", "system", TransportScript, true, false},
		{"windows", "user", TransportScript, false, false},
		{"linux", "user", TransportScript, false, false},
		{"windows", "", TransportScript, false, false},
		{"windows", "system", TransportManual, false, false},
		{"", "system", TransportScript, false, false},
		{"plan9", "system", TransportScript, false, false},
	} {
		d := &Device{OS: c.os, InstallScope: c.scope, Transport: c.transport}
		if d.ExtraSupported() != c.extra || d.LoginSupported() != c.login {
			t.Errorf("%+v: extra %v login %v", c, d.ExtraSupported(), d.LoginSupported())
		}
	}
}
