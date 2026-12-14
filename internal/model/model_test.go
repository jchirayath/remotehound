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
