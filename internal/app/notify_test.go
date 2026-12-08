package app

// @feature:firewall

import (
	"testing"

	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/model"
)

// The digest names whose knock missed, and whether it came from the address
// that knock last opened, so a device on flaky Wi-Fi is told apart from a
// stranger replaying a credential ID.
func TestKnockMissSourcesNameTheOwner(t *testing.T) {
	s := &model.State{
		Devices: map[string]*model.Device{"dev_a": {Name: "Ada laptop"}},
		KnockCreds: map[string]*model.KnockCredential{
			"kn_auto0000": {DeviceID: "dev_a", Auto: true, LastAddr: "198.51.100.7"},
			"kn_bob00000": {Label: "Bob phone"},
		},
	}
	got := knockMissSources(s, map[firewall.KnockSource]int64{
		{Src: "198.51.100.7", CredID: "kn_auto0000"}: 2,
		{Src: "203.0.113.9", CredID: "kn_auto0000"}:  1,
		{Src: "203.0.113.10", CredID: "kn_bob00000"}: 4,
		{Src: "203.0.113.11", CredID: "kn_gone0000"}: 3,
	})
	want := map[string]int64{
		"198.51.100.7 (Ada laptop, its last knock address)": 2,
		"203.0.113.9 (Ada laptop)":                          1,
		`203.0.113.10 ("Bob phone")`:                        4,
		"203.0.113.11 (kn_gone0000)":                        3,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%q = %d, want %d (all: %v)", k, got[k], v, got)
		}
	}
	if knockMissSources(s, nil) != nil {
		t.Fatal("no misses must give no table")
	}
}
