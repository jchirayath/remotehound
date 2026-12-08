package firewall

// Bans in the helper: compile-time validation and the generated nft batch.
//
// @feature:firewall

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// dropsOtherThanBans reports whether a script drops anything but banned sources.
func dropsOtherThanBans(script string) bool {
	for _, l := range strings.Split(script, "\n") {
		if (strings.HasSuffix(l, " drop") || strings.Contains(l, " drop comment ")) && !strings.Contains(l, "@bn_") {
			return true
		}
	}
	return false
}

func TestCompileBans(t *testing.T) {
	sp := spec(ModeEnforce) // break-glass: 198.51.100.10, 2001:db8:1::/48
	now := time.Unix(1_800_000_000, 0)
	c, err := sp.Compile(DesiredState{Profiles: map[string]ProfileState{"tunnel": {Bans: []TempEntry{
		{Addr: "203.0.113.66", ExpiresAt: now.Add(time.Hour)},
		{Addr: "::ffff:203.0.113.67", ExpiresAt: now.Add(2 * time.Hour)},
		{Addr: "2001:db8:9::1", ExpiresAt: now.Add(time.Hour)},
		{Addr: "203.0.113.66", ExpiresAt: now.Add(time.Hour)},    // duplicate: once
		{Addr: "203.0.113.68", ExpiresAt: now.Add(-time.Minute)}, // expired: left out
		{Addr: "198.51.100.10", ExpiresAt: now.Add(time.Hour)},   // break-glass: never banned
		{Addr: "2001:db8:1::5", ExpiresAt: now.Add(time.Hour)},   // inside the break-glass /48
	}}}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if c.skipped != 2 {
		t.Fatalf("skipped = %d, want 2 (break-glass)", c.skipped)
	}
	script := sp.ApplyScript(c)
	for _, want := range []string{
		"flush set inet remotehound bn_tunnel_v4\nadd element inet remotehound bn_tunnel_v4 { 203.0.113.66 timeout 3600s, 203.0.113.67 timeout 7200s }",
		"add element inet remotehound bn_tunnel_v6 { 2001:db8:9::1 timeout 3600s }",
		"flush set inet remotehound bn_admin_ssh_v4",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("apply script lacks %q\n%s", want, script)
		}
	}
	if strings.Contains(script, "198.51.100.10") || strings.Contains(script, "2001:db8:1::5") || strings.Contains(script, "203.0.113.68") {
		t.Errorf("break-glass or expired address banned:\n%s", script)
	}

	// Refused outright: not an address, a range, never-a-client addresses, too long.
	for _, bad := range []TempEntry{
		{Addr: "203.0.113.0/24", ExpiresAt: now.Add(time.Hour)},
		{Addr: "nope", ExpiresAt: now.Add(time.Hour)},
		{Addr: "127.0.0.1", ExpiresAt: now.Add(time.Hour)},
		{Addr: "fe80::1", ExpiresAt: now.Add(time.Hour)},
		{Addr: "0.0.0.0", ExpiresAt: now.Add(time.Hour)},
		{Addr: "224.0.0.1", ExpiresAt: now.Add(time.Hour)},
		{Addr: "203.0.113.70", ExpiresAt: now.Add(MaxBanTTL + time.Hour)},
	} {
		if _, err := sp.Compile(DesiredState{Profiles: map[string]ProfileState{"tunnel": {Bans: []TempEntry{bad}}}}, now); err == nil {
			t.Errorf("ban %+v accepted", bad)
		}
	}
	many := make([]TempEntry, MaxSetElements+1)
	if _, err := sp.Compile(DesiredState{Profiles: map[string]ProfileState{"tunnel": {Bans: many}}}, now); err == nil {
		t.Error("more than MaxSetElements bans accepted")
	}
}

func TestBansSurviveARebuild(t *testing.T) {
	if cs := spec(ModeEnforce).carrySets(); !slices.Contains(cs, "bn_tunnel_v4") || !slices.Contains(cs, "bn_admin_ssh_v6") {
		t.Fatal("ban sets are not carried into a rebuilt table")
	}
}
