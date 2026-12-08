package firewall

// @feature:firewall

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseProfiles(t *testing.T) {
	ps, err := ParseProfiles("tunnel=tcp/2222; admin-ssh=tcp/22,tcp/2200")
	if err != nil || len(ps) != 2 || ps[1].Name != "admin-ssh" || len(ps[1].Ports) != 2 || ps[1].Ports[1].Port != 2200 {
		t.Fatalf("got %+v, %v", ps, err)
	}
	for _, bad := range []string{
		"", "Tunnel=tcp/2222", "tunnel=tcp/0", "tunnel=sctp/22", "tunnel", "a_b=tcp/22",
		"mail=tcp/25",       // inbound mail cannot be protected
		"web=tcp/80",        // ACME renewal comes from unlisted addresses
		"a=tcp/22;a=tcp/23", // duplicate name
		"a=tcp/22;b=tcp/22", // port in two profiles
		"a=tcp/70000",
	} {
		if _, err := ParseProfiles(bad); err == nil {
			t.Errorf("ParseProfiles(%q) accepted", bad)
		}
	}
}

func TestParseEntryPrefix(t *testing.T) {
	ok := map[string]string{
		"203.0.113.7":        "203.0.113.7/32",
		"203.0.113.9/24":     "203.0.113.0/24",
		"10.0.0.0/16":        "10.0.0.0/16",
		"2001:db8::1":        "2001:db8::1/128",
		"2001:db8:aa::/48":   "2001:db8:aa::/48",
		"::ffff:203.0.113.7": "203.0.113.7/32",
	}
	for in, want := range ok {
		p, err := ParseEntryPrefix(in)
		if err != nil || p.String() != want {
			t.Errorf("ParseEntryPrefix(%q) = %v, %v; want %s", in, p, err, want)
		}
	}
	for _, bad := range []string{"0.0.0.0/0", "10.0.0.0/8", "203.0.113.0/15", "::/0", "2001:db8::/47", "127.0.0.1", "::1", "fe80::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "fe80::1%eth0", "host.example", "", "1.2.3.4/33"} {
		if _, err := ParseEntryPrefix(bad); err == nil {
			t.Errorf("ParseEntryPrefix(%q) accepted", bad)
		}
	}
}

func TestAggregateDropsContainedAndSplitsFamilies(t *testing.T) {
	in := []netip.Prefix{
		netip.MustParsePrefix("203.0.113.7/32"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("198.51.100.1/32"),
		netip.MustParsePrefix("2001:db8::1/128"),
		netip.MustParsePrefix("2001:db8::/48"),
	}
	v4, v6 := Aggregate(in)
	if len(v4) != 2 || v4[0].String() != "198.51.100.1/32" || v4[1].String() != "203.0.113.0/24" {
		t.Fatalf("v4 = %v", v4)
	}
	if len(v6) != 1 || v6[0].String() != "2001:db8::/48" {
		t.Fatalf("v6 = %v", v6)
	}
}

func spec(mode string) TableSpec {
	ps, _ := ParseProfiles("tunnel=tcp/2222;admin-ssh=tcp/22,udp/60001")
	aa, _ := ParseCIDRList("198.51.100.10, 2001:db8:1::/48")
	return TableSpec{Profiles: ps, AlwaysAllow: aa, Mode: mode}
}

func TestCreateScriptShape(t *testing.T) {
	s := spec(ModeEnforce).CreateScript(nil)
	for _, want := range []string{
		"add table inet remotehound\ndelete table inet remotehound\ntable inet remotehound {",
		"priority -150; policy accept;",
		"ct state established,related accept",
		"set always_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 198.51.100.10 } }",
		"set always_v6 { type ipv6_addr; flags interval; auto-merge; elements = { 2001:db8:1::/48 } }",
		"fib daddr type local tcp dport { 2222 } jump p_tunnel",
		"fib daddr type local tcp dport { 22 } jump p_admin_ssh",
		"fib daddr type local udp dport { 60001 } jump p_admin_ssh",
		"set kn_admin_ssh_v4 { type ipv4_addr; flags timeout; }",
		"update @sn_tunnel_v4 { ip saddr }",
		"counter drop comment \"ct_tunnel\"",
		"comment \"rh-firewall:",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("create script lacks %q\n%s", want, s)
		}
	}
	// Monitor mode counts and accepts; the only drops are bans (an explicit
	// decision, applied in both modes).
	if m := spec(ModeMonitor).CreateScript(nil); !strings.Contains(m, "counter accept comment \"ct_tunnel\"") || dropsOtherThanBans(m) {
		t.Errorf("monitor mode must count and accept, never drop (except bans):\n%s", m)
	}
	for _, want := range []string{
		"set bn_tunnel_v4 { type ipv4_addr; flags timeout; }",
		"chain p_tunnel {\n\t\tip saddr @bn_tunnel_v4 counter drop comment \"bc_tunnel\"\n\t\tip6 saddr @bn_tunnel_v6 counter drop comment \"bc_tunnel\"\n\t\tip saddr @st_tunnel_v4 accept",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("bans must come first in the profile chain: lacks %q", want)
		}
	}
	// The break-glass list is accepted in prerouting before any profile chain (and so before any ban).
	if strings.Index(s, "ip saddr @always_v4 accept") > strings.Index(s, "jump p_tunnel") {
		t.Error("break-glass must be accepted before the profile chains")
	}
	if spec(ModeMonitor).Signature() == spec(ModeEnforce).Signature() {
		t.Error("mode must change the signature (a mode switch recreates the table)")
	}
}

func TestCompileAndApplyScript(t *testing.T) {
	sp := spec(ModeEnforce)
	now := time.Unix(1_800_000_000, 0)
	c, err := sp.Compile(DesiredState{Profiles: map[string]ProfileState{
		"tunnel": {
			Static: []string{"203.0.113.7", "203.0.113.0/24", "2001:db8::/48"},
			Temp: []TempEntry{
				{Addr: "198.51.100.5", ExpiresAt: now.Add(time.Hour)},
				{Addr: "198.51.100.6", ExpiresAt: now.Add(-time.Minute)}, // expired: dropped
			},
		},
	}}, now)
	if err != nil {
		t.Fatal(err)
	}
	s := sp.ApplyScript(c)
	for _, want := range []string{
		"flush set inet remotehound st_tunnel_v4\nadd element inet remotehound st_tunnel_v4 { 203.0.113.0/24 }",
		"add element inet remotehound st_tunnel_v6 { 2001:db8::/48 }",
		"add element inet remotehound kn_tunnel_v4 { 198.51.100.5 timeout 3600s }",
		"flush set inet remotehound st_admin_ssh_v4", // unlisted profiles are emptied
	} {
		if !strings.Contains(s, want) {
			t.Errorf("apply script lacks %q\n%s", want, s)
		}
	}
	if strings.Contains(s, "198.51.100.6") {
		t.Error("expired temporary entry was applied")
	}
}

func TestCompileRefuses(t *testing.T) {
	sp := spec(ModeEnforce)
	now := time.Now()
	cases := map[string]DesiredState{
		"unknown profile": {Profiles: map[string]ProfileState{"mail": {Static: []string{"203.0.113.7"}}}},
		"too broad":       {Profiles: map[string]ProfileState{"tunnel": {Static: []string{"0.0.0.0/0"}}}},
		"temp range":      {Profiles: map[string]ProfileState{"tunnel": {Temp: []TempEntry{{Addr: "203.0.113.0/24", ExpiresAt: now.Add(time.Hour)}}}}},
		"temp too long":   {Profiles: map[string]ProfileState{"tunnel": {Temp: []TempEntry{{Addr: "203.0.113.7", ExpiresAt: now.Add(48 * time.Hour)}}}}},
	}
	for name, d := range cases {
		if _, err := sp.Compile(d, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	big := make([]string, MaxSetElements+1)
	for i := range big {
		big[i] = "203.0.113.7"
	}
	if _, err := sp.Compile(DesiredState{Profiles: map[string]ProfileState{"tunnel": {Static: big}}}, now); err == nil {
		t.Error("oversized set accepted")
	}
}

// Profile names must never produce another object's name: "always" would have
// shadowed the break-glass set, "x" + "x-knock" would have clashed (security
// review 2026-11-29).
func TestProfileNamesCannotCollide(t *testing.T) {
	ps, err := ParseProfiles("always=tcp/22;x=tcp/2222;x-knock=tcp/2223")
	if err != nil {
		t.Fatal(err)
	}
	s := TableSpec{Profiles: ps, Mode: ModeEnforce}.CreateScript(nil)
	seen := map[string]bool{}
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, "\t\t") && (f[0] == "set" || f[0] == "chain") {
			if seen[f[1]] {
				t.Fatalf("object %s declared twice:\n%s", f[1], s)
			}
			seen[f[1]] = true
		}
	}
	if !seen["always_v4"] || !seen["st_always_v4"] {
		t.Fatalf("break-glass and profile sets must be distinct:\n%s", s)
	}
}

func TestParseCIDRListRefusesEveryoneAndUnmaps(t *testing.T) {
	if _, err := ParseCIDRList("0.0.0.0/0"); err == nil {
		t.Error("0.0.0.0/0 accepted as always-allow")
	}
	ps, err := ParseCIDRList("::ffff:198.51.100.10")
	if err != nil || len(ps) != 1 || ps[0].String() != "198.51.100.10/32" {
		t.Fatalf("mapped address: %v %v", ps, err)
	}
}
