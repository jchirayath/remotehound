package firewall

// @feature:firewall

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func pfx(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// The one-pass Aggregate drops nested and duplicate prefixes like the old
// quadratic one, in either input order.
func TestAggregateDropsNestedInOnePass(t *testing.T) {
	in := pfx("10.1.2.0/24", "10.0.0.0/8", "10.1.0.0/16", "192.0.2.7/32", "192.0.2.0/24", "192.0.2.0/24",
		"2001:db8:1::/48", "2001:db8::/32", "2001:db9::/48", "11.0.0.0/8")
	v4, v6 := Aggregate(in)
	if got := strings.Join(strs(v4), " "); got != "10.0.0.0/8 11.0.0.0/8 192.0.2.0/24" {
		t.Errorf("v4: %s", got)
	}
	if got := strings.Join(strs(v6), " "); got != "2001:db8::/32 2001:db9::/48" {
		t.Errorf("v6: %s", got)
	}
	slices.Reverse(in)
	r4, r6 := Aggregate(in)
	if !slices.Equal(r4, v4) || !slices.Equal(r6, v6) {
		t.Errorf("order changed the result: %v %v", r4, r6)
	}
}

func strs(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

// Country networks become the fewest ranges: touching ones merge, nested
// ones vanish, and a lone address stays an address.
func TestGeoRangesMerge(t *testing.T) {
	v4, v6 := GeoRanges(pfx("1.0.0.0/24", "1.0.1.0/24", "1.0.1.128/25", "1.0.3.0/24", "5.5.5.5/32",
		"2400::/32", "2400:1::/32", "2a00::/16"))
	if got := strings.Join(v4, " "); got != "1.0.0.0-1.0.1.255 1.0.3.0-1.0.3.255 5.5.5.5" {
		t.Errorf("v4: %s", got)
	}
	if got := strings.Join(v6, " "); got != "2400::-2400:1:ffff:ffff:ffff:ffff:ffff:ffff 2a00::-2a00:ffff:ffff:ffff:ffff:ffff:ffff:ffff" {
		t.Errorf("v6: %s", got)
	}
	// The top of the address space merges without wrapping around.
	if v4, _ := GeoRanges(pfx("255.255.255.0/24", "255.255.254.0/24")); len(v4) != 1 || v4[0] != "255.255.254.0-255.255.255.255" {
		t.Errorf("top: %v", v4)
	}
	if v4, v6 := GeoRanges(nil); len(v4) != 0 || len(v6) != 0 || v4 == nil {
		t.Errorf("empty: %#v %#v", v4, v6)
	}
}

// The helper accepts addresses and ranges only, sorted and disjoint, within
// the cap, and hashes exactly what RemoteHound hashed.
func TestCompileGeo(t *testing.T) {
	v4, v6 := GeoRanges(pfx("1.0.0.0/24", "1.0.1.0/24", "8.8.8.8/32", "2400::/32"))
	c, err := compileGeo(GeoSet{V4: v4, V6: v6})
	if err != nil {
		t.Fatal(err)
	}
	if c.hash != GeoHash(v4, v6) {
		t.Error("helper and RemoteHound hash the same set differently")
	}
	if !strings.Contains(c.script(), "flush set inet remotehound geo_v4\nadd element inet remotehound geo_v4 { 1.0.0.0-1.0.1.255, 8.8.8.8 }") {
		t.Errorf("script:\n%s", c.script())
	}
	bad := map[string]GeoSet{
		"overlap":       {V4: []string{"1.0.0.0-1.0.1.255", "1.0.1.0"}},
		"unsorted":      {V4: []string{"9.0.0.0", "1.0.0.0"}},
		"duplicate":     {V4: []string{"9.0.0.0", "9.0.0.0"}},
		"backwards":     {V4: []string{"1.0.1.0-1.0.0.0"}},
		"v6 in v4":      {V4: []string{"2400::"}},
		"v4 in v6":      {V6: []string{"1.2.3.4"}},
		"mapped":        {V6: []string{"::ffff:1.2.3.4"}},
		"mixed range":   {V4: []string{"1.0.0.0-2400::"}},
		"zone":          {V6: []string{"fe80::1%eth0"}},
		"prefix syntax": {V4: []string{"1.0.0.0/8"}},
		"script text":   {V4: []string{"1.2.3.4 }; flush table inet remotehound; {"}},
	}
	for name, g := range bad {
		if _, err := compileGeo(g); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	big := make([]string, MaxGeoElements+1)
	for i := range big {
		big[i] = netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String()
	}
	if _, err := compileGeo(GeoSet{V4: big}); err == nil {
		t.Error("more than MaxGeoElements accepted")
	}
	if _, err := compileGeo(GeoSet{V4: big[:MaxGeoElements]}); err != nil {
		t.Errorf("exactly MaxGeoElements refused: %v", err)
	}
}

func TestGeoBodySize(t *testing.T) {
	long := "2001:db8:1234:5678:9abc:def0:1234:5678-2001:db8:1234:5678:9abc:def0:1234:ffff"
	full := make([]string, MaxGeoElements)
	for i := range full {
		full[i] = long
	}
	if n := geoBodySize(nil, full); n <= geoBodyMax {
		t.Errorf("250000 long IPv6 ranges (%d bytes) fit the body limit: the size check is never reached", n)
	}
	// Ten countries of the real file: ~33k IPv4 and ~29k IPv6 ranges.
	if n := geoBodySize(full[:33000], full[:29000]); n > geoBodyMax {
		t.Errorf("a realistic list (%d bytes) is over the limit", n)
	}
}

func TestJoinRangesAndMappedPrefixes(t *testing.T) {
	a := netip.MustParseAddr
	got := joinRanges([]geoRange{{a("10.0.3.0"), a("10.0.3.9")}, {a("10.0.0.0"), a("10.0.2.255")}, {a("10.0.5.1"), a("10.0.5.1")}})
	if s := strings.Join(got, " "); s != "10.0.0.0-10.0.3.9 10.0.5.1" {
		t.Errorf("joinRanges: %s", s)
	}
	v4, v6 := GeoRanges([]netip.Prefix{netip.MustParsePrefix("::ffff:1.2.3.0/120"), netip.MustParsePrefix("2001:db8::/32")})
	if len(v4) != 0 || strings.Join(v6, " ") != "2001:db8::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff" {
		t.Errorf("IPv4-mapped prefixes must be left out: %v %v", v4, v6)
	}
	if _, err := compileGeo(GeoSet{V6: v6}); err != nil {
		t.Errorf("the helper refuses what GeoRanges built: %v", err)
	}
}

func testPolicy(mode string) *Policy {
	return &Policy{GeoMode: mode, KnockGeoMode: mode, RateMode: mode, Profiles: []string{"tunnel"},
		NewPerMinute: 120, ConnsPerSource: 64, KnockPerSecond: 10}
}

// Rule order (ADR-0014): break-glass, then bans, then the allowlist and
// knocks, then countries, then the limits, then the allowlist verdict. Only
// the profiles in the policy get country and rate rules.
func TestPolicyRuleOrder(t *testing.T) {
	sp := spec(ModeMonitor)
	sp.KnockBase, sp.KnockRange = 40000, 1024
	sp.Policy = testPolicy(RuleEnforce)
	s := sp.CreateScript(nil)
	order := []string{
		"ip saddr @always_v4 accept",
		"jump p_tunnel",
		"udp dport 40000-41023 jump knock",
		"chain p_tunnel {",
		"ip saddr @bn_tunnel_v4 counter drop",
		"ip saddr @st_tunnel_v4 accept",
		"ip saddr @kn_tunnel_v4 accept",
		"ip6 saddr @kn_tunnel_v6 accept",
		"ip saddr @geo_v4 update @gs_tunnel_v4 { ip saddr }\n",
		"ip saddr @geo_v4 counter drop comment \"gc_tunnel\"",
		"ip6 saddr @geo_v6 update @gs_tunnel_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: }\n",
		"ip6 saddr @geo_v6 counter drop comment \"gc_tunnel\"",
		"ct state new add @rn_tunnel_v4 { ip saddr limit rate over 120/minute burst 60 packets } counter drop comment \"rc_tunnel\"",
		"ct state new add @rn_tunnel_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 120/minute burst 60 packets } counter drop",
		"ct state new add @cn_tunnel_v4 { ip saddr ct count over 64 } counter drop comment \"cc_tunnel\"",
		"ct state new add @cn_tunnel_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: ct count over 64 } counter drop",
		"update @sn_tunnel_v4 { ip saddr }",
		"counter accept comment \"ct_tunnel\"",
		"chain p_admin_ssh {",
		"chain knock {",
		"ip saddr @geo_v4 counter drop comment \"kg\"",
		"add @kr_v4 { ip saddr limit rate over 10/second burst 30 packets } counter drop comment \"kr\"",
		"add @kr_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 10/second burst 30 packets } counter drop",
		"limit rate over 5000/second burst 5000 packets counter drop comment \"kt\"",
	}
	at := 0
	for _, want := range order {
		i := strings.Index(s[at:], want)
		if i < 0 {
			t.Fatalf("missing or out of order: %q\n%s", want, s)
		}
		at += i + len(want)
	}
	admin := s[strings.Index(s, "chain p_admin_ssh {"):strings.Index(s, "chain knock {")]
	if strings.Contains(admin, "@geo_") || strings.Contains(admin, "limit rate") || strings.Contains(s, "gs_admin_ssh") {
		t.Errorf("a profile outside the policy got country or rate rules:\n%s", admin)
	}

	// Monitor: the same rules, counting only.
	sp.Policy = testPolicy(RuleMonitor)
	if m := sp.CreateScript(nil); dropsOtherThanBans(m) || !strings.Contains(m, "ip saddr @geo_v4 counter comment \"gc_tunnel\"") {
		t.Errorf("monitor policy drops or does not count:\n%s", m)
	}
	// Off: no country or rate rules at all; the knock chain is empty.
	sp.Policy = testPolicy(RuleOff)
	if o := sp.CreateScript(nil); strings.Contains(o, "@geo_v4 ") || strings.Contains(o, "limit rate") || strings.Contains(o, "gs_tunnel") {
		t.Errorf("policy off still has rules:\n%s", o)
	}
	// Bypass on: countries apply to the profile, not to knocks.
	sp.Policy = testPolicy(RuleEnforce)
	sp.Policy.KnockGeoMode = RuleOff
	k := sp.CreateScript(nil)
	if strings.Contains(k[strings.Index(k, "chain knock {"):], "@geo_") {
		t.Errorf("knock bypass on, yet knocks meet the country sets:\n%s", k)
	}
}

// A restarted helper (no policy yet) keeps a live table built with any
// policy, if its static shape and rule count match; a policy changes the
// signature and so rebuilds the table.
func TestSignatureAdoptsAPolicyAfterRestart(t *testing.T) {
	built := spec(ModeEnforce)
	built.Policy = testPolicy(RuleEnforce)
	live := liveTable{comment: built.Signature(), rules: built.RuleCount()}
	if cur, _ := built.matches(live); !cur {
		t.Fatal("a table does not match its own spec")
	}
	restarted := spec(ModeEnforce)
	cur, adopted := restarted.matches(live)
	if !cur || adopted != built.Policy.Hash() {
		t.Fatalf("restart: current=%v adopted=%q", cur, adopted)
	}
	if cur, _ := restarted.matches(liveTable{comment: live.comment, rules: live.rules - 1}); cur {
		t.Error("a table missing a rule was adopted")
	}
	other := spec(ModeMonitor)
	if cur, _ := other.matches(live); cur {
		t.Error("a table of another mode was adopted")
	}
	changed := spec(ModeEnforce)
	changed.Policy = testPolicy(RuleMonitor)
	if cur, _ := changed.matches(live); cur {
		t.Error("a different policy matched")
	}
	if built.Policy.Hash() == changed.Policy.Hash() {
		t.Error("policies with different modes hash the same")
	}
	p := *built.Policy
	p.Generation = 99
	p.Profiles = []string{"tunnel"}
	if p.Hash() != built.Policy.Hash() {
		t.Error("the generation changed the policy's hash")
	}
}

func TestCheckPolicy(t *testing.T) {
	sp := spec(ModeEnforce)
	if err := sp.checkPolicy(*testPolicy(RuleEnforce)); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Policy){
		"mode":        func(p *Policy) { p.GeoMode = "drop" },
		"knock mode":  func(p *Policy) { p.KnockGeoMode = "" },
		"rate mode":   func(p *Policy) { p.RateMode = "on" },
		"profile":     func(p *Policy) { p.Profiles = []string{"mail"} },
		"twice":       func(p *Policy) { p.Profiles = []string{"tunnel", "tunnel"} },
		"new low":     func(p *Policy) { p.NewPerMinute = MinNewPerMinute - 1 },
		"new high":    func(p *Policy) { p.NewPerMinute = MaxNewPerMinute + 1 },
		"conns":       func(p *Policy) { p.ConnsPerSource = 0 },
		"knock rate":  func(p *Policy) { p.KnockPerSecond = MaxKnockPerSecond + 1 },
		"knock rate0": func(p *Policy) { p.KnockPerSecond = 0 },
	} {
		p := testPolicy(RuleEnforce)
		mut(p)
		if err := sp.checkPolicy(*p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
