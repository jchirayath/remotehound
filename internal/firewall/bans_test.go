package firewall

// Automatic bans: signal counting, thresholds, the spoofed-knock rule and
// exemptions.
//
// @feature:firewall

import (
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

func banSvc(now *time.Time) *Service { return &Service{Now: func() time.Time { return *now }} }

var defaultPolicy = BanPolicy{TunnelFailures: 10, WrongCodes: 10, Minutes: 60, RepeatMinutes: 1440}

func TestTunnelAndCodeThresholds(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := banSvc(&now)
	for i := 0; i < 9; i++ {
		s.Signal(SignalTunnelAuth, "203.0.113.9")
		s.Signal(SignalWrongCode, "203.0.113.10")
	}
	if c := s.candidates(defaultPolicy, now); len(c) != 0 {
		t.Fatalf("banned below the threshold: %+v", c)
	}
	s.Signal(SignalTunnelAuth, "203.0.113.9")
	s.Signal(SignalWrongCode, "::ffff:203.0.113.10")
	c := s.candidates(defaultPolicy, now)
	if len(c) != 2 || c[0].reason != model.BanTunnelAuth || c[1].reason != model.BanWrongCodes || c[1].addr.String() != "203.0.113.10" {
		t.Fatalf("candidates: %+v", c)
	}
	if c := s.candidates(defaultPolicy, now); len(c) != 0 {
		t.Fatalf("counters not reset after a ban decision: %+v", c)
	}
	// Failures spread over more than the window never add up.
	for i := 0; i < 15; i++ {
		s.Signal(SignalTunnelAuth, "203.0.113.11")
		now = now.Add(time.Minute)
	}
	if c := s.candidates(defaultPolicy, now); len(c) != 0 {
		t.Fatalf("slow failures banned: %+v", c)
	}
	// Loopback and other never-a-client addresses are not even counted.
	for i := 0; i < 20; i++ {
		s.Signal(SignalTunnelAuth, "127.0.0.1")
		s.Signal(SignalTunnelAuth, "fe80::1")
	}
	if c := s.candidates(defaultPolicy, now); len(c) != 0 {
		t.Fatalf("loopback / link-local became candidates: %+v", c)
	}
}

// A knock flood can carry any source address (UDP), so knock signals alone
// never ban: they only lower the bar for an address that also fails over TCP.
func TestSpoofedKnocksAloneNeverBan(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := banSvc(&now)
	victim := "198.51.100.77"
	for i := 0; i < 1000; i++ {
		s.Signal(SignalKnock, victim)
	}
	if c := s.candidates(defaultPolicy, now); len(c) != 0 {
		t.Fatalf("knock signals alone banned %+v", c)
	}
	// The same address also fails twice over TCP: still not enough.
	s.Signal(SignalTunnelAuth, victim)
	s.Signal(SignalWrongCode, victim)
	if c := s.candidates(defaultPolicy, now); len(c) != 0 {
		t.Fatalf("banned with %d TCP failures: %+v", 2, c)
	}
	// A third TCP-verified failure: banned for knock + TCP.
	s.Signal(SignalTunnelAuth, victim)
	c := s.candidates(defaultPolicy, now)
	if len(c) != 1 || c[0].reason != model.BanKnockTCP {
		t.Fatalf("candidates: %+v", c)
	}
	// With knock signals ignored, the same pattern bans nobody.
	p := defaultPolicy
	p.IgnoreKnocks = true
	s.Signal(SignalKnock, victim)
	for i := 0; i < 3; i++ {
		s.Signal(SignalTunnelAuth, victim)
	}
	if c := s.candidates(p, now); len(c) != 0 {
		t.Fatalf("knock signals counted while ignored: %+v", c)
	}
	// A knock flag expires with the window.
	s2 := banSvc(&now)
	s2.Signal(SignalKnock, victim)
	now = now.Add(BanWindow + time.Second)
	for i := 0; i < 3; i++ {
		s2.Signal(SignalTunnelAuth, victim)
	}
	if c := s2.candidates(defaultPolicy, now); len(c) != 0 {
		t.Fatalf("an old knock flag still counted: %+v", c)
	}
}

func TestSignalTableIsBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := banSvc(&now)
	for i := 0; i < maxBanSources+100; i++ {
		s.Signal(SignalTunnelAuth, netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String())
	}
	if n := len(s.bans.src); n > maxBanSources {
		t.Fatalf("%d sources tracked, want at most %d", n, maxBanSources)
	}
}

// A flood of forged knock sources (more than the table holds) must not evict
// or reset a source with real, TCP-verified failures.
func TestSpoofedKnockFloodCannotEvictRealFailures(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := banSvc(&now)
	attacker := "203.0.113.200"
	for i := 0; i < 9; i++ {
		s.Signal(SignalTunnelAuth, attacker)
	}
	for i := 0; i < 2*maxBanSources; i++ {
		s.Signal(SignalKnock, netip.AddrFrom4([4]byte{198, byte(i >> 16), byte(i >> 8), byte(i)}).String())
	}
	if n := len(s.bans.knock); n > maxBanSources {
		t.Fatalf("%d knock flags tracked, want at most %d", n, maxBanSources)
	}
	if b := s.bans.src[netip.MustParseAddr(attacker)]; b == nil || b.tunnel != 9 {
		t.Fatalf("the real source's failures were evicted or reset: %+v", b)
	}
	if len(s.bans.src) != 1 {
		t.Fatalf("knock-only sources entered the failure table: %d entries", len(s.bans.src))
	}
	s.Signal(SignalTunnelAuth, attacker)
	c := s.candidates(defaultPolicy, now)
	if len(c) != 1 || c[0].addr.String() != attacker || c[0].reason != model.BanTunnelAuth {
		t.Fatalf("the real source was not banned at its threshold: %+v", c)
	}
	// Knock signals are dropped at once while they are ignored.
	p := defaultPolicy
	p.IgnoreKnocks = true
	s.candidates(p, now)
	s.Signal(SignalKnock, "192.0.2.1")
	if len(s.bans.knock) != 0 {
		t.Fatalf("knock flags kept while ignored: %d", len(s.bans.knock))
	}
}

func TestBanExemptions(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := banSvc(&now)
	s.NeverBan = []netip.Prefix{netip.MustParsePrefix("172.29.0.0/24")}
	later := now.Add(time.Hour)
	st := model.NewState()
	st.Devices["dev_a"] = &model.Device{Meta: model.Meta{ID: "dev_a"}, Status: model.DeviceActive}
	st.Devices["dev_off"] = &model.Device{Meta: model.Meta{ID: "dev_off"}, Status: model.DeviceDisabled}
	st.FirewallEntries["fw_1"] = &model.FirewallEntry{Meta: model.Meta{ID: "fw_1"}, CIDR: "203.0.113.0/24", DeviceID: "dev_a"}
	st.FirewallEntries["fw_2"] = &model.FirewallEntry{Meta: model.Meta{ID: "fw_2"}, CIDR: "192.0.2.5/32", DeviceID: "dev_off"}
	past := now.Add(-time.Minute)
	st.FirewallEntries["fw_3"] = &model.FirewallEntry{Meta: model.Meta{ID: "fw_3"}, CIDR: "192.0.2.6/32", ExpiresAt: &past}
	st.KnockCreds["kn_1"] = &model.KnockCredential{Meta: model.Meta{ID: "kn_1"}}
	st.KnockOpenings["ko_1"] = &model.KnockOpening{ID: "ko_1", CredID: "kn_1", Addr: "198.51.100.8", ExpiresAt: later}
	always := []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}

	for addr, want := range map[string]string{
		"198.51.100.10": "always allowed (break-glass)",
		"172.29.0.1":    "a trusted proxy",
		"203.0.113.50":  "on the allowlist",
		"198.51.100.8":  "opened by a knock",
		"192.0.2.5":     "", // its device is disabled: the entry does not apply
		"192.0.2.6":     "", // expired entry
		"192.0.2.99":    "",
	} {
		if got := s.exempt(netip.MustParseAddr(addr), defaultPolicy, st, always, now); got != want {
			t.Errorf("exempt(%s) = %q, want %q", addr, got, want)
		}
	}
	// Opting in bans allowlisted and knocked addresses — never break-glass or a trusted proxy.
	p := defaultPolicy
	p.Allowlisted = true
	for addr, want := range map[string]string{"203.0.113.50": "", "198.51.100.8": "", "198.51.100.10": "always allowed (break-glass)", "172.29.0.1": "a trusted proxy"} {
		if got := s.exempt(netip.MustParseAddr(addr), p, st, always, now); got != want {
			t.Errorf("opted in: exempt(%s) = %q, want %q", addr, got, want)
		}
	}
}

func TestActiveBansAndPolicy(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	st := model.NewState()
	for i, exp := range []time.Time{now.Add(time.Hour), now.Add(-time.Second), now.Add(30 * 24 * time.Hour)} {
		id := "ban_" + strconv.Itoa(i)
		st.FirewallBans[id] = &model.FirewallBan{ID: id, Addr: "203.0.113." + strconv.Itoa(i+1), ExpiresAt: exp}
	}
	st.FirewallBans["ban_bad"] = &model.FirewallBan{ID: "ban_bad", Addr: "127.0.0.1", ExpiresAt: now.Add(time.Hour)}
	got := activeBans(st, now)
	if len(got) != 2 || got[0].Addr != "203.0.113.1" || !got[1].ExpiresAt.Equal(now.Add(MaxBanTTL-time.Hour)) {
		t.Fatalf("active bans: %+v", got)
	}
	p := policyOf(model.Settings{FirewallBanMinutes: 120, FirewallBanRepeatMinutes: 30})
	if p.TunnelFailures != 10 || p.WrongCodes != 10 || p.RepeatMinutes != 120 {
		t.Fatalf("policy: %+v", p)
	}
	if p := policyOf(model.Settings{FirewallBanMinutes: 60, FirewallBanRepeatMinutes: 100000}); p.RepeatMinutes != int(MaxBanTTL/time.Minute) {
		t.Fatalf("repeat not capped: %+v", p)
	}
}

func TestVerifierFlagsThrottledSources(t *testing.T) {
	v := &Verifier{Base: 40000, Range: 64}
	now := time.Unix(1_800_000_000, 0)
	var ds []Datagram
	for i := 0; i < badKnockLimit+5; i++ {
		ds = append(ds, Datagram{Seq: int64(i), Src: "198.51.100.77", Port: 40000, Payload: "junk", At: now})
	}
	v.Feed(ds, func(string) (KnockCred, bool) { return KnockCred{}, false }, now)
	f := v.TakeFlagged()
	if len(f) != 1 || f[0].String() != "198.51.100.77" {
		t.Fatalf("flagged: %v", f)
	}
	if f := v.TakeFlagged(); len(f) != 0 {
		t.Fatalf("flagged twice: %v", f)
	}
}

// evictSoonestBan drops and returns the record that expires first, so
// ProcessBans can forget it by address too.
func TestEvictSoonestBanReturnsIt(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	x := &model.State{FirewallBans: map[string]*model.FirewallBan{
		"ban_a": {ID: "ban_a", Addr: "203.0.113.1", ExpiresAt: now.Add(time.Hour)},
		"ban_b": {ID: "ban_b", Addr: "203.0.113.2", ExpiresAt: now.Add(time.Minute)},
	}}
	if gone := evictSoonestBan(x); gone == nil || gone.ID != "ban_b" || x.FirewallBans["ban_b"] != nil || len(x.FirewallBans) != 1 {
		t.Fatalf("evicted %+v, left %v", gone, x.FirewallBans)
	}
	if gone := evictSoonestBan(&model.State{FirewallBans: map[string]*model.FirewallBan{}}); gone != nil {
		t.Fatalf("evicted from an empty table: %+v", gone)
	}
}
