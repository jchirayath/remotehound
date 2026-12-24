// @feature:settings @feature:firewall
package geoblock

import (
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

type fakeGeo struct {
	ready   bool
	m       map[string]string
	lookups int
}

func (f *fakeGeo) Country(a string) (string, bool) {
	f.lookups++
	c, ok := f.m[a]
	return c, ok && f.ready
}
func (f *fakeGeo) Ready() bool { return f.ready }

var now = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func rig(t *testing.T, mode string, countries ...string) (*Gate, *store.FileStore, *fakeGeo) {
	t.Helper()
	st, err := store.Open(t.TempDir(), func(s *model.State) {
		s.Settings = model.DefaultSettings("https://rh.example.com", "rh.example.com", 2222)
		s.Settings.GeoMode, s.Settings.GeoCountries = mode, countries
	})
	if err != nil {
		t.Fatal(err)
	}
	g := &fakeGeo{ready: true, m: map[string]string{"203.0.113.1": "CN", "203.0.113.2": "RU", "198.51.100.1": "US", "2001:db8::1": "CN"}}
	gate := &Gate{Geo: g, Store: st, Now: func() time.Time { return now }}
	gate.Refresh()
	return gate, st, g
}

// Check looks a listed address up once, not again inside Evaluate.
func TestCheckLooksUpOnce(t *testing.T) {
	g, _, geo := rig(t, model.GeoEnforce, "CN")
	if d := g.Check(SurfaceWeb, "203.0.113.1"); !d.Block || geo.lookups != 1 {
		t.Fatalf("decision %+v after %d lookups", d, geo.lookups)
	}
}

func TestDefaultsBlockNothing(t *testing.T) {
	s := model.DefaultSettings("https://rh.example.com", "rh.example.com", 2222)
	if s.GeoMode != model.GeoOff || len(s.GeoCountries) != 0 || !s.GeoWeb || !s.GeoKnockBypass ||
		s.RateLimitPublicPerMinute != 30 || s.RateLimitLoginPerMinute != 20 {
		t.Fatalf("defaults: %+v", s)
	}
	// An older state file: the new fields are filled once.
	old := model.Settings{GeoMode: ""}
	if !old.FillDefaults() || old.GeoMode != model.GeoOff || !old.GeoWeb || !old.GeoKnockBypass {
		t.Fatalf("filled: %+v", old)
	}
	// An admin who turned web off keeps it off.
	kept := model.Settings{GeoMode: model.GeoMonitor, GeoWeb: false, GeoCountries: []string{}}
	kept.FillDefaults()
	if kept.GeoWeb {
		t.Fatal("FillDefaults turned web back on")
	}
}

func TestEnforceMonitorOffAndUnknown(t *testing.T) {
	g, _, _ := rig(t, model.GeoEnforce, "CN", "RU")
	for addr, block := range map[string]bool{
		"203.0.113.1": true, "203.0.113.2": true, "2001:db8::1": true, "::ffff:203.0.113.1": false, // not in the fake's map: unknown
		"198.51.100.1": false, "192.0.2.77": false, "garbage": false,
	} {
		if d := g.Check(SurfaceWeb, addr); d.Block != block {
			t.Errorf("enforce %s: %+v, want block=%v", addr, d, block)
		}
	}
	g, _, _ = rig(t, model.GeoMonitor, "CN")
	if d := g.Check(SurfaceTunnel, "203.0.113.1"); d.Block || !d.Counts() || d.Country != "CN" {
		t.Fatalf("monitor: %+v", d)
	}
	if h := g.Hits(""); len(h) != 1 || h[0].Blocked || h[0].Surface != SurfaceTunnel || h[0].Count != 1 {
		t.Fatalf("monitor hits: %+v", h)
	}
	g, _, _ = rig(t, model.GeoOff, "CN")
	if d := g.Check(SurfaceWeb, "203.0.113.1"); d.Listed() {
		t.Fatalf("off: %+v", d)
	}
	var nilGate *Gate
	if d := nilGate.Check(SurfaceWeb, "203.0.113.1"); d.Block || len(nilGate.Hits("")) != 0 {
		t.Fatal("nil gate")
	}
}

func TestFailOpenAndHostSwitch(t *testing.T) {
	g, st, geo := rig(t, model.GeoEnforce, "CN")
	geo.ready = false
	var set model.Settings
	st.View(func(s *model.State) { set = s.Settings })
	if g.StateOf(set) != StateNoData || g.Check(SurfaceWeb, "203.0.113.1").Block {
		t.Fatal("blocked without data")
	}
	geo.ready = true
	g.Disabled = true
	if g.StateOf(set) != StateDisabled || g.Check(SurfaceWeb, "203.0.113.1").Block {
		t.Fatal("blocked with RH_GEO_DISABLE")
	}
	g.Disabled = false
	if g.StateOf(set) != StateActive {
		t.Fatal("not active")
	}
	set.GeoCountries = nil
	if g.StateOf(set) != StateOff {
		t.Fatal("an empty list is active")
	}
}

func TestExemptions(t *testing.T) {
	g, st, _ := rig(t, model.GeoEnforce, "CN", "RU")
	g.AlwaysAllow = []netip.Prefix{netip.MustParsePrefix("203.0.113.1/32")}
	if d := g.Check(SurfaceWeb, "203.0.113.1"); d.Block || d.Exempt == "" || d.Counts() {
		t.Fatalf("break-glass: %+v", d)
	}
	exp := now.Add(time.Hour)
	_ = st.Update(func(s *model.State) error {
		s.FirewallEntries["e1"] = &model.FirewallEntry{CIDR: "203.0.113.0/24", Profiles: []string{"tunnel"}, ExpiresAt: &exp}
		return nil
	})
	if d := g.Check(SurfaceTunnel, "203.0.113.2"); d.Block || d.Exempt != "on the allowlist" {
		t.Fatalf("allowlist: %+v", d)
	}
	_ = st.Update(func(s *model.State) error {
		delete(s.FirewallEntries, "e1")
		s.KnockCreds["k1"] = &model.KnockCredential{Label: "travel"}
		s.KnockOpenings["o1"] = &model.KnockOpening{ID: "o1", CredID: "k1", Addr: "203.0.113.2", ExpiresAt: exp}
		return nil
	})
	if d := g.Check(SurfaceWeb, "203.0.113.2"); d.Block || d.Exempt != "opened by a knock" {
		t.Fatalf("knock opening: %+v", d)
	}
	// An expired opening no longer helps.
	_ = st.Update(func(s *model.State) error { s.KnockOpenings["o1"].ExpiresAt = now.Add(-time.Second); return nil })
	if d := g.Check(SurfaceWeb, "203.0.113.2"); !d.Block {
		t.Fatalf("expired opening: %+v", d)
	}
	// Knocks: bypass on lets a correct knock through; off refuses it.
	if d := g.Check(SurfaceKnock, "203.0.113.2"); d.Block || d.Exempt != "knock bypass" || d.Country != "RU" {
		t.Fatalf("knock bypass: %+v", d)
	}
	_ = st.Update(func(s *model.State) error { s.Settings.GeoKnockBypass = false; return nil })
	g.Refresh()
	if d := g.Check(SurfaceKnock, "203.0.113.2"); !d.Block {
		t.Fatalf("knock without bypass: %+v", d)
	}
	// Web off: the console is not covered, the tunnel still is.
	_ = st.Update(func(s *model.State) error { s.Settings.GeoWeb = false; return nil })
	g.Refresh()
	if g.Check(SurfaceWeb, "203.0.113.2").Listed() || !g.Check(SurfaceTunnel, "203.0.113.2").Block {
		t.Fatal("geo_web off")
	}
}

func TestHitsAreBoundedAndSampled(t *testing.T) {
	g, _, geo := rig(t, model.GeoEnforce, "CN")
	clock := now
	g.Now = func() time.Time { clock = clock.Add(time.Millisecond); return clock }
	for i := 0; i < MaxHits+50; i++ {
		a := "100." + strconv.Itoa(64+i/62500) + "." + strconv.Itoa(i/250%250) + "." + strconv.Itoa(i%250)
		geo.m[a] = "CN"
		g.Check(SurfaceWeb, a)
	}
	if n := len(g.Hits(SurfaceWeb)); n != MaxHits {
		t.Fatalf("%d hits kept", n)
	}
	g.Check(SurfaceWeb, "203.0.113.1")
	g.Check(SurfaceWeb, "203.0.113.1")
	h := g.Hits(SurfaceWeb)
	if h[0].Addr != "203.0.113.1" || h[0].Count != 2 || !h[0].Blocked {
		t.Fatalf("most recent first: %+v", h[0])
	}
	if len(g.Hits(SurfaceTunnel)) != 0 {
		t.Fatal("surface filter")
	}
}

func TestCountryList(t *testing.T) {
	if !slices.IsSorted(Countries) || len(Countries) != 250 || !Known("CN") || !Known("XK") || Known("UK") || Known("cn") {
		t.Fatalf("%d codes", len(Countries))
	}
	if i := slices.Compact(slices.Clone(Countries)); len(i) != len(Countries) {
		t.Fatal("duplicates")
	}
}

// The cached rule: a settings change is not seen until Refresh (the settings
// handler refreshes after every change), and a gate never refreshed allows all.
func TestRuleIsCachedUntilRefresh(t *testing.T) {
	g, st, _ := rig(t, model.GeoEnforce, "CN")
	_ = st.Update(func(s *model.State) error { s.Settings.GeoMode = model.GeoOff; return nil })
	if !g.Check(SurfaceWeb, "203.0.113.1").Block {
		t.Fatal("saw the change before Refresh")
	}
	g.Refresh()
	if g.Check(SurfaceWeb, "203.0.113.1").Listed() {
		t.Fatal("did not see the change after Refresh")
	}
	fresh := &Gate{Geo: g.Geo, Store: st}
	if fresh.Check(SurfaceWeb, "203.0.113.1").Block {
		t.Fatal("a gate never refreshed blocked")
	}
}

// IPv6 addresses inside one /64 share one entry.
func TestHitsPerClient(t *testing.T) {
	g, _, geo := rig(t, model.GeoEnforce, "CN")
	for i := 1; i <= 300; i++ {
		a := "2001:db8::" + strconv.FormatInt(int64(i), 16)
		geo.m[a] = "CN"
		g.Check(SurfaceTunnel, a)
	}
	if h := g.Hits(SurfaceTunnel); len(h) != 1 || h[0].Count != 300 || g.Len() != 1 {
		t.Fatalf("one /64: %+v", h)
	}
}

func TestLastingExemptions(t *testing.T) {
	g, st, _ := rig(t, model.GeoEnforce, "CN")
	g.AlwaysAllow = []netip.Prefix{netip.MustParsePrefix("203.0.113.1/32")}
	exp := now.Add(time.Hour)
	_ = st.Update(func(s *model.State) error {
		s.FirewallEntries["temp"] = &model.FirewallEntry{CIDR: "203.0.113.2/32", ExpiresAt: &exp}
		s.FirewallEntries["dev"] = &model.FirewallEntry{CIDR: "203.0.113.3/32", DeviceID: "dev_1"}
		s.FirewallEntries["named"] = &model.FirewallEntry{CIDR: "203.0.113.4/32"}
		s.Devices["dev_1"] = &model.Device{Meta: model.Meta{ID: "dev_1"}, Status: model.DeviceActive}
		s.KnockCreds["k1"] = &model.KnockCredential{Label: "me"}
		s.KnockOpenings["o1"] = &model.KnockOpening{ID: "o1", CredID: "k1", Addr: "203.0.113.5", ExpiresAt: exp}
		return nil
	})
	var set model.Settings
	var x *model.State
	st.View(func(s *model.State) { set = s.Settings; c := *s; x = &c })
	for addr, want := range map[string]bool{"203.0.113.1": true, "203.0.113.2": false, "203.0.113.3": false, "203.0.113.4": true, "203.0.113.5": true, "203.0.113.9": false} {
		if got := g.Lasting(addr, set, x); got != want {
			t.Errorf("%s: lasting=%v, want %v", addr, got, want)
		}
	}
	set.GeoKnockBypass = false
	if g.Lasting("203.0.113.5", set, x) {
		t.Fatal("a knock opening lasts with bypass off")
	}
}

// A knock opening of a disabled device no longer exempts it.
func TestKnockOpeningOfADisabledDevice(t *testing.T) {
	g, st, _ := rig(t, model.GeoEnforce, "CN")
	exp := now.Add(time.Hour)
	_ = st.Update(func(s *model.State) error {
		s.Devices["dev_1"] = &model.Device{Meta: model.Meta{ID: "dev_1"}, Status: model.DeviceDisabled}
		s.KnockCreds["k1"] = &model.KnockCredential{Label: "auto", DeviceID: "dev_1"}
		s.KnockOpenings["o1"] = &model.KnockOpening{ID: "o1", CredID: "k1", Addr: "203.0.113.1", ExpiresAt: exp}
		return nil
	})
	if !g.Check(SurfaceWeb, "203.0.113.1").Block {
		t.Fatal("a disabled device's knock opening exempted it")
	}
}
