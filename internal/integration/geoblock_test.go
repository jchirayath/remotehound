// Country rules and tunable per-address limits (ADR-0014) end to end: the
// settings (admin only, validated, step-up confirmed, audited, refused when
// they would lock the admin out or have no data), the web gate (monitor
// counts, enforce refuses with GEO_BLOCKED, health probes never), its
// exemptions (break-glass, allowlist, knock openings), and the admin
// endpoints. Client addresses come from X-Forwarded-For (127.0.0.1 is a
// trusted proxy here); the country database is a small test file.
//
// @kind:integration
// @feature:settings @feature:firewall
package integration

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/geo"
	"github.com/jchirayath/remotehound/internal/geo/geotest"
	"github.com/jchirayath/remotehound/internal/model"
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

const (
	cnAddr    = "81.2.69.1"   // in the test file's CN network
	cnBreak   = "81.2.69.200" // CN, on RH_FIREWALL_ALWAYS_ALLOW
	cnAllowed = "81.2.69.5"   // CN, on the allowlist
	cnKnocked = "81.2.69.6"   // CN, opened by a knock
	usAddr    = "8.8.8.8"
)

func geoHarness(t *testing.T) *harness {
	t.Helper()
	return startWith(t, map[string]string{"RH_TRUSTED_PROXIES": "127.0.0.1/32", "RH_FIREWALL_ALWAYS_ALLOW": cnBreak})
}

// loadGeo stores this month's test databases and loads them, as the monthly
// job would after a download.
func loadGeo(t *testing.T, h *harness) {
	t.Helper()
	now := time.Now().UTC()
	epoch := int(time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).Unix())
	blobs := store.NewBlobs(h.app.Cfg.DataDir)
	for ed, b := range map[string][]byte{
		geo.EditionCountry: geotest.Build(6, 24, "DBIP-Country-Lite", epoch, []geotest.Entry{
			{Prefix: "81.2.69.0/24", Rec: geotest.Country("CN", "China")}, {Prefix: "8.8.8.0/24", Rec: geotest.Country("US", "United States")}}),
		geo.EditionASN: geotest.Build(6, 24, "DBIP-ASN-Lite", epoch, []geotest.Entry{
			{Prefix: "8.8.8.0/24", Rec: map[string]any{"autonomous_system_number": 15169}}}),
	} {
		if err := blobs.PutFrom("geo", ed, bytes.NewReader(b), 1<<20, func(*os.File) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	h.app.Geo.Load()
	if !h.app.Geo.Ready() {
		t.Fatal("test database not loaded")
	}
}

func settingsETag(h *harness) string {
	var s struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &s)
	return s.Data.ETag
}

// patchFrom changes settings as the admin, from addr.
func patchFrom(h *harness, addr string, body map[string]any, want int) map[string]any {
	h.t.Helper()
	st, out := h.call("PATCH", "/api/v1/settings", body, "If-Match", settingsETag(h), "X-Forwarded-For", addr)
	if st != want {
		h.t.Fatalf("PATCH %v from %s: %d %v, want %d", body, addr, st, out, want)
	}
	return out
}

func TestGeoRulesDeniedPathsAndValidation(t *testing.T) {
	h := geoHarness(t)
	ops := newGroup(t, h, "Ops")
	var op struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops}}, 201, &op)
	o := h.as(op.Data.ID)
	o.do("GET", "/api/v1/geo/status", nil, 403, nil)
	o.do("GET", "/api/v1/geo/blocked", nil, 403, nil)
	o.do("GET", "/api/v1/geo/lookup?ip=8.8.8.8", nil, 403, nil)
	o.do("PATCH", "/api/v1/settings", map[string]any{"geo_mode": "monitor"}, 403, nil, "If-Match", settingsETag(h))
	o.do("PATCH", "/api/v1/settings", map[string]any{"rate_limit_public_per_minute": 500}, 403, nil, "If-Match", settingsETag(h))
	o.do("PATCH", "/api/v1/settings", map[string]any{"rate_limit_mode": "enforce"}, 403, nil, "If-Match", settingsETag(h))
	o.do("PATCH", "/api/v1/settings", map[string]any{"geo_profiles": []string{"admin-ssh"}}, 403, nil, "If-Match", settingsETag(h))

	for _, bad := range []map[string]any{
		{"geo_mode": "block"}, {"geo_countries": []string{"UK"}}, {"geo_countries": []string{"cn"}},
		{"rate_limit_public_per_minute": 4}, {"rate_limit_login_per_minute": 1001},
		{"rate_limit_mode": "on"}, {"geo_profiles": []string{"Bad Name"}}, {"rate_limit_tunnel_new_per_minute": 9},
		{"rate_limit_tunnel_conns_per_source": 0}, {"rate_limit_knock_per_second": 10001},
	} {
		patchFrom(h, usAddr, bad, 400)
	}
	h.do("GET", "/api/v1/geo/lookup?ip=nope", nil, 400, nil)
	h.do("GET", "/api/v1/geo/blocked?surface=moon", nil, 400, nil)

	var set struct{ Data model.Settings }
	h.do("GET", "/api/v1/settings", nil, 200, &set)
	if set.Data.GeoMode != model.GeoOff || len(set.Data.GeoCountries) != 0 || !set.Data.GeoWeb || !set.Data.GeoKnockBypass ||
		set.Data.RateLimitMode != model.GeoOff || len(set.Data.GeoProfiles) != 0 || set.Data.RateLimitTunnelNewPerMinute != 120 ||
		set.Data.RateLimitTunnelConnsPerSource != 64 || set.Data.RateLimitKnockPerSecond != 10 {
		t.Fatalf("defaults changed by refused requests: %+v", set.Data)
	}
	if n := auditAny(h, "settings.update"); n != 0 {
		t.Fatalf("%d settings.update records for refused changes", n)
	}
	// With a passkey, a change to the rule asks for confirmation first.
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")
	for _, body := range []map[string]any{{"geo_mode": "monitor"}, {"geo_countries": []string{"CN"}}, {"geo_web": false},
		{"geo_knock_bypass": false}, {"rate_limit_login_per_minute": 50}, {"rate_limit_mode": "monitor"},
		{"geo_profiles": []string{"tunnel"}}, {"rate_limit_tunnel_new_per_minute": 300}, {"rate_limit_tunnel_conns_per_source": 32}, {"rate_limit_knock_per_second": 20}} {
		st, out := h.call("PATCH", "/api/v1/settings", body, "If-Match", settingsETag(h))
		if _, _, action := stepUpChallenge(t, st, out); action != "settings.security" {
			t.Fatalf("%v: action %q", body, action)
		}
	}
	// Unchanged values need no confirmation.
	patchFrom(h, usAddr, map[string]any{"geo_mode": "off", "geo_web": true}, 200)
}

func TestGeoRulesLockoutAndEnforce(t *testing.T) {
	h := geoHarness(t)

	// No data yet: enforce is refused; monitor is fine.
	if out := patchFrom(h, usAddr, map[string]any{"geo_mode": "enforce", "geo_countries": []string{"CN"}}, 409); code(out) != "GEO_NO_DATA" {
		t.Fatalf("no data: %v", out)
	}
	patchFrom(h, usAddr, map[string]any{"geo_mode": "monitor", "geo_countries": []string{"RU", "CN", "CN"}}, 200)
	loadGeo(t, h)

	// Monitor: a CN client passes and is listed as would-block.
	h.do("GET", "/api/v1/overview", nil, 200, nil, "X-Forwarded-For", cnAddr)
	var blocked struct {
		Data []struct {
			Surface, Addr, Country string
			Blocked                bool
			Count                  int
		}
	}
	h.do("GET", "/api/v1/geo/blocked?surface=web", nil, 200, &blocked)
	if len(blocked.Data) != 1 || blocked.Data[0].Addr != cnAddr || blocked.Data[0].Country != "CN" || blocked.Data[0].Blocked {
		t.Fatalf("monitor list: %+v", blocked.Data)
	}

	// Enforce from a CN address: refused, it would lock the admin out.
	if out := patchFrom(h, cnAddr, map[string]any{"geo_mode": "enforce"}, 409); code(out) != "GEO_SELF_BLOCK" || !strings.Contains(out["detail"].(string), cnAddr) {
		t.Fatalf("self-block: %v", out)
	}
	// From the US: accepted and audited once with before/after.
	before := auditAny(h, "settings.update")
	patchFrom(h, usAddr, map[string]any{"geo_mode": "enforce"}, 200)
	if auditAny(h, "settings.update") != before+1 {
		t.Fatal("not audited once")
	}
	var aud struct {
		Data []struct{ Attrs map[string]any }
	}
	h.do("GET", "/api/v1/audit?page_size=1&event=settings.update", nil, 200, &aud)
	if a := aud.Data[0].Attrs; !strings.Contains(a["geo_after"].(string), "mode=enforce countries=CN,RU") || !strings.Contains(a["geo_before"].(string), "mode=monitor") {
		t.Fatalf("audit attrs: %v", a)
	}

	// Enforce: CN is refused on the API, the console and enrollment; health
	// probes and other countries pass.
	for _, p := range []string{"/api/v1/overview", "/devices", "/e/abcdef"} {
		st, body := h.call("GET", p, nil, "X-Forwarded-For", cnAddr)
		if st != 403 || code(body) != "GEO_BLOCKED" || body["request_id"] == "" {
			t.Fatalf("%s from CN: %d %v", p, st, body)
		}
	}
	for _, p := range []string{"/healthz", "/readyz"} {
		if st, _ := h.call("GET", p, nil, "X-Forwarded-For", cnAddr); st == 403 {
			t.Fatalf("%s blocked", p)
		}
	}
	h.do("GET", "/api/v1/overview", nil, 200, nil, "X-Forwarded-For", usAddr)

	// Exemptions: break-glass, an allowlist entry, a knock opening.
	exp := time.Now().Add(time.Hour)
	_ = h.app.Store.Update(func(st *model.State) error {
		st.FirewallEntries["fwe_test"] = &model.FirewallEntry{CIDR: cnAllowed + "/32", Profiles: []string{"tunnel"}, Label: "travel", ExpiresAt: &exp}
		st.KnockCreds["kn_test"] = &model.KnockCredential{Label: "laptop"}
		st.KnockOpenings["ko_test"] = &model.KnockOpening{ID: "ko_test", CredID: "kn_test", Addr: cnKnocked, ExpiresAt: exp}
		return nil
	})
	for _, a := range []string{cnBreak, cnAllowed, cnKnocked} {
		h.do("GET", "/api/v1/overview", nil, 200, nil, "X-Forwarded-For", a)
	}

	// Lookup and status say the same.
	var lk struct {
		Data struct {
			Country string
			Listed  bool
			Blocked bool
			Exempt  string
		}
	}
	h.do("GET", "/api/v1/geo/lookup?ip="+cnAddr, nil, 200, &lk)
	if lk.Data.Country != "CN" || !lk.Data.Listed || !lk.Data.Blocked {
		t.Fatalf("lookup: %+v", lk.Data)
	}
	h.do("GET", "/api/v1/geo/lookup?ip="+cnAllowed, nil, 200, &lk)
	if lk.Data.Blocked || lk.Data.Exempt != "on the allowlist" {
		t.Fatalf("lookup of an allowlisted address: %+v", lk.Data)
	}
	var st struct {
		Data struct {
			State     string
			Mode      string
			Countries []string
			Known     []string
			You       struct{ Addr string }
			Hits      int
		}
	}
	h.do("GET", "/api/v1/geo/status", nil, 200, &st, "X-Forwarded-For", usAddr)
	if st.Data.State != "active" || st.Data.Mode != "enforce" || strings.Join(st.Data.Countries, ",") != "CN,RU" ||
		len(st.Data.Known) != 250 || st.Data.You.Addr != usAddr || st.Data.Hits == 0 {
		t.Fatalf("status: %+v", st.Data)
	}

	// The console left out of the rule: CN reaches it again.
	patchFrom(h, usAddr, map[string]any{"geo_web": false}, 200)
	h.do("GET", "/api/v1/overview", nil, 200, nil, "X-Forwarded-For", cnAddr)
}

func TestTunableRateLimit(t *testing.T) {
	h := geoHarness(t)
	patchFrom(h, usAddr, map[string]any{"rate_limit_public_per_minute": 5}, 200)
	limited := false
	for i := 0; i < 8 && !limited; i++ {
		st, body := h.call("POST", "/api/v1/enroll", map[string]any{"code": "zzzzzz", "public_key": "x"}, "X-Forwarded-For", "198.51.100.77")
		limited = st == 429 && code(body) == "RATE_LIMITED"
		if limited && i < 5 {
			t.Fatalf("limited after %d requests, want the burst of 5 first", i)
		}
	}
	if !limited {
		t.Fatal("never limited at 5 per minute")
	}
}

// An admin exempt only until an allowlist entry expires cannot switch to
// enforce: that is a lockout later. An entry without an expiry is fine.
func TestGeoLockoutCountsOnlyLastingExemptions(t *testing.T) {
	h := geoHarness(t)
	patchFrom(h, usAddr, map[string]any{"geo_mode": "monitor", "geo_countries": []string{"CN"}}, 200)
	loadGeo(t, h)
	exp := time.Now().Add(time.Hour)
	_ = h.app.Store.Update(func(st *model.State) error {
		st.FirewallEntries["fwe_temp"] = &model.FirewallEntry{CIDR: cnAllowed + "/32", Profiles: []string{"tunnel"}, Label: "hotel", ExpiresAt: &exp}
		return nil
	})
	out := patchFrom(h, cnAllowed, map[string]any{"geo_mode": "enforce"}, 409)
	if code(out) != "GEO_SELF_BLOCK" || !strings.Contains(out["detail"].(string), "on the allowlist") {
		t.Fatalf("expiring exemption: %v", out)
	}
	_ = h.app.Store.Update(func(st *model.State) error { st.FirewallEntries["fwe_temp"].ExpiresAt = nil; return nil })
	patchFrom(h, cnAllowed, map[string]any{"geo_mode": "enforce"}, 200)
	h.do("GET", "/api/v1/overview", nil, 200, nil, "X-Forwarded-For", cnAllowed)
	h.do("GET", "/api/v1/overview", nil, 403, nil, "X-Forwarded-For", cnAddr)
}
