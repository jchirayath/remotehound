// Country sets and kernel limits in rh-firewall (ADR-0014, part 2) end to
// end in-process: Settings → the rules job → the real helper over HTTP →
// an in-memory nft. The sets are built from the test location file, pushed
// only when they change, emptied when the rule is off, and what the
// helper's sets caught shows in the would-block list.
//
// @kind:integration
// @feature:firewall @feature:settings
package integration

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/firewall/firewalltest"
)

func geoFirewallHarness(t *testing.T) (*harness, *firewalltest.NFT, *firewall.Helper) {
	t.Helper()
	nft := firewalltest.New()
	ps, err := firewall.ParseProfiles("tunnel=tcp/2222;admin-ssh=tcp/22")
	if err != nil {
		t.Fatal(err)
	}
	helper := &firewall.Helper{Spec: firewall.TableSpec{Profiles: ps, Mode: firewall.ModeMonitor, KnockBase: 40000, KnockRange: 1024},
		NFT: nft, Token: []byte(fwToken)}
	srv := httptest.NewServer(helper.Handler())
	t.Cleanup(srv.Close)
	h := startWith(t, map[string]string{"RH_FIREWALL_URL": srv.URL, "RH_FIREWALL_TOKEN": fwToken,
		"RH_TRUSTED_PROXIES": "127.0.0.1/32", "RH_FIREWALL_ALWAYS_ALLOW": cnBreak})
	return h, nft, helper
}

func scriptsWith(nft *firewalltest.NFT, sub string) int {
	n := 0
	for _, s := range slices.Clone(nft.Scripts) {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

func TestGeoFirewallRulesPushed(t *testing.T) {
	h, nft, helper := geoFirewallHarness(t)

	// Monitor CN, knock bypass off, kernel limits enforced at 300/min: the
	// helper gets CN's networks and a policy for the tunnel profile only.
	// Before the location file loads, the policy goes out and the sets wait.
	patchFrom(h, usAddr, map[string]any{"geo_mode": "monitor", "geo_countries": []string{"CN"}, "geo_knock_bypass": false,
		"rate_limit_mode": "enforce", "rate_limit_tunnel_new_per_minute": 300}, 200)
	if err := h.app.Firewall.SyncRules(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(nft.Set("geo_v4")) != 0 || scriptsWith(nft, "limit rate over 300/minute") == 0 {
		t.Fatalf("without data: sets %v, policy pushed %v", nft.Set("geo_v4"), scriptsWith(nft, "limit rate over 300/minute"))
	}
	loadGeo(t, h)
	if err := h.app.Firewall.SyncRules(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(nft.Set("geo_v4"), []string{"81.2.69.0-81.2.69.255"}) {
		t.Fatalf("country sets: %v", nft.Set("geo_v4"))
	}
	rebuild := ""
	for _, s := range slices.Clone(nft.Scripts) {
		if strings.Contains(s, "limit rate over 300/minute") {
			rebuild = s
		}
	}
	for _, want := range []string{
		"ip saddr @geo_v4 update @gs_tunnel_v4 { ip saddr }\n", // sources remembered
		"ip saddr @geo_v4 counter comment \"gc_tunnel\"",       // monitor: counted
		"counter drop comment \"rc_tunnel\"",                   // limits enforce
		"ip saddr @geo_v4 counter comment \"kg\"",              // knock bypass off: knocks meet the sets
	} {
		if !strings.Contains(rebuild, want) {
			t.Errorf("rebuilt table lacks %q\n%s", want, rebuild)
		}
	}
	if strings.Contains(rebuild, "gs_admin_ssh") || strings.Contains(rebuild, "rn_admin_ssh") {
		t.Error("the admin-ssh profile got country or rate rules (default: the tunnel's profile only)")
	}

	var st struct {
		Data struct {
			Firewall struct {
				Supported bool
				InSync    bool `json:"in_sync"`
				Profiles  []string
				V4        int
				RateMode  string `json:"rate_mode"`
			}
		}
	}
	h.do("GET", "/api/v1/geo/status", nil, 200, &st)
	if !st.Data.Firewall.InSync || !slices.Equal(st.Data.Firewall.Profiles, []string{"tunnel"}) || st.Data.Firewall.V4 != 1 || st.Data.Firewall.RateMode != "enforce" {
		t.Fatalf("status: %+v", st.Data.Firewall)
	}

	// Nothing changed: the next run pushes nothing.
	n := nft.Count()
	if err := h.app.Firewall.SyncRules(t.Context()); err != nil {
		t.Fatal(err)
	}
	if nft.Count() != n {
		t.Fatalf("an unchanged rule was pushed again (%d → %d scripts)", n, nft.Count())
	}

	// A source the kernel set caught shows in the would-block list, with its
	// country, after the next status read.
	nft.Put("gs_tunnel_v4", "81.2.69.77 timeout 604000s")
	h.do("POST", "/api/v1/firewall/sync", nil, 200, nil)
	var blocked struct {
		Data []struct {
			Surface, Addr, Country, Source, Profile string
		}
	}
	h.do("GET", "/api/v1/geo/blocked?surface=tunnel", nil, 200, &blocked)
	found := false
	for _, b := range blocked.Data {
		if b.Addr == "81.2.69.77" && b.Source == "firewall" && b.Country == "CN" && b.Profile == "tunnel" {
			found = true
		}
	}
	if !found {
		t.Fatalf("firewall-caught source not listed: %+v", blocked.Data)
	}
	h.do("GET", "/api/v1/geo/blocked?surface=web", nil, 200, &blocked)
	for _, b := range blocked.Data {
		if b.Source == "firewall" {
			t.Fatalf("firewall hits listed under web: %+v", b)
		}
	}

	// Choosing a profile by name moves the rules there; the rebuild carries
	// the country sets in its own transaction.
	// Kernel limits enforcing on a profile other than the tunnel's could drop
	// the admin there (RemoteHound's own exemptions don't reach it): refused
	// until their address has a lasting allowlist entry for that profile.
	if out := patchFrom(h, usAddr, map[string]any{"geo_profiles": []string{"admin-ssh"}}, 409); code(out) != "GEO_SELF_BLOCK" {
		t.Fatalf("enforcing limits on admin-ssh without an entry for the admin: %v", out)
	}
	h.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": usAddr, "profiles": []string{"admin-ssh"}, "label": "Ada"}, 201, nil)
	patchFrom(h, usAddr, map[string]any{"geo_profiles": []string{"admin-ssh"}}, 200)
	if err := h.app.Firewall.SyncRules(t.Context()); err != nil {
		t.Fatal(err)
	}
	moved := ""
	for _, sc := range slices.Clone(nft.Scripts) {
		if strings.Contains(sc, "update @gs_admin_ssh_v4") {
			moved = sc
		}
	}
	if !strings.Contains(moved, "add element inet remotehound geo_v4 { 81.2.69.0-81.2.69.255 }") {
		t.Fatalf("the rebuild for admin-ssh did not carry the sets:\n%s", moved)
	}
	if !slices.Equal(nft.Set("geo_v4"), []string{"81.2.69.0-81.2.69.255"}) {
		t.Fatalf("sets lost across the rebuild: %v", nft.Set("geo_v4"))
	}

	// Every change to these settings is audited once, with the summary.
	if a := lastAudit(t, h, "settings.update"); !strings.Contains(a["geo_after"].(string), "kernel_limits=enforce") ||
		!strings.Contains(a["geo_after"].(string), "profiles=admin-ssh") {
		t.Fatalf("audit: %v", a)
	}

	// Rule off: the sets are emptied; limits stay (their own mode).
	patchFrom(h, usAddr, map[string]any{"geo_mode": "off"}, 200)
	if err := h.app.Firewall.SyncRules(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(nft.Set("geo_v4")) != 0 {
		t.Fatalf("sets not emptied: %v", nft.Set("geo_v4"))
	}
	if hs, _ := helper.Status(t.Context()); hs.Policy == nil || hs.Policy.Policy == nil || hs.Policy.Policy.GeoMode != "off" ||
		hs.Policy.Policy.RateMode != "enforce" {
		t.Fatalf("policy after geo off: %+v", hs.Policy)
	}
}

// An older helper (no policy, no country sets in its status) is sent
// neither: it would refuse the unknown endpoints and fields.
func TestGeoFirewallOlderHelperGetsNothing(t *testing.T) {
	nft := firewalltest.New()
	ps, _ := firewall.ParseProfiles("tunnel=tcp/2222")
	helper := &firewall.Helper{Spec: firewall.TableSpec{Profiles: ps, Mode: firewall.ModeMonitor}, NFT: nft, Token: []byte(fwToken)}
	var newCalls atomic.Int32
	old := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/policy" || r.URL.Path == "/v1/geo":
			newCalls.Add(1)
			http.NotFound(w, r)
		case r.URL.Path == "/v1/status":
			rec := httptest.NewRecorder()
			helper.Handler().ServeHTTP(rec, r)
			var st map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &st)
			delete(st, "policy")
			delete(st, "geo")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(rec.Code)
			_ = json.NewEncoder(w).Encode(st)
		default:
			helper.Handler().ServeHTTP(w, r)
		}
	})
	srv := httptest.NewServer(old)
	t.Cleanup(srv.Close)
	h := startWith(t, map[string]string{"RH_FIREWALL_URL": srv.URL, "RH_FIREWALL_TOKEN": fwToken, "RH_TRUSTED_PROXIES": "127.0.0.1/32"})
	patchFrom(h, usAddr, map[string]any{"geo_mode": "monitor", "geo_countries": []string{"CN"}, "rate_limit_mode": "monitor"}, 200)
	loadGeo(t, h)
	if err := h.app.Firewall.SyncRules(t.Context()); err != nil {
		t.Fatal(err)
	}
	if rs := h.app.Firewall.Rules(); rs.Supported || newCalls.Load() != 0 {
		t.Fatalf("an older helper was sent rules: %+v, %d calls", rs, newCalls.Load())
	}
	var st struct {
		Data struct {
			Firewall struct{ Supported bool }
		}
	}
	h.do("GET", "/api/v1/geo/status", nil, 200, &st)
	if st.Data.Firewall.Supported {
		t.Fatal("status says an older helper takes the rules")
	}
	// The allowlist still syncs.
	h.do("POST", "/api/v1/firewall/sync", nil, 200, nil)
}
