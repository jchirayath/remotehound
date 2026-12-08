package firewall_test

// @feature:firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/firewall/firewalltest"
)

func geoPolicy(gen int64, mode string) firewall.Policy {
	return firewall.Policy{Generation: gen, GeoMode: mode, KnockGeoMode: firewall.RuleOff, RateMode: mode,
		Profiles: []string{"tunnel"}, NewPerMinute: 120, ConnsPerSource: 64, KnockPerSecond: 10}
}

func geoSet(gen int64) firewall.GeoSet {
	v4, v6 := firewall.GeoRanges([]netip.Prefix{netip.MustParsePrefix("1.0.0.0/24"), netip.MustParsePrefix("1.0.1.0/24"),
		netip.MustParsePrefix("203.0.113.0/26"), netip.MustParsePrefix("2400:cb00::/32")})
	return firewall.GeoSet{Generation: gen, V4: v4, V6: v6}
}

// A policy change rebuilds the table with the new rules and carries the
// allowlist and the country sets across in the same transaction.
func TestPolicyRebuildCarriesCountrySetsAndAllowlist(t *testing.T) {
	h, f := newHelper(t)
	ctx := context.Background()
	if err := h.Apply(ctx, firewall.DesiredState{Generation: 1, Profiles: map[string]firewall.ProfileState{
		"tunnel": {Static: []string{"198.51.100.0/24"}}}}); err != nil {
		t.Fatal(err)
	}
	g := geoSet(1)
	if err := h.ApplyGeo(ctx, g); err != nil {
		t.Fatal(err)
	}
	if got := f.Set("geo_v4"); !slices.Equal(got, g.V4) {
		t.Fatalf("geo_v4 = %v, want %v", got, g.V4)
	}
	before := f.Count()
	if err := h.ApplyPolicy(ctx, geoPolicy(1, firewall.RuleEnforce)); err != nil {
		t.Fatal(err)
	}
	last := f.Scripts[before] // the rebuild; the allowlist is re-applied after it
	if !strings.Contains(last, "delete table inet remotehound") || !strings.Contains(last, "@geo_v4 update @gs_tunnel_v4 { ip saddr }") ||
		!strings.Contains(last, "add element inet remotehound geo_v4 { 1.0.0.0-1.0.1.255, 203.0.113.0-203.0.113.63 }") {
		t.Fatalf("the policy rebuild must carry the country sets in its own transaction:\n%s", last)
	}
	if !slices.Equal(f.Set("geo_v4"), g.V4) || !slices.Equal(f.Set("geo_v6"), g.V6) || len(f.Set("st_tunnel_v4")) != 1 {
		t.Fatalf("lost across the rebuild: geo %v %v, allowlist %v", f.Set("geo_v4"), f.Set("geo_v6"), f.Set("st_tunnel_v4"))
	}
	// The same policy again: nothing to do.
	n := f.Count()
	if err := h.ApplyPolicy(ctx, geoPolicy(2, firewall.RuleEnforce)); err != nil || f.Count() != n {
		t.Fatalf("an unchanged policy rebuilt the table: %v (%d → %d scripts)", err, n, f.Count())
	}
	st, err := h.Status(ctx)
	if err != nil || st.Policy == nil || st.Policy.Hash != geoPolicy(0, firewall.RuleEnforce).Hash() || st.Geo == nil ||
		st.Geo.Hash != firewall.GeoHash(g.V4, g.V6) || st.Geo.V4 != len(g.V4) || !st.TableCurrent {
		t.Fatalf("status: %+v %+v %+v %v", st, st.Policy, st.Geo, err)
	}
	for _, l := range f.Listed {
		if strings.Contains(l, "geo_v") {
			t.Fatalf("the helper listed a country set (%s): that costs seconds at 250,000 elements", l)
		}
	}
}

// A restarted helper keeps a table built with a policy (no rebuild, no
// window without the country rule) and reports the policy's hash, so
// RemoteHound need not push it again. If the table must be rebuilt before
// RemoteHound pushes, the country sets are read back from it once and kept.
func TestRestartKeepsPolicyTableAndCountrySets(t *testing.T) {
	h, f := newHelper(t)
	ctx := context.Background()
	g := geoSet(1)
	p := geoPolicy(1, firewall.RuleEnforce)
	if err := h.ApplyGeo(ctx, g); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyPolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	n := f.Count()
	r := &firewall.Helper{Spec: testSpec(firewall.ModeEnforce), NFT: f}
	if err := r.Ensure(ctx); err != nil || f.Count() != n {
		t.Fatalf("restart rebuilt a matching table: %v (%d → %d)", err, n, f.Count())
	}
	st, _ := r.Status(ctx)
	if !st.TableCurrent || st.Policy.Hash != p.Hash() || st.Policy.Policy != nil || st.Geo.Hash != "" {
		t.Fatalf("after restart: current=%v policy=%+v geo=%+v", st.TableCurrent, st.Policy, st.Geo)
	}
	// Someone flushes the table before RemoteHound pushes: rebuilt without
	// the (unknown) policy, but the country sets survive, with the same hash.
	f.FlushRules()
	if err := r.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	st, _ = r.Status(ctx)
	if !st.TableCurrent || st.Policy.Hash != "" || st.Geo.Hash != firewall.GeoHash(g.V4, g.V6) || !slices.Equal(f.Set("geo_v4"), g.V4) {
		t.Fatalf("after rebuild: current=%v policy=%+v geo=%+v sets=%v", st.TableCurrent, st.Policy, st.Geo, f.Set("geo_v4"))
	}
}

func TestPolicyAndGeoRefuseStaleAndInvalid(t *testing.T) {
	h, _ := newHelper(t)
	ctx := context.Background()
	if err := h.ApplyPolicy(ctx, geoPolicy(5, firewall.RuleMonitor)); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyPolicy(ctx, geoPolicy(4, firewall.RuleEnforce)); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Errorf("an older policy was applied: %v", err)
	}
	bad := geoPolicy(6, firewall.RuleEnforce)
	bad.Profiles = []string{"mail"}
	if err := h.ApplyPolicy(ctx, bad); err == nil {
		t.Error("a policy naming an unknown profile was applied")
	}
	if st, _ := h.Status(ctx); st.Policy.Hash != geoPolicy(0, firewall.RuleMonitor).Hash() || st.Policy.LastApply.Error == "" {
		t.Errorf("a refused policy replaced the applied one or left no error: %+v", st.Policy)
	}
	if err := h.ApplyGeo(ctx, geoSet(9)); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyGeo(ctx, geoSet(8)); err == nil {
		t.Error("an older country set was applied")
	}
	if err := h.ApplyGeo(ctx, firewall.GeoSet{Generation: 10, V4: []string{"9.0.0.0", "1.0.0.0"}}); err == nil {
		t.Error("unsorted country set applied")
	}
}

// The new endpoints need the token, cap their bodies and refuse unknown fields.
func TestGeoAndPolicyEndpoints(t *testing.T) {
	h, _ := newHelper(t)
	srv := httptest.NewServer(h.Handler())
	t.Cleanup(srv.Close)
	put := func(path string, body []byte, tok string) (int, map[string]any) {
		req, _ := http.NewRequest(http.MethodPut, srv.URL+path, bytes.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	tok := string(h.Token)
	gb, _ := json.Marshal(geoSet(1))
	pb, _ := json.Marshal(geoPolicy(1, firewall.RuleMonitor))
	if code, _ := put("/v1/geo", gb, ""); code != http.StatusUnauthorized {
		t.Errorf("geo without token: %d", code)
	}
	if code, _ := put("/v1/policy", pb, "wrong-token-0123456789abcdef0123"); code != http.StatusUnauthorized {
		t.Errorf("policy with a wrong token: %d", code)
	}
	if code, out := put("/v1/geo", gb, tok); code != http.StatusOK || out["hash"] == "" || out["v4"].(float64) != 2 {
		t.Errorf("geo: %d %v", code, out)
	}
	if code, out := put("/v1/policy", pb, tok); code != http.StatusOK || out["hash"] != geoPolicy(0, firewall.RuleMonitor).Hash() {
		t.Errorf("policy: %d %v", code, out)
	}
	if code, _ := put("/v1/policy", []byte(`{"generation":2,"geo_mode":"off","surprise":1}`), tok); code != http.StatusBadRequest {
		t.Errorf("unknown field: %d", code)
	}
	if code, _ := put("/v1/geo", []byte(`{"generation":3,"v4":["9.0.0.0","1.0.0.0"]}`), tok); code != http.StatusUnprocessableEntity {
		t.Errorf("invalid set: %d", code)
	}
	huge := append([]byte(`{"generation":4,"v4":["`), bytes.Repeat([]byte("1"), 17<<20)...)
	if code, _ := put("/v1/geo", append(huge, `"]}`...), tok); code != http.StatusRequestEntityTooLarge {
		t.Errorf("17 MiB body: %d", code)
	}
	if code, _ := put("/v1/policy", append([]byte(`{"profiles":["`), bytes.Repeat([]byte("a"), 70<<10)...), tok); code != http.StatusRequestEntityTooLarge {
		t.Errorf("70 KiB policy: %d", code)
	}
}

// A failing nft keeps the previous policy in force (no half-applied state).
func TestPolicyKeptWhenNFTFails(t *testing.T) {
	f := firewalltest.New()
	h := &firewall.Helper{Spec: testSpec(firewall.ModeEnforce), NFT: f}
	ctx := context.Background()
	if err := h.ApplyPolicy(ctx, geoPolicy(1, firewall.RuleMonitor)); err != nil {
		t.Fatal(err)
	}
	f.Fail = errors.New("nft broke")
	if err := h.ApplyPolicy(ctx, geoPolicy(2, firewall.RuleEnforce)); err == nil {
		t.Fatal("applied while nft fails")
	}
	f.Fail = nil
	if st, _ := h.Status(ctx); st.Policy.Hash != geoPolicy(0, firewall.RuleMonitor).Hash() || !st.TableCurrent {
		t.Fatalf("after the failure: %+v current=%v", st.Policy, st.TableCurrent)
	}
}
