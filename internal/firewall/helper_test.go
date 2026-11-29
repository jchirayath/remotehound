package firewall_test

// @feature:firewall

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/firewall/firewalltest"
)

func testSpec(mode string) firewall.TableSpec {
	ps, _ := firewall.ParseProfiles("tunnel=tcp/2222;admin-ssh=tcp/22,udp/60001")
	aa, _ := firewall.ParseCIDRList("198.51.100.10, 2001:db8:1::/48")
	return firewall.TableSpec{Profiles: ps, AlwaysAllow: aa, Mode: mode}
}

func newHelper(t *testing.T) (*firewall.Helper, *firewalltest.NFT) {
	t.Helper()
	f := firewalltest.New()
	return &firewall.Helper{Spec: testSpec(firewall.ModeEnforce), NFT: f, Token: []byte("tok-0123456789abcdef0123456789abcdef")}, f
}

func TestEnsureCreatesOnceAndKeepsAMatchingTable(t *testing.T) {
	h, f := newHelper(t)
	ctx := context.Background()
	if err := h.Ensure(ctx); err != nil || f.Count() != 1 {
		t.Fatalf("first ensure: %v, %d scripts", err, f.Count())
	}
	if err := h.Ensure(ctx); err != nil || f.Count() != 1 {
		t.Fatalf("a matching table must be kept (its sets survive a helper restart): %v, %d", err, f.Count())
	}
	f.FlushRules() // `nft flush table`: comment intact, rules gone
	if err := h.Ensure(ctx); err != nil || f.Count() != 2 {
		t.Fatalf("a flushed table must be rebuilt: %v, %d", err, f.Count())
	}
}

func TestRebuildCarriesTheAllowlistOver(t *testing.T) {
	h, f := newHelper(t)
	ctx := context.Background()
	now := time.Now()
	if err := h.Apply(ctx, firewall.DesiredState{Generation: 1, Profiles: map[string]firewall.ProfileState{
		"tunnel": {Static: []string{"203.0.113.0/24"}, Temp: []firewall.TempEntry{{Addr: "198.51.100.5", ExpiresAt: now.Add(time.Hour)}}}}}); err != nil {
		t.Fatal(err)
	}
	// A fresh helper (restart) in monitor mode: new signature, nothing in memory.
	m := &firewall.Helper{Spec: testSpec(firewall.ModeMonitor), NFT: f}
	if err := m.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	last := f.Last()
	if !strings.Contains(last, "delete table inet remotehound") ||
		!strings.Contains(last, "add element inet remotehound st_tunnel_v4 { 203.0.113.0/24 }") ||
		!strings.Contains(last, "add element inet remotehound kn_tunnel_v4 { 198.51.100.5 timeout ") {
		t.Fatalf("the rebuild must load the old sets in the same transaction:\n%s", last)
	}
	if got := f.Set("st_tunnel_v4"); len(got) != 1 {
		t.Fatalf("allowlist lost across the rebuild: %v", got)
	}
}

func TestRebuildReappliesLastDesiredState(t *testing.T) {
	h, f := newHelper(t)
	ctx := context.Background()
	if err := h.Apply(ctx, firewall.DesiredState{Generation: 7, Profiles: map[string]firewall.ProfileState{"tunnel": {Static: []string{"203.0.113.7"}}}}); err != nil {
		t.Fatal(err)
	}
	f.Drop() // someone deleted the table
	if err := h.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.Set("st_tunnel_v4"); len(got) != 1 || got[0] != "203.0.113.7" {
		t.Fatalf("last desired state not re-applied after rebuild: %v", got)
	}
}

func TestStaleGenerationsAreRefused(t *testing.T) {
	h, f := newHelper(t)
	ctx := context.Background()
	if err := h.Apply(ctx, firewall.DesiredState{Generation: 20, Profiles: map[string]firewall.ProfileState{"tunnel": {}}}); err != nil {
		t.Fatal(err)
	}
	// An older push (a slow sync that read the store before a delete) must not resurrect anything.
	err := h.Apply(ctx, firewall.DesiredState{Generation: 10, Profiles: map[string]firewall.ProfileState{"tunnel": {Static: []string{"203.0.113.7"}}}})
	if err == nil || len(f.Set("st_tunnel_v4")) != 0 {
		t.Fatalf("stale push applied: %v %v", err, f.Set("st_tunnel_v4"))
	}
}

func get(t *testing.T, srv *httptest.Server, path, tok string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	if tok != "" {
		req.Header.Set("Authorization", tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestHTTPAuthAndStates(t *testing.T) {
	h, f := newHelper(t)
	srv := httptest.NewServer(h.Handler())
	defer srv.Close()

	for _, tok := range []string{"", "Bearer nope"} {
		if st := get(t, srv, "/v1/status", tok); st != http.StatusUnauthorized {
			t.Fatalf("token %q: status %d", tok, st)
		}
	}
	// No table yet: healthz must say so (every protected port is open).
	if st := get(t, srv, "/healthz", ""); st != http.StatusServiceUnavailable {
		t.Fatalf("healthz without a table: %d", st)
	}

	u, _ := url.Parse(srv.URL)
	c := firewall.NewClient(u, h.Token)
	ctx := context.Background()
	res, err := c.Push(ctx, firewall.DesiredState{Generation: 3, Profiles: map[string]firewall.ProfileState{"tunnel": {Static: []string{"203.0.113.0/24"}}}})
	if err != nil || res.Generation != 3 || res.Error != "" {
		t.Fatalf("push: %+v %v", res, err)
	}
	n := f.Count()
	_, err = c.Push(ctx, firewall.DesiredState{Generation: 4, Profiles: map[string]firewall.ProfileState{"tunnel": {Static: []string{"0.0.0.0/0"}}}})
	var re *firewall.RemoteError
	if !errors.As(err, &re) || re.Code != "invalid_state" || re.Status != http.StatusUnprocessableEntity || f.Count() != n {
		t.Fatalf("broad range: %v (scripts %d→%d)", err, n, f.Count())
	}
	_, err = c.Push(ctx, firewall.DesiredState{Generation: 1})
	if !errors.As(err, &re) || re.Code != "stale" || re.Status != http.StatusConflict {
		t.Fatalf("stale push: %v", err)
	}
	f.Fail = errors.New("boom")
	_, err = c.Push(ctx, firewall.DesiredState{Generation: 5})
	if !errors.As(err, &re) || re.Code != "nft" {
		t.Fatalf("nft failure: %v", err)
	}
	f.Fail = nil

	f.Put("sn_tunnel_v4", "192.0.2.9 timeout 4000s")
	f.Put("kn_tunnel_v4", "198.51.100.5 timeout 120s")
	f.Counter("ct_tunnel", 42)
	st, err := c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(st)
	if !st.TablePresent || !st.TableCurrent || st.Mode != firewall.ModeEnforce || len(st.Profiles) != 2 {
		t.Fatalf("status: %s", b)
	}
	tp := st.Profiles[0]
	if tp.Name != "tunnel" || tp.Blocked != 42 || len(tp.Static) != 1 || tp.Static[0] != "203.0.113.0/24" ||
		len(tp.BlockedFor) != 1 || !strings.HasPrefix(tp.BlockedFor[0], "192.0.2.9") || len(tp.Temporary) != 1 {
		t.Fatalf("tunnel profile: %s", b)
	}
}

func TestOnlyAllowedSourcesReachTheAPI(t *testing.T) {
	h, _ := newHelper(t)
	h.AllowFrom = []netip.Addr{netip.MustParseAddr("172.29.0.10")}
	_ = h.Ensure(context.Background())
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://172.29.0.1:9092/v1/status", nil)
	req.RemoteAddr = "172.30.0.5:41234" // another container (e.g. guacd)
	req.Header.Set("Authorization", "Bearer "+string(h.Token))
	h.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("other container: %d", rec.Code)
	}
	for _, src := range []string{"172.29.0.10:5555", "127.0.0.1:5555"} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "http://172.29.0.1:9092/v1/status", nil)
		req.RemoteAddr = src
		req.Header.Set("Authorization", "Bearer "+string(h.Token))
		h.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", src, rec.Code)
		}
	}
}

// The container healthcheck comes from whatever host address the kernel picks
// (on Docker Desktop, the VM's primary address): /healthz must answer it.
func TestHealthzIgnoresTheSourceCheck(t *testing.T) {
	h, _ := newHelper(t)
	h.AllowFrom = []netip.Addr{netip.MustParseAddr("172.29.0.10")}
	_ = h.Ensure(context.Background())
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://172.29.0.1:9092/healthz", nil)
	req.RemoteAddr = "192.168.65.3:40000"
	h.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz from a host address: %d", rec.Code)
	}
}

func TestTempEntriesUseRemainingTime(t *testing.T) {
	h, f := newHelper(t)
	now := time.Unix(1_800_000_000, 0)
	h.Now = func() time.Time { return now }
	if err := h.Apply(context.Background(), firewall.DesiredState{Profiles: map[string]firewall.ProfileState{
		"tunnel": {Temp: []firewall.TempEntry{{Addr: "198.51.100.5", ExpiresAt: now.Add(90 * time.Second)}}}}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.Last(), "198.51.100.5 timeout 90s") {
		t.Fatalf("temp entry:\n%s", f.Last())
	}
}
