package firewall_test

// Auto-knock (ADR-0006): the device-owned credential made at enrollment.
//
// @feature:firewall

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/firewall/firewalltest"
	"github.com/jchirayath/remotehound/internal/model"
)

type plainSealer struct{ fail bool }

func (p plainSealer) Seal(plain, aad string) (string, error) {
	if p.fail {
		return "", errors.New("sealing failed")
	}
	return "sealed:" + aad + ":" + plain, nil
}
func (plainSealer) Open(sealed, aad string) (string, error) {
	return strings.TrimPrefix(sealed, "sealed:"+aad+":"), nil
}

// knockService is a Service talking to a real helper (fake nft) over HTTP.
func knockService(t *testing.T, profiles string, knock *firewall.KnockLog) *firewall.Service {
	t.Helper()
	ps, err := firewall.ParseProfiles(profiles)
	if err != nil {
		t.Fatal(err)
	}
	tok := []byte("tok-0123456789abcdef0123456789abcdef")
	h := &firewall.Helper{Spec: firewall.TableSpec{Profiles: ps, Mode: firewall.ModeEnforce}, NFT: firewalltest.New(), Token: tok, Knocks: knock}
	srv := httptest.NewServer(h.Handler())
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return &firewall.Service{Client: firewall.NewClient(u, tok), Secrets: plainSealer{}}
}

func TestPlanAutoKnockOnlyWhenKnockingIsOnAndAProfileHoldsTheTunnelPort(t *testing.T) {
	ctx := context.Background()
	on := &firewall.KnockLog{Base: 40000, Range: 1024}

	s := knockService(t, "tunnel=tcp/2222;admin-ssh=tcp/22", on)
	p, ok := s.PlanAutoKnock(ctx, "rh.example.com", 2222)
	if !ok || !p.Knock.Valid() || p.Knock.Base != 40000 || p.Knock.Range != 1024 || p.Knock.Host != "rh.example.com" ||
		strings.Join(p.Profiles, ",") != "tunnel" || !strings.HasPrefix(p.Sealed, "sealed:knock/"+p.Knock.ID+":") {
		t.Fatalf("plan: %+v %v", p, ok)
	}
	// Whatever profile is exactly the tunnel port, not only one named "tunnel".
	s = knockService(t, "devices=tcp/2222;admin-ssh=tcp/22", on)
	if p, ok := s.PlanAutoKnock(ctx, "rh.example.com", 2222); !ok || strings.Join(p.Profiles, ",") != "devices" {
		t.Fatalf("profile holding the port: %+v %v", p, ok)
	}
	// A profile that ALSO covers other ports is never granted automatically
	// (an auto credential must open the tunnel port only): auto-knock is off.
	s = knockService(t, "tunnel=tcp/2222,tcp/22", on)
	if p, ok := s.PlanAutoKnock(ctx, "rh.example.com", 2222); ok {
		t.Fatalf("a mixed profile was granted automatically: %+v", p)
	}
	// None holds it: a profile named tunnel is the fallback, else nothing.
	s = knockService(t, "tunnel=tcp/2200;admin-ssh=tcp/22", on)
	if p, ok := s.PlanAutoKnock(ctx, "rh.example.com", 2222); !ok || strings.Join(p.Profiles, ",") != "tunnel" {
		t.Fatalf("tunnel fallback: %+v %v", p, ok)
	}

	for name, svc := range map[string]*firewall.Service{
		"knocking off":      knockService(t, "tunnel=tcp/2222", nil),
		"no tunnel profile": knockService(t, "admin-ssh=tcp/22", on),
		"not configured":    {Secrets: plainSealer{}},
	} {
		if p, ok := svc.PlanAutoKnock(ctx, "rh.example.com", 2222); ok || p != nil {
			t.Errorf("%s: planned %+v", name, p)
		}
	}
	s = knockService(t, "tunnel=tcp/2222", on)
	s.Secrets = plainSealer{fail: true}
	if _, ok := s.PlanAutoKnock(ctx, "rh.example.com", 2222); ok {
		t.Error("planned although the secret could not be sealed")
	}
	// The host goes into a shell literal: anything but a host name is refused.
	s = knockService(t, "tunnel=tcp/2222", on)
	for _, host := range []string{"", "rh.example.com';touch /tmp/x;'", "-oProxyCommand=x", "rh example", "2001:db8::1"} {
		if _, ok := s.PlanAutoKnock(ctx, host, 2222); ok {
			t.Errorf("planned for host %q", host)
		}
	}
	// No status yet and the helper unreachable: no credential, quickly.
	dead, _ := url.Parse("http://127.0.0.1:1")
	s = &firewall.Service{Client: firewall.NewClient(dead, []byte("tok-0123456789abcdef0123456789abcdef")), Secrets: plainSealer{}}
	start := time.Now()
	if _, ok := s.PlanAutoKnock(ctx, "rh.example.com", 2222); ok || time.Since(start) > 10*time.Second {
		t.Errorf("unreachable helper: ok=%v after %v", ok, time.Since(start))
	}
}

func TestPlanAutoKnockAsksADownHelperAtMostEvery30s(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	now := time.Unix(1_800_000_000, 0)
	s := &firewall.Service{Client: firewall.NewClient(u, []byte("tok-0123456789abcdef0123456789abcdef")), Secrets: plainSealer{}, Now: func() time.Time { return now }}
	if _, ok := s.PlanAutoKnock(context.Background(), "rh.example.com", 2222); ok {
		t.Fatal("planned with a failing helper")
	}
	first := hits.Load()
	if first == 0 {
		t.Fatal("the helper was never asked")
	}
	for i := 0; i < 5; i++ {
		s.PlanAutoKnock(context.Background(), "rh.example.com", 2222)
	}
	if hits.Load() != first {
		t.Fatalf("asked a failing helper again within 30 s: %d requests after %d", hits.Load(), first)
	}
	now = now.Add(31 * time.Second)
	s.PlanAutoKnock(context.Background(), "rh.example.com", 2222)
	if hits.Load() == first {
		t.Fatal("never asked again after 30 s")
	}
}

func TestAutoKnockPlanMatchesOnlyItsHostAndPort(t *testing.T) {
	var nilPlan *firewall.AutoKnock
	p := &firewall.AutoKnock{Knock: firewall.DeviceKnock{Host: "rh.example.com"}, SSHPort: 2222}
	if nilPlan.For("rh.example.com", 2222) || !p.For("rh.example.com", 2222) || p.For("rh.example.com", 2223) || p.For("other.example.com", 2222) {
		t.Fatal("For")
	}
}

func TestDeviceKnockAllowList(t *testing.T) {
	good := firewall.DeviceKnock{ID: "kn_abcdefgh12", Secret: strings.Repeat("ab", 32), Base: 40000, Range: 1024, Host: "rh.example.com"}
	if !good.Valid() {
		t.Fatal("good credential refused")
	}
	for name, mut := range map[string]func(*firewall.DeviceKnock){
		"id":          func(k *firewall.DeviceKnock) { k.ID = "kn_x;rm" },
		"short id":    func(k *firewall.DeviceKnock) { k.ID = "kn_abc" },
		"secret":      func(k *firewall.DeviceKnock) { k.Secret = strings.Repeat("AB", 32) },
		"secret len":  func(k *firewall.DeviceKnock) { k.Secret = strings.Repeat("ab", 31) },
		"secret meta": func(k *firewall.DeviceKnock) { k.Secret = "$(id)" + strings.Repeat("a", 59) },
		"host":        func(k *firewall.DeviceKnock) { k.Host = "a'b" },
		"range low":   func(k *firewall.DeviceKnock) { k.Range = 63 },
		"range high":  func(k *firewall.DeviceKnock) { k.Range = 4097 },
		"base zero":   func(k *firewall.DeviceKnock) { k.Base = 0 },
		"past 65535":  func(k *firewall.DeviceKnock) { k.Base = 65000 },
	} {
		k := good
		mut(&k)
		if k.Valid() {
			t.Errorf("%s: accepted %+v", name, k)
		}
	}
}

func TestApplyAutoKnockRotatesTheDevicesOwnCredentialOnly(t *testing.T) {
	st := model.NewState()
	now := time.Now().UTC()
	st.KnockCreds["kn_oldauto0001"] = &model.KnockCredential{Meta: model.Meta{ID: "kn_oldauto0001"}, DeviceID: "dev_ada001", Auto: true}
	st.KnockCreds["kn_manual00001"] = &model.KnockCredential{Meta: model.Meta{ID: "kn_manual00001"}, DeviceID: "dev_ada001"}
	st.KnockCreds["kn_otherdev001"] = &model.KnockCredential{Meta: model.Meta{ID: "kn_otherdev001"}, DeviceID: "dev_other1", Auto: true}
	st.KnockOpenings["ko_1"] = &model.KnockOpening{ID: "ko_1", CredID: "kn_oldauto0001", Addr: "203.0.113.7", ExpiresAt: now.Add(time.Hour)}
	st.KnockOpenings["ko_2"] = &model.KnockOpening{ID: "ko_2", CredID: "kn_otherdev001", Addr: "198.51.100.9", ExpiresAt: now.Add(time.Hour)}

	p := &firewall.AutoKnock{Knock: firewall.DeviceKnock{ID: "kn_newauto0001", Secret: strings.Repeat("cd", 32), Base: 40000, Range: 1024, Host: "rh.example.com"},
		Sealed: "sealed", Profiles: []string{"tunnel"}}
	replaced, ok := p.Apply(st, "dev_ada001", "Ada laptop", now)
	if !ok || strings.Join(replaced, ",") != "kn_oldauto0001" {
		t.Fatalf("apply: %v %v", replaced, ok)
	}
	kc := st.KnockCreds["kn_newauto0001"]
	if kc == nil || !kc.Auto || kc.DeviceID != "dev_ada001" || kc.Label != "Ada laptop (watchdog)" || kc.Sealed != "sealed" ||
		kc.OpenSeconds != firewall.DefaultOpenSeconds || kc.CreatedBy != "enrolment" || strings.Join(kc.Profiles, ",") != "tunnel" {
		t.Fatalf("stored: %+v", kc)
	}
	if st.KnockCreds["kn_oldauto0001"] != nil {
		t.Error("the previous auto credential was kept")
	}
	if st.KnockCreds["kn_manual00001"] == nil || st.KnockCreds["kn_otherdev001"] == nil {
		t.Error("a manual credential or another device's credential was removed")
	}
	if st.KnockOpenings["ko_1"].CredID != "kn_newauto0001" || st.KnockOpenings["ko_2"].CredID != "kn_otherdev001" {
		t.Errorf("openings: %+v %+v", st.KnockOpenings["ko_1"], st.KnockOpenings["ko_2"])
	}
	// The secret itself is never stored.
	for _, c := range st.KnockCreds {
		if strings.Contains(c.Sealed, strings.Repeat("cd", 32)) {
			t.Error("plain secret in the store")
		}
	}
}

func TestApplyAutoKnockFullTableChangesNothing(t *testing.T) {
	st := model.NewState()
	for i := 0; i < firewall.MaxKnockCreds; i++ {
		id := fmt.Sprintf("kn_fill%08d", i)
		st.KnockCreds[id] = &model.KnockCredential{Meta: model.Meta{ID: id}}
	}
	p := &firewall.AutoKnock{Knock: firewall.DeviceKnock{ID: "kn_newauto0001"}, Profiles: []string{"tunnel"}}
	if _, ok := p.Apply(st, "dev_ada001", "Ada", time.Now()); ok || st.KnockCreds["kn_newauto0001"] != nil {
		t.Fatal("stored past the limit")
	}
	// A rotation frees its own slot.
	st.KnockCreds["kn_fill00000000"].Auto, st.KnockCreds["kn_fill00000000"].DeviceID = true, "dev_ada001"
	if _, ok := p.Apply(st, "dev_ada001", "Ada", time.Now()); !ok || len(st.KnockCreds) != firewall.MaxKnockCreds {
		t.Fatalf("rotation at the limit: ok=%v n=%d", ok, len(st.KnockCreds))
	}
}
