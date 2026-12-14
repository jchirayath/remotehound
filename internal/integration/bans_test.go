// Automatic bans end to end in-process: real wrong-code signals through the
// enrollment API, tunnel/knock signals through the firewall service, the real
// rh-firewall helper (HTTP) and an in-memory nft.
//
// @kind:integration
// @feature:firewall @feature:notifications
package integration

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/firewall/firewalltest"
	"github.com/jchirayath/remotehound/internal/model"
)

// banned reports whether set holds addr (elements carry " timeout Ns").
func banned(nft *firewalltest.NFT, set, addr string) bool {
	for _, e := range nft.Set(set) {
		if e == addr || strings.HasPrefix(e, addr+" ") {
			return true
		}
	}
	return false
}

func wrongCodesFrom(t *testing.T, h *harness, ip string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		h.do("POST", "/api/v1/enroll", map[string]any{"code": "zzzzzz", "public_key": "x"}, 404, nil, "X-Forwarded-For", ip)
	}
}

type banList struct {
	Data []struct {
		ID, Addr, Reason, Counts string
		Offenses                 int       `json:"offences"`
		ExpiresAt                time.Time `json:"expires_at"`
	}
}

func TestAutomaticBansLifecycle(t *testing.T) {
	h, nft := startWithFirewallBehindProxy(t, map[string]string{"RH_SMTP_HOST": "mail.invalid", "RH_SMTP_FROM": "RemoteHound <rh@example.com>"})
	m := &capMailer{}
	h.app.Notifier.Mailer = m
	fw := h.app.Firewall
	ctx := context.Background()

	// Off by default: ten wrong codes ban nobody.
	wrongCodesFrom(t, h, "203.0.113.65", 10)
	if err := fw.ProcessBans(ctx); err != nil {
		t.Fatal(err)
	}
	var bl banList
	h.do("GET", "/api/v1/firewall/bans", nil, 200, &bl)
	if len(bl.Data) != 0 {
		t.Fatalf("bans with the setting off: %+v", bl.Data)
	}

	// Validation, then on.
	patchSettings(t, h, map[string]any{"firewall_ban_tunnel_failures": 2}, 400)
	patchSettings(t, h, map[string]any{"firewall_ban_minutes": 120, "firewall_ban_repeat_minutes": 60}, 400)
	patchSettings(t, h, map[string]any{"firewall_ban_repeat_minutes": 20000}, 400)
	patchSettings(t, h, map[string]any{"firewall_auto_ban": true}, 200)

	// An allowlisted address (a device's own) is never banned unless an admin opts in.
	h.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "203.0.113.70", "profiles": []string{"tunnel"}, "label": "Ada home"}, 201, nil)
	for i := 0; i < 10; i++ {
		fw.Signal(firewall.SignalTunnelAuth, "203.0.113.70")
		fw.Signal(firewall.SignalTunnelAuth, "198.51.100.10") // break-glass: never
	}
	// Ten wrong codes over HTTPS from one address: banned on every protected port.
	wrongCodesFrom(t, h, "203.0.113.66", 10)
	if err := fw.ProcessBans(ctx); err != nil {
		t.Fatal(err)
	}
	for _, set := range []string{"bn_tunnel_v4", "bn_admin_ssh_v4"} {
		if !banned(nft, set, "203.0.113.66") || banned(nft, set, "203.0.113.70") || banned(nft, set, "198.51.100.10") {
			t.Fatalf("%s = %v", set, nft.Set(set))
		}
	}
	h.do("GET", "/api/v1/firewall/bans", nil, 200, &bl)
	if len(bl.Data) != 1 || bl.Data[0].Addr != "203.0.113.66" || bl.Data[0].Reason != model.BanWrongCodes || bl.Data[0].Offenses != 1 ||
		time.Until(bl.Data[0].ExpiresAt) < 59*time.Minute || time.Until(bl.Data[0].ExpiresAt) > 61*time.Minute {
		t.Fatalf("bans: %+v", bl.Data)
	}
	first := bl.Data[0].ID
	var st struct {
		Data struct {
			AutoBan  bool `json:"auto_ban"`
			Profiles []struct {
				Name   string
				Banned int
			}
		}
	}
	h.do("GET", "/api/v1/firewall", nil, 200, &st)
	if !st.Data.AutoBan || st.Data.Profiles[0].Banned != 1 {
		t.Fatalf("status: %+v", st.Data)
	}
	if !auditHas(t, h, "firewall.ban", "success") {
		t.Fatal("ban not audited")
	}

	// Opting in to banning allowlisted addresses: now it is banned.
	patchSettings(t, h, map[string]any{"firewall_ban_allowlisted": true}, 200)
	for i := 0; i < 10; i++ {
		fw.Signal(firewall.SignalTunnelAuth, "203.0.113.70")
	}
	_ = fw.ProcessBans(ctx)
	if !banned(nft, "bn_tunnel_v4", "203.0.113.70") {
		t.Fatalf("opted-in allowlisted address not banned: %v", nft.Set("bn_tunnel_v4"))
	}

	// A repeat offender: the first ban ran out; the next one lasts the repeat duration (24 h).
	if err := h.app.Store.Update(func(s *model.State) error {
		s.FirewallBans[first].ExpiresAt = time.Now().Add(-time.Minute)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// (The enrollment limiter now pauses this address for a minute, so the next
	// failures arrive as tunnel signals.)
	for i := 0; i < 10; i++ {
		fw.Signal(firewall.SignalTunnelAuth, "203.0.113.66")
	}
	_ = fw.ProcessBans(ctx)
	h.do("GET", "/api/v1/firewall/bans", nil, 200, &bl)
	var rep *struct {
		ID, Addr, Reason, Counts string
		Offenses                 int       `json:"offences"`
		ExpiresAt                time.Time `json:"expires_at"`
	}
	for i := range bl.Data {
		if bl.Data[i].Addr == "203.0.113.66" {
			rep = &bl.Data[i]
		}
	}
	if rep == nil || rep.Offenses != 2 || time.Until(rep.ExpiresAt) < 23*time.Hour {
		t.Fatalf("repeat ban: %+v", rep)
	}

	// The security digest lists the bans.
	if err := h.app.Notifier.Digest(ctx); err != nil {
		t.Fatal(err)
	}
	if got := m.all(); len(got) == 0 || !strings.Contains(got[len(got)-1].body, "Addresses banned automatically") || !strings.Contains(got[len(got)-1].body, "203.0.113.66") {
		t.Fatalf("digest: %+v", got)
	}

	// Unban: lifted on the host at once, audited.
	h.do("DELETE", "/api/v1/firewall/bans/"+rep.ID, nil, 204, nil)
	if banned(nft, "bn_tunnel_v4", "203.0.113.66") {
		t.Fatalf("still banned after unban: %v", nft.Set("bn_tunnel_v4"))
	}
	h.do("DELETE", "/api/v1/firewall/bans/"+rep.ID, nil, 404, nil)
	if !auditHas(t, h, "firewall.unban", "success") {
		t.Fatal("unban not audited")
	}
}

// Knock signals carry spoofable UDP source addresses: a flood naming a
// victim must not ban the victim on its own.
func TestSpoofedKnockFloodDoesNotBanAVictim(t *testing.T) {
	h, nft := startWithFirewallBehindProxy(t, nil)
	patchSettings(t, h, map[string]any{"firewall_auto_ban": true}, 200)
	fw := h.app.Firewall
	for i := 0; i < 500; i++ {
		fw.Signal(firewall.SignalKnock, "198.51.100.77")
	}
	_ = fw.ProcessBans(context.Background())
	if banned(nft, "bn_tunnel_v4", "198.51.100.77") {
		t.Fatal("a knock flood alone banned its (spoofable) source")
	}
	// With TCP evidence from the same address (three wrong codes over HTTPS), it is banned.
	wrongCodesFrom(t, h, "198.51.100.77", 3)
	fw.Signal(firewall.SignalKnock, "198.51.100.77")
	_ = fw.ProcessBans(context.Background())
	var bl banList
	h.do("GET", "/api/v1/firewall/bans", nil, 200, &bl)
	if len(bl.Data) != 1 || bl.Data[0].Reason != model.BanKnockTCP {
		t.Fatalf("bans: %+v", bl.Data)
	}
}

func TestBansDeniedPaths(t *testing.T) {
	h, _ := startWithFirewallBehindProxy(t, nil)
	patchSettings(t, h, map[string]any{"firewall_auto_ban": true}, 200)
	wrongCodesFrom(t, h, "203.0.113.66", 10)
	_ = h.app.Firewall.ProcessBans(context.Background())
	var bl banList
	h.do("GET", "/api/v1/firewall/bans", nil, 200, &bl)
	if len(bl.Data) != 1 {
		t.Fatalf("bans: %+v", bl.Data)
	}
	var grp, op, viewer struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Ops"}, 201, &grp)
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{grp.Data.ID}}, 201, &op)
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "role": "viewer", "group_ids": []string{grp.Data.ID}}, 201, &viewer)
	for _, u := range []*harness{h.as(op.Data.ID), h.as(viewer.Data.ID)} {
		u.do("GET", "/api/v1/firewall/bans", nil, 403, nil)
		u.do("DELETE", "/api/v1/firewall/bans/"+bl.Data[0].ID, nil, 403, nil)
		var st struct{ Data struct{ ETag string } }
		h.do("GET", "/api/v1/settings", nil, 200, &st)
		u.do("PATCH", "/api/v1/settings", map[string]any{"firewall_auto_ban": false}, 403, nil, "If-Match", st.Data.ETag)
	}
	h.do("GET", "/api/v1/firewall/bans", nil, 200, &bl)
	if len(bl.Data) != 1 {
		t.Fatal("a non-admin lifted a ban")
	}
}
