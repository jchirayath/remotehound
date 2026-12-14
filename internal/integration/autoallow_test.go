// Auto-allow of the enrollment address (Settings → Host firewall) end to end
// in-process: the real API, enrollment, rh-firewall helper and an in-memory
// nft. The enrolling client's address comes from X-Forwarded-For, honored
// because the test server's peer (127.0.0.1) is a trusted proxy.
//
// @kind:integration
// @feature:firewall @feature:enroll @feature:settings
package integration

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/firewall/firewalltest"
)

func startWithFirewallBehindProxy(t *testing.T, extra map[string]string) (*harness, *firewalltest.NFT) {
	t.Helper()
	nft := firewalltest.New()
	ps, _ := firewall.ParseProfiles("tunnel=tcp/2222;admin-ssh=tcp/22")
	aa, _ := firewall.ParseCIDRList("198.51.100.10")
	helper := &firewall.Helper{Spec: firewall.TableSpec{Profiles: ps, AlwaysAllow: aa, Mode: firewall.ModeMonitor}, NFT: nft, Token: []byte(fwToken)}
	srv := httptest.NewServer(helper.Handler())
	t.Cleanup(srv.Close)
	env := map[string]string{"RH_FIREWALL_URL": srv.URL, "RH_FIREWALL_TOKEN": fwToken, "RH_TRUSTED_PROXIES": "127.0.0.1/32"}
	for k, v := range extra {
		env[k] = v
	}
	return startWith(t, env), nft
}

func patchSettings(t *testing.T, h *harness, body map[string]any, want int) {
	t.Helper()
	var st struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &st)
	h.do("PATCH", "/api/v1/settings", body, want, nil, "If-Match", st.Data.ETag)
}

// redeemFrom enrolls a new device as if the script ran at ip.
func redeemFrom(t *testing.T, h *harness, name, ip string) string {
	t.Helper()
	var enr struct{ Data struct{ Code string } }
	h.do("POST", "/api/v1/enrollments", map[string]any{"name": name}, 201, &enr)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	var res struct {
		Data struct {
			DeviceID string `json:"device_id"`
			ClientIP string `json:"client_ip"`
		}
	}
	h.do("POST", "/api/v1/enroll", map[string]any{"code": enr.Data.Code, "public_key": string(ssh.MarshalAuthorizedKey(sp)), "hostname": name, "os": "linux"},
		201, &res, "X-Forwarded-For", ip)
	if res.Data.ClientIP != ip {
		t.Fatalf("client_ip = %q, want %q (trusted proxy not honored?)", res.Data.ClientIP, ip)
	}
	return res.Data.DeviceID
}

type autoEntry struct {
	ID, CIDR, Label string
	DeviceID        string     `json:"device_id"`
	CreatedBy       string     `json:"created_by"`
	Profiles        []string   `json:"profiles"`
	ExpiresAt       *time.Time `json:"expires_at"`
}

func entriesOf(t *testing.T, h *harness, devID string) []autoEntry {
	t.Helper()
	var list struct{ Data []autoEntry }
	h.do("GET", "/api/v1/firewall/entries?device_id="+devID, nil, 200, &list)
	return list.Data
}

func TestEnrollmentAddressIsAllowlistedWhenTurnedOn(t *testing.T) {
	h, nft := startWithFirewallBehindProxy(t, nil)

	// Off by default: enrolling adds nothing.
	dev0 := redeemFrom(t, h, "ada-off", "203.0.113.40")
	if got := entriesOf(t, h, dev0); len(got) != 0 {
		t.Fatalf("entries with the setting off: %+v", got)
	}

	// Validation: days 1–365, profile must be a profile name.
	patchSettings(t, h, map[string]any{"firewall_auto_allow_days": 0}, 400)
	patchSettings(t, h, map[string]any{"firewall_auto_allow_days": 366}, 400)
	patchSettings(t, h, map[string]any{"firewall_auto_allow_profile": "Bad Name"}, 400)
	patchSettings(t, h, map[string]any{"firewall_auto_allow_enrolment": true, "firewall_auto_allow_days": 7}, 200)

	before := time.Now()
	dev := redeemFrom(t, h, "ada-laptop", "203.0.113.44")
	got := entriesOf(t, h, dev)
	if len(got) != 1 || got[0].CIDR != "203.0.113.44/32" || got[0].Label != firewall.AutoAllowLabel || got[0].CreatedBy != "system" ||
		len(got[0].Profiles) != 1 || got[0].Profiles[0] != "tunnel" || got[0].ExpiresAt == nil {
		t.Fatalf("entries: %+v", got)
	}
	if d := got[0].ExpiresAt.Sub(before); d < 7*24*time.Hour-time.Minute || d > 7*24*time.Hour+time.Minute {
		t.Fatalf("expires in %s, want 7 days", d)
	}
	waitSet(t, nft, "st_tunnel_v4", []string{"203.0.113.44"})

	// Audited as an ordinary entry_create, by the system (no user).
	var evs struct {
		Data []struct {
			UserEmail string `json:"user_email"`
			Resource  string
			Attrs     map[string]any
		}
	}
	h.do("GET", "/api/v1/audit?event=firewall.entry_create", nil, 200, &evs)
	if len(evs.Data) != 1 || evs.Data[0].UserEmail != "" || evs.Data[0].Resource != "firewall_entry:"+got[0].ID ||
		evs.Data[0].Attrs["by"] != "system" || evs.Data[0].Attrs["reason"] != "enrolment" {
		t.Fatalf("audit: %+v", evs.Data)
	}

	// Addresses that are never a remote client are skipped (here: loopback, no proxy header).
	devLocal := enrollOnline(t, h, "")
	if got := entriesOf(t, h, devLocal); len(got) != 0 {
		t.Fatalf("loopback enrollment allowlisted: %+v", got)
	}

	// A profile the helper does not have: skipped, not stored.
	patchSettings(t, h, map[string]any{"firewall_auto_allow_profile": "mail"}, 200)
	if got := entriesOf(t, h, redeemFrom(t, h, "ada-mail", "203.0.113.45")); len(got) != 0 {
		t.Fatalf("entry for an unknown profile: %+v", got)
	}

	// Deleting the device removes its enrollment-address entry from the host.
	h.do("DELETE", "/api/v1/devices/"+dev, nil, 204, nil)
	h.do("POST", "/api/v1/firewall/sync", nil, 200, nil)
	waitSet(t, nft, "st_tunnel_v4", []string{})
}

func TestAutoAllowSettingsDeniedPaths(t *testing.T) {
	h, _ := startWithFirewallBehindProxy(t, nil)
	var op struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator"}, 201, &op)
	opH := h.as(op.Data.ID)
	var st struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &st)
	opH.do("PATCH", "/api/v1/settings", map[string]any{"firewall_auto_allow_enrolment": true}, 403, nil, "If-Match", st.Data.ETag)
	var after struct {
		Data struct {
			On bool `json:"firewall_auto_allow_enrolment"`
		}
	}
	h.do("GET", "/api/v1/settings", nil, 200, &after)
	if after.Data.On {
		t.Fatal("an operator turned auto-allow on")
	}
}
