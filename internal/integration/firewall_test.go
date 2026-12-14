// Host firewall allowlist end to end in-process: the real API, the real
// rh-firewall helper (HTTP), and an in-memory nft.
//
// @kind:integration
// @feature:firewall
package integration

import (
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/firewall/firewalltest"
)

const fwToken = "0ddba11c0ffee0ddba11c0ffee0ddba11c0ffee0ddba11c0ffee"

func startWithFirewall(t *testing.T) (*harness, *firewalltest.NFT) {
	t.Helper()
	nft := firewalltest.New()
	ps, err := firewall.ParseProfiles("tunnel=tcp/2222;admin-ssh=tcp/22")
	if err != nil {
		t.Fatal(err)
	}
	aa, _ := firewall.ParseCIDRList("198.51.100.10")
	helper := &firewall.Helper{Spec: firewall.TableSpec{Profiles: ps, AlwaysAllow: aa, Mode: firewall.ModeMonitor}, NFT: nft, Token: []byte(fwToken)}
	srv := httptest.NewServer(helper.Handler())
	t.Cleanup(srv.Close)
	return startWith(t, map[string]string{"RH_FIREWALL_URL": srv.URL, "RH_FIREWALL_TOKEN": fwToken}), nft
}

type fwEntry struct {
	Data struct {
		ID, CIDR, Label, State, ETag string
		Profiles                     []string
	}
}

// waitSet waits until the helper's set holds want (sync runs as a job).
func waitSet(t *testing.T, nft *firewalltest.NFT, set string, want []string) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if slices.Equal(nft.Set(set), want) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("set %s = %v, want %v", set, nft.Set(set), want)
}

func TestFirewallAllowlistLifecycle(t *testing.T) {
	h, nft := startWithFirewall(t)

	var st struct {
		Data struct {
			Configured, Reachable bool
			Mode                  string
			AlwaysAllow           []string `json:"always_allow"`
			Profiles              []struct{ Name string }
		}
	}
	h.do("GET", "/api/v1/firewall", nil, 200, &st)
	if !st.Data.Configured || !st.Data.Reachable || st.Data.Mode != "monitor" || len(st.Data.Profiles) != 2 || len(st.Data.AlwaysAllow) != 1 {
		t.Fatalf("status: %+v", st.Data)
	}

	var e fwEntry
	h.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "203.0.113.9/24", "profiles": []string{"tunnel"}, "label": "Ada home"}, 201, &e)
	if e.Data.CIDR != "203.0.113.0/24" || e.Data.State != "active" {
		t.Fatalf("entry: %+v", e.Data)
	}
	waitSet(t, nft, "st_tunnel_v4", []string{"203.0.113.0/24"})

	// Duplicates, broad ranges, unknown profiles: refused with field errors.
	h.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "203.0.113.0/24", "profiles": []string{"tunnel"}, "label": "again"}, 400, nil)
	h.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "10.0.0.0/8", "profiles": []string{"tunnel"}, "label": "wide"}, 400, nil)
	h.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "203.0.113.50", "profiles": []string{"mail"}, "label": "x"}, 400, nil)
	h.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "203.0.113.50", "profiles": []string{"tunnel"}, "label": "x",
		"expires_at": time.Now().Add(-time.Hour)}, 400, nil)

	// PATCH needs If-Match; widen to both profiles.
	h.do("PATCH", "/api/v1/firewall/entries/"+e.Data.ID, map[string]any{"profiles": []string{"tunnel", "admin-ssh"}}, 428, nil)
	h.do("PATCH", "/api/v1/firewall/entries/"+e.Data.ID, map[string]any{"profiles": []string{"tunnel", "admin-ssh"}}, 200, nil, "If-Match", e.Data.ETag)
	waitSet(t, nft, "st_admin_ssh_v4", []string{"203.0.113.0/24"})
	h.do("PATCH", "/api/v1/firewall/entries/"+e.Data.ID, map[string]any{"label": "stale"}, 412, nil, "If-Match", e.Data.ETag)

	// Delete removes it from the host.
	h.do("DELETE", "/api/v1/firewall/entries/"+e.Data.ID, nil, 204, nil)
	waitSet(t, nft, "st_tunnel_v4", []string{})
	waitSet(t, nft, "st_admin_ssh_v4", []string{})
	for _, ev := range []string{"firewall.entry_create", "firewall.entry_update", "firewall.entry_delete"} {
		if !auditHas(t, h, ev, "success") {
			t.Errorf("no %s audit record", ev)
		}
	}
}

func TestFirewallDeviceEntriesFollowTheDevice(t *testing.T) {
	h, nft := startWithFirewall(t)
	var grp struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Ops"}, 201, &grp)
	devID := enrollOnline(t, h, grp.Data.ID)

	h.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "192.0.2.44", "profiles": []string{"tunnel"}, "label": "laptop", "device_id": devID}, 201, nil)
	waitSet(t, nft, "st_tunnel_v4", []string{"192.0.2.44"})

	// A disabled device's entries are not applied; enabling restores them.
	h.do("POST", "/api/v1/devices/"+devID+"/disable", nil, 200, nil)
	h.do("POST", "/api/v1/firewall/sync", nil, 200, nil)
	waitSet(t, nft, "st_tunnel_v4", []string{})
	h.do("POST", "/api/v1/devices/"+devID+"/enable", nil, 200, nil)
	h.do("POST", "/api/v1/firewall/sync", nil, 200, nil)
	waitSet(t, nft, "st_tunnel_v4", []string{"192.0.2.44"})

	// Deleting the device deletes its entries.
	h.do("DELETE", "/api/v1/devices/"+devID, nil, 204, nil)
	h.do("POST", "/api/v1/firewall/sync", nil, 200, nil)
	waitSet(t, nft, "st_tunnel_v4", []string{})
	var list struct{ Data []any }
	h.do("GET", "/api/v1/firewall/entries", nil, 200, &list)
	if len(list.Data) != 0 {
		t.Fatalf("entries left after device delete: %v", list.Data)
	}
}

func TestFirewallDeniedPaths(t *testing.T) {
	h, _ := startWithFirewall(t)
	var ops, other struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Ops"}, 201, &ops)
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Other"}, 201, &other)
	var mine, theirs, named fwEntry
	h.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "203.0.113.1", "profiles": []string{"tunnel"}, "label": "ops office", "group_id": ops.Data.ID}, 201, &mine)
	h.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "203.0.113.2", "profiles": []string{"tunnel"}, "label": "other office", "group_id": other.Data.ID}, 201, &theirs)
	h.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "203.0.113.3", "profiles": []string{"admin-ssh"}, "label": "admin"}, 201, &named)

	var op, viewer struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops.Data.ID}}, 201, &op)
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "role": "viewer", "group_ids": []string{ops.Data.ID}}, 201, &viewer)
	opH, vH := h.as(op.Data.ID), h.as(viewer.Data.ID)

	// Operators read their own groups' entries only; others are 404, never 403.
	var list struct{ Data []struct{ ID string } }
	opH.do("GET", "/api/v1/firewall/entries", nil, 200, &list)
	if len(list.Data) != 1 || list.Data[0].ID != mine.Data.ID {
		t.Fatalf("operator sees %+v", list.Data)
	}
	opH.do("GET", "/api/v1/firewall/entries/"+mine.Data.ID, nil, 200, nil)
	opH.do("GET", "/api/v1/firewall/entries/"+theirs.Data.ID, nil, 404, nil)
	opH.do("GET", "/api/v1/firewall/entries/"+named.Data.ID, nil, 404, nil)

	// Operators cannot change anything; viewers cannot even read.
	opH.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "203.0.113.9", "profiles": []string{"tunnel"}, "label": "x", "group_id": ops.Data.ID}, 403, nil)
	opH.do("PATCH", "/api/v1/firewall/entries/"+mine.Data.ID, map[string]any{"label": "x"}, 403, nil, "If-Match", mine.Data.ETag)
	opH.do("DELETE", "/api/v1/firewall/entries/"+mine.Data.ID, nil, 403, nil)
	opH.do("POST", "/api/v1/firewall/sync", nil, 403, nil)
	vH.do("GET", "/api/v1/firewall/entries", nil, 403, nil)
	vH.do("GET", "/api/v1/firewall", nil, 403, nil)

	// Operators get the status without the admin-only details.
	var st struct {
		Data struct {
			Address     string
			AlwaysAllow []string `json:"always_allow"`
		}
	}
	opH.do("GET", "/api/v1/firewall", nil, 200, &st)
	if st.Data.Address != "" || len(st.Data.AlwaysAllow) != 0 {
		t.Fatalf("operator saw admin-only status fields: %+v", st.Data)
	}
	if !auditHas(t, h, "authz.denied", "denied") {
		t.Error("denials not audited")
	}
}

func TestFirewallGroupDeleteAndEditChecks(t *testing.T) {
	h, nft := startWithFirewall(t)
	var grp struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Contractors"}, 201, &grp)
	var e struct {
		Data struct {
			ID, ETag string
			Applied  *bool
		}
	}
	h.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "203.0.113.0/24", "profiles": []string{"tunnel"}, "label": "office", "group_id": grp.Data.ID}, 201, &e)
	if e.Data.Applied == nil || !*e.Data.Applied {
		t.Fatalf("applied = %v, want true", e.Data.Applied)
	}
	h.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "198.51.100.9", "profiles": []string{"tunnel"}, "label": "other", "group_id": grp.Data.ID}, 201, nil)
	waitSet(t, nft, "st_tunnel_v4", []string{"198.51.100.9", "203.0.113.0/24"})

	// Editing one entry onto another's address is a duplicate; expiry and no_expiry together are refused.
	h.do("PATCH", "/api/v1/firewall/entries/"+e.Data.ID, map[string]any{"cidr": "198.51.100.9"}, 400, nil, "If-Match", e.Data.ETag)
	h.do("PATCH", "/api/v1/firewall/entries/"+e.Data.ID, map[string]any{"expires_at": time.Now().Add(time.Hour), "no_expiry": true}, 400, nil, "If-Match", e.Data.ETag)

	// Deleting the group ends its access on the host at once.
	h.do("DELETE", "/api/v1/groups/"+grp.Data.ID, nil, 204, nil)
	waitSet(t, nft, "st_tunnel_v4", []string{})
	var list struct{ Data []any }
	h.do("GET", "/api/v1/firewall/entries", nil, 200, &list)
	if len(list.Data) != 0 {
		t.Fatalf("group entries left after group delete: %v", list.Data)
	}
}

func TestFirewallOffAnswers503(t *testing.T) {
	h := start(t)
	var st struct{ Data struct{ Configured bool } }
	h.do("GET", "/api/v1/firewall", nil, 200, &st)
	if st.Data.Configured {
		t.Fatal("configured without RH_FIREWALL_URL")
	}
	h.do("POST", "/api/v1/firewall/entries", map[string]any{"cidr": "203.0.113.1", "profiles": []string{"tunnel"}, "label": "x"}, 503, nil)
}
