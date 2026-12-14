// "Device connected from a new address" alerts end to end in-process: the
// real enrollment and tunnel login, then later logins through the device
// service's tunnel hook with other source addresses (in-process every socket
// comes from 127.0.0.1).
//
// @kind:integration
// @feature:devices @feature:notifications
package integration

import (
	"context"
	"strings"
	"testing"

	"github.com/jchirayath/remotehound/internal/tunnel"
)

func TestNewAddressAlertsOncePerAddress(t *testing.T) {
	h, m := startWithMail(t)
	var grp struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Ops"}, 201, &grp)
	devID := enrollOnline(t, h, grp.Data.ID) // enrollment and first login from 127.0.0.1: no alert
	_ = h.app.Notifier.SendQueued(context.Background())
	if n := len(m.all()); n != 1 { // the "new device" e-mail only
		t.Fatalf("e-mails after enrollment: %d", n)
	}
	if auditHas(t, h, "device.new_address", "success") {
		t.Fatal("the first login after enrollment raised device.new_address")
	}

	// The device roams: a new address alerts once, a repeat does not.
	h.app.Devices.Connected(devID, "198.51.100.5", tunnel.Facts{})
	h.app.Devices.Connected(devID, "198.51.100.5", tunnel.Facts{})
	h.app.Devices.Connected(devID, "127.0.0.1", tunnel.Facts{})
	_ = h.app.Notifier.SendQueued(context.Background())
	got := m.all()
	if len(got) != 2 || !strings.Contains(got[1].subject, "Device connected from a new address: shared-box") ||
		!strings.Contains(got[1].body, "198.51.100.5") || !strings.Contains(got[1].body, "Previous address: 127.0.0.1") {
		t.Fatalf("e-mails: %+v", got)
	}
	var evs struct {
		Data []struct {
			Event, Resource string
			Attrs           map[string]any
		}
	}
	h.do("GET", "/api/v1/audit?event=device.new_address", nil, 200, &evs)
	if len(evs.Data) != 1 || evs.Data[0].Resource != "device:"+devID || evs.Data[0].Attrs["client_ip"] != "198.51.100.5" {
		t.Fatalf("device.new_address records: %+v", evs.Data)
	}

	// The device page lists where it was seen, newest first.
	var dev struct {
		Data struct {
			SeenAddrs []struct {
				Addr     string
				Connects int
				Enroll   bool `json:"enrol"`
			} `json:"seen_addrs"`
		}
	}
	h.do("GET", "/api/v1/devices/"+devID, nil, 200, &dev)
	if len(dev.Data.SeenAddrs) != 2 || dev.Data.SeenAddrs[0].Addr != "127.0.0.1" || !dev.Data.SeenAddrs[0].Enroll ||
		dev.Data.SeenAddrs[1].Addr != "198.51.100.5" || dev.Data.SeenAddrs[1].Connects != 2 {
		t.Fatalf("seen_addrs: %+v", dev.Data.SeenAddrs)
	}

	// Operators of another group cannot see the device (or its addresses): 404.
	var other, op struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Other"}, 201, &other)
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{other.Data.ID}}, 201, &op)
	h.as(op.Data.ID).do("GET", "/api/v1/devices/"+devID, nil, 404, nil)

	// Admins who opted out of "devices" get no new-address e-mail.
	h.do("PUT", "/api/v1/me/notifications", map[string]any{"off": []string{"devices"}}, 200, nil)
	h.app.Devices.Connected(devID, "192.0.2.77", tunnel.Facts{})
	_ = h.app.Notifier.SendQueued(context.Background())
	if n := len(m.all()); n != 2 {
		t.Fatalf("opted-out admin got %d e-mails", n)
	}
}
