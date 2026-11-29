package notify

// @feature:notifications @feature:devices

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
)

func TestNewAddressIsMailedUnderTheHourlyCap(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	ev := func(ip string) audit.Event {
		return audit.Event{Event: "device.new_address", Outcome: audit.Success, Resource: "device:dev_ada", Attrs: map[string]any{"client_ip": ip, "previous_ip": "203.0.113.7"}}
	}
	n.OnAudit(ev("198.51.100.5"))
	_ = n.SendQueued(context.Background())
	if len(m.msgs) != 1 || !strings.Contains(m.msgs[0].subject, "Device connected from a new address: Ada laptop (device:dev_ada) from 198.51.100.5") ||
		!strings.Contains(m.msgs[0].body, "Previous address: 203.0.113.7") || !strings.Contains(m.msgs[0].body, "https://rh.example.com/devices/dev_ada") {
		t.Fatalf("e-mails: %+v", m.msgs)
	}
	// A flood of new addresses (a roaming device, or many devices) shares the cap.
	for i := 0; i < instantPerHour+5; i++ {
		n.OnAudit(ev("192.0.2." + strconv.Itoa(i)))
	}
	_ = n.SendQueued(context.Background())
	if len(m.msgs) != instantPerHour {
		t.Fatalf("instant e-mails = %d, want the cap %d", len(m.msgs), instantPerHour)
	}
	_ = n.Digest(context.Background())
	if last := m.msgs[len(m.msgs)-1]; !strings.Contains(last.body, "(devices 6)") {
		t.Fatalf("digest: %+v", last)
	}
}
