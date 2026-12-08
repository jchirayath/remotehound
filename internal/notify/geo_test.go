package notify

// @feature:notifications

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
)

// Knock and new-address e-mails say where the addresses are when IP location
// is on, and then credit DB-IP (CC BY 4.0); without it they are unchanged.
func TestMailsCarryLocationAndCredit(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	n.Locate = func(a string) string {
		return map[string]string{"198.51.100.5": "Berlin, Germany · AS3320 Deutsche Telekom AG", "203.0.113.9": "Canada"}[a]
	}
	n.OnAudit(audit.Event{Event: "firewall.knock_open", Outcome: audit.Success, Resource: "knock:kn_ada",
		Attrs: map[string]any{"addr": "198.51.100.5", "previous_addr": "203.0.113.9"}})
	n.OnAudit(audit.Event{Event: "device.new_address", Outcome: audit.Success, Resource: "device:dev_ada",
		Attrs: map[string]any{"client_ip": "198.51.100.5", "previous_ip": "203.0.113.9"}})
	n.OnAudit(audit.Event{Event: "firewall.knock_open", Outcome: audit.Success, Resource: "knock:kn_bob",
		Attrs: map[string]any{"addr": "192.0.2.77"}}) // nothing known
	if err := n.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.msgs) != 3 {
		t.Fatalf("got %d e-mails", len(m.msgs))
	}
	for _, msg := range m.msgs[:2] {
		for _, want := range []string{"Location: Berlin, Germany · AS3320 Deutsche Telekom AG", "203.0.113.9 (Canada)", "IP location by DB-IP (https://db-ip.com)"} {
			if !strings.Contains(msg.body, want) {
				t.Errorf("%q: text lacks %q:\n%s", msg.subject, want, msg.body)
			}
		}
		if !strings.Contains(msg.html, `href="https://db-ip.com"`) || !strings.Contains(msg.html, "Berlin, Germany") {
			t.Errorf("%q: HTML lacks the location or the credit link", msg.subject)
		}
	}
	if strings.Contains(m.msgs[2].body, "DB-IP") || strings.Contains(m.msgs[2].body, "Location") {
		t.Errorf("an e-mail without a location credits DB-IP:\n%s", m.msgs[2].body)
	}
}

// A knock let in from a blocked country (ADR-0014 knock bypass) says so.
func TestKnockMailFromABlockedCountry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	n.OnAudit(audit.Event{Event: "firewall.knock_open", Outcome: audit.Success, Resource: "knock:kn_ada",
		Attrs: map[string]any{"addr": "198.51.100.5", "country": "CN", "geo_blocked": true}})
	if err := n.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.msgs) != 1 || !strings.Contains(m.msgs[0].body, "from a blocked country (CN)") {
		t.Fatalf("e-mail: %+v", m.msgs)
	}
}
