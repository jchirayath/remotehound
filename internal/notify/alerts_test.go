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

func TestPasskeyLoginTurnedOnIsMailed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	ev := audit.Event{Event: "device.login_enable", Outcome: audit.Denied, Resource: "device:dev_ada", Attrs: map[string]any{"account": "ada", "who": "admins"}}
	n.OnAudit(ev) // refused: nothing changed, nothing to say
	ev.Outcome = audit.Success
	n.OnAudit(ev)
	_ = n.SendQueued(context.Background())
	if len(m.msgs) != 1 || !strings.Contains(m.msgs[0].subject, "Passkey sign-in turned on: Ada laptop (device:dev_ada)") ||
		!strings.Contains(m.msgs[0].body, "Account: ada") || !strings.Contains(m.msgs[0].body, "https://rh.example.com/devices/dev_ada") {
		t.Fatalf("e-mails: %+v", m.msgs)
	}
}

// A device running enable in a loop uses up neither the other alerts' budget
// nor another device's.
func TestPasskeyLoginNoticesHaveTheirOwnBudget(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	enable := func(dev string) {
		n.OnAudit(audit.Event{Event: "device.login_enable", Outcome: audit.Success, Resource: "device:" + dev, Attrs: map[string]any{"account": "ada", "who": "admins"}})
	}
	for range instantPerHour * 3 {
		enable("dev_loop")
	}
	if len(n.queue) != loginPerDeviceHour {
		t.Fatalf("one device queued %d, want %d", len(n.queue), loginPerDeviceHour)
	}
	enable("dev_other")
	n.OnAudit(audit.Event{Event: "enrollment.redeem", Outcome: audit.Success, Resource: "device:dev_new"})
	if len(n.queue) != loginPerDeviceHour+2 {
		t.Fatalf("queue %d: another device's notice or a new device was dropped", len(n.queue))
	}
	_ = n.SendQueued(context.Background())
	_ = n.Digest(context.Background())
	if last := m.msgs[len(m.msgs)-1]; !strings.Contains(last.body, "(devices "+strconv.Itoa(instantPerHour*3-loginPerDeviceHour)+")") {
		t.Fatalf("the rest is not in the digest: %+v", last)
	}
	// Many devices: their own cap, and still room for the others.
	for i := range instantPerHour * 2 {
		enable("dev_" + strconv.Itoa(i))
	}
	if len(n.queue) > instantPerHour || len(n.sentTimes) != 1 {
		t.Fatalf("queue %d, shared budget used %d", len(n.queue), len(n.sentTimes))
	}
}

func TestNewAddressIsMailedUnderTheHourlyCap(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	evFor := func(dev, ip string) audit.Event {
		return audit.Event{Event: "device.new_address", Outcome: audit.Success, Resource: "device:" + dev, Attrs: map[string]any{"client_ip": ip, "previous_ip": "203.0.113.7"}}
	}
	ev := func(ip string) audit.Event { return evFor("dev_ada", ip) }
	n.OnAudit(ev("198.51.100.5"))
	_ = n.SendQueued(context.Background())
	if len(m.msgs) != 1 || !strings.Contains(m.msgs[0].subject, "Device connected from a new address: Ada laptop (device:dev_ada) from 198.51.100.5") ||
		!strings.Contains(m.msgs[0].body, "Previous address: 203.0.113.7") || !strings.Contains(m.msgs[0].body, "https://rh.example.com/devices/dev_ada") {
		t.Fatalf("e-mails: %+v", m.msgs)
	}
	// One device from address after address (a roaming laptop, or a stolen
	// key) gets perSourceHour e-mails an hour, not the whole shared cap.
	flood := instantPerHour + 5
	for i := 0; i < flood; i++ {
		n.OnAudit(ev("192.0.2." + strconv.Itoa(i)))
	}
	_ = n.SendQueued(context.Background())
	if len(m.msgs) != perSourceHour {
		t.Fatalf("one device: instant e-mails = %d, want %d", len(m.msgs), perSourceHour)
	}
	// Many devices still share the hourly cap.
	many := instantPerHour
	for i := 0; i < many; i++ {
		n.OnAudit(evFor("dev_"+strconv.Itoa(i), "198.51.100."+strconv.Itoa(i)))
	}
	_ = n.SendQueued(context.Background())
	if len(m.msgs) != instantPerHour {
		t.Fatalf("many devices: instant e-mails = %d, want the cap %d", len(m.msgs), instantPerHour)
	}
	_ = n.Digest(context.Background())
	folded := (flood - (perSourceHour - 1)) + (many - (instantPerHour - perSourceHour))
	if last := m.msgs[len(m.msgs)-1]; !strings.Contains(last.body, "(devices "+strconv.Itoa(folded)+")") {
		t.Fatalf("digest (want devices %d): %+v", folded, last)
	}
}

// A copied knock command opening address after address gets perSourceHour
// e-mails an hour from the shared budget, not all of it.
func TestKnockOpeningsAreCappedPerCredential(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	for i := 0; i < instantPerHour; i++ {
		n.OnAudit(audit.Event{Event: "firewall.knock_open", Outcome: audit.Success, Resource: "knock:kn_copied", Attrs: map[string]any{"addr": "192.0.2." + strconv.Itoa(i)}})
	}
	_ = n.SendQueued(context.Background())
	if len(m.msgs) != perSourceHour {
		t.Fatalf("knock e-mails = %d, want %d", len(m.msgs), perSourceHour)
	}
	if len(n.sentTimes) != perSourceHour {
		t.Fatalf("shared budget used %d, want %d", len(n.sentTimes), perSourceHour)
	}
}

// The health digest has a budget of its own: alerts that used up the shared
// hourly budget cannot hold back newly critical devices.
func TestHealthDigestIsNotStarvedByOtherAlerts(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	for i := 0; i < instantPerHour; i++ {
		n.OnAudit(audit.Event{Event: "device.new_address", Outcome: audit.Success, Resource: "device:dev_" + strconv.Itoa(i), Attrs: map[string]any{"client_ip": "192.0.2.1"}})
	}
	_ = n.SendQueued(context.Background())
	if len(n.sentTimes) != instantPerHour {
		t.Fatalf("shared budget not full: %d", len(n.sentTimes))
	}
	n.OnAudit(audit.Event{Event: "device.health_critical", Outcome: audit.Success, Resource: "device:dev_ada", Attrs: map[string]any{"title": "Disk almost full", "reason": "2% free"}})
	before := len(m.msgs)
	_ = n.Digest(context.Background())
	got := false
	for _, s := range m.msgs[before:] {
		if strings.Contains(s.subject, "Device health: 1 newly critical") {
			got = true
		}
	}
	if !got {
		t.Fatal("the health digest was held back by the shared budget")
	}
}

// Alerts folded into the digest reach the people who wanted them: the security
// recipients get the digest, and a folded category's recipients who do not get
// it get a short "held back" count (not the digest's sources), once each.
func TestDigestReachesTheFoldedCategoriesRecipients(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	n.Recipients = func(cat string) []string {
		switch cat {
		case CatSecurity:
			return []string{"sec@example.com", "both@example.com"}
		case CatDevices:
			return []string{"dev@example.com", "both@example.com"}
		}
		return []string{"other@example.com"}
	}
	for i := 0; i < instantPerHour+1; i++ {
		n.OnAudit(audit.Event{Event: "device.new_address", Outcome: audit.Success, Resource: "device:dev_" + strconv.Itoa(i), Attrs: map[string]any{"client_ip": "192.0.2.1"}})
	}
	_ = n.SendQueued(context.Background())
	before := len(m.msgs)
	_ = n.Digest(context.Background())
	to, held := map[string]int{}, map[string]bool{}
	for _, s := range m.msgs[before:] {
		to[s.to]++
		held[s.to] = strings.Contains(s.subject, "1 alerts held back")
	}
	if to["sec@example.com"] != 1 || to["dev@example.com"] != 1 || to["both@example.com"] != 1 || to["other@example.com"] != 0 {
		t.Fatalf("digest recipients: %v", to)
	}
	if held["sec@example.com"] || !held["dev@example.com"] || held["both@example.com"] {
		t.Fatalf("who got the short note instead of the digest: %v", held)
	}
}
