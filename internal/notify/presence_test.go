package notify

// @feature:device-alerts @feature:notifications

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/model"
)

func presenceEvents() []audit.Event {
	return []audit.Event{
		{Event: "device.went_offline", Outcome: audit.Success, Resource: "device:dev_ada",
			Attrs: map[string]any{"device_id": "dev_ada", "offline_since": "2026-12-01T12:00:00Z"}},
		{Event: "device.came_online", Outcome: audit.Success, Resource: "device:dev_ada",
			Attrs: map[string]any{"device_id": "dev_ada", "offline_since": "2026-12-01T12:00:00Z", "offline_minutes": 125}},
	}
}

// Online and offline e-mails: their own icon, badge and token colour, the
// device, when it went offline, and a button to the device page.
func TestPresenceEMails(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	var cats []string
	n.Recipients = func(c string) []string { cats = append(cats, c); return []string{"ada@example.com"} }
	for _, e := range presenceEvents() {
		n.OnAudit(e)
	}
	if err := n.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.msgs) != 2 || cats[0] != CatDeviceStatus || cats[1] != CatDeviceStatus {
		t.Fatalf("e-mails %d, categories %v", len(m.msgs), cats)
	}
	for i, w := range []struct{ kind, title, fact string }{
		{kindOffline, "🔴 [RemoteHound] Device went offline: Ada laptop (device:dev_ada)", "Offline since: 2026-12-01 12:00 UTC"},
		{kindOnline, "🟢 [RemoteHound] Device came online: Ada laptop (device:dev_ada)", "Offline for: 2 h 5 min"},
	} {
		got, k := m.msgs[i], kinds[w.kind]
		if got.subject != w.title {
			t.Errorf("subject %d: %q", i, got.subject)
		}
		if !strings.Contains(got.html, k.label) || !strings.Contains(got.html, "background:"+k.strong) {
			t.Errorf("e-mail %d lacks its badge or colour", i)
		}
		if !strings.Contains(got.body, w.fact) || !strings.Contains(got.body, "https://rh.example.com/devices/dev_ada") ||
			!strings.Contains(got.html, `href="https://rh.example.com/devices/dev_ada"`) {
			t.Errorf("e-mail %d lacks its facts or button:\n%s", i, got.body)
		}
	}
	if kinds[kindOnline].token != "status.success" || kinds[kindOffline].token != "status.danger" {
		t.Fatal("online is success, offline is danger")
	}
}

// Chat channels get the plain text, only when they take the category, and
// the text names nothing beyond the device, the time and the link.
func TestPresenceToChannelsIsPlainText(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeDoer{}
	n := &Notifier{HTTP: f, PublicURL: func() string { return "https://rh.example.com" }, Now: func() time.Time { return now },
		Describe: func(string) string { return "Ada laptop (macos, group Ops)" }}
	n.SetChannels([]Channel{
		{ID: "status", Kind: model.ChannelNtfy, URL: "https://ntfy.sh/status", Categories: []string{CatDeviceStatus}},
		{ID: "sec", Kind: model.ChannelNtfy, URL: "https://ntfy.sh/sec", Categories: []string{CatSecurity}},
	})
	for _, e := range presenceEvents() {
		n.OnAudit(e)
	}
	_ = n.SendQueued(context.Background())
	if len(f.reqs) != 2 {
		t.Fatalf("channel messages = %d", len(f.reqs))
	}
	for _, r := range f.reqs {
		body := string(r.body)
		if !strings.Contains(r.url, "ntfy.sh/status") || strings.Contains(body, "<") || !strings.Contains(body, "Ada laptop") {
			t.Fatalf("message to %s: %q", r.url, body)
		}
	}
}

// The admin who opted out of device_status gets nothing; others do.
func TestPresenceRespectsTheOptOut(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	n.Recipients = func(c string) []string {
		if c == CatDeviceStatus {
			return nil
		}
		return []string{"ada@example.com"}
	}
	for _, e := range presenceEvents() {
		n.OnAudit(e)
	}
	_ = n.SendQueued(context.Background())
	if len(m.msgs) != 0 {
		t.Fatalf("opted-out admin got %d e-mails", len(m.msgs))
	}
}

// Device online/offline notices have their own hourly budget: a flood of
// them (flapping laptops, alerts switched on in bulk) folds into the digest
// and never takes the shared budget, so a new device still mails at once.
func TestPresenceHasItsOwnBudget(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	off := presenceEvents()[0]
	for i := 0; i < statusPerHour+5; i++ {
		n.OnAudit(off)
	}
	n.OnAudit(audit.Event{Event: "enrollment.redeem", Outcome: audit.Success, Resource: "device:dev_new", Attrs: map[string]any{"client_ip": "203.0.113.9"}})
	_ = n.SendQueued(context.Background())
	status, joined := 0, 0
	for _, s := range m.msgs {
		switch {
		case strings.Contains(s.subject, "Device went offline"):
			status++
		case strings.Contains(s.subject, "New device joined"):
			joined++
		}
	}
	if status != statusPerHour || joined != 1 {
		t.Fatalf("offline e-mails %d (want %d), new-device e-mails %d (want 1)", status, statusPerHour, joined)
	}
	// The shared budget is untouched by device_status: 19 more instant e-mails fit.
	for i := 0; i < instantPerHour-1; i++ {
		n.OnAudit(audit.Event{Event: "device.create", Outcome: audit.Success, Resource: "device:dev_" + string(rune('a'+i))})
	}
	n.OnAudit(audit.Event{Event: "device.create", Outcome: audit.Success, Resource: "device:dev_over"}) // the 21st: folded
	_ = n.SendQueued(context.Background())
	if got := len(m.msgs); got != statusPerHour+instantPerHour {
		t.Fatalf("e-mails = %d, want %d", got, statusPerHour+instantPerHour)
	}
	_ = n.Digest(context.Background())
	if last := m.msgs[len(m.msgs)-1]; !strings.Contains(last.body, "device_status 5") || !strings.Contains(last.body, "devices 1") {
		t.Fatalf("digest: %s", last.body)
	}
	// An hour later the device_status budget is free again.
	now = now.Add(time.Hour)
	n.OnAudit(off)
	_ = n.SendQueued(context.Background())
	if last := m.msgs[len(m.msgs)-1]; !strings.Contains(last.subject, "Device went offline") {
		t.Fatalf("after an hour: %q", last.subject)
	}
}

// "Device at risk" e-mails (ADR-0015) have their own hourly budget too: a
// fleet-wide false positive putting many devices at risk folds into the
// digest and leaves the shared budget alone, so a new device still mails.
func TestPostureHasItsOwnBudget(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	for i := 0; i < posturePerHour+3; i++ {
		n.OnAudit(audit.Event{Event: "device.posture_at_risk", Outcome: audit.Success, Resource: "device:dev_r" + string(rune('a'+i)),
			Attrs: map[string]any{"by": "system", "findings": []string{"clamav:Eicar-Test-Signature (active)"}}})
	}
	for i := 0; i < instantPerHour; i++ {
		n.OnAudit(audit.Event{Event: "device.create", Outcome: audit.Success, Resource: "device:dev_" + string(rune('a'+i))})
	}
	_ = n.SendQueued(context.Background())
	risk, created := 0, 0
	for _, s := range m.msgs {
		switch {
		case strings.Contains(s.subject, "Device at risk"):
			risk++
		case strings.Contains(s.subject, "Device created"):
			created++
		}
	}
	if risk != posturePerHour || created != instantPerHour {
		t.Fatalf("at-risk e-mails %d (want %d), device-created e-mails %d (want %d)", risk, posturePerHour, created, instantPerHour)
	}
	_ = n.Digest(context.Background())
	if last := m.msgs[len(m.msgs)-1]; !strings.Contains(last.body, "posture 3") {
		t.Fatalf("digest: %s", last.body)
	}
}

func TestMinutesText(t *testing.T) {
	for in, want := range map[any]any{5: "5 min", 60: "1 h 0 min", 125: "2 h 5 min", float64(1500): "1 day 1 h", 3000: "2 days 2 h", "x": nil} {
		if got := minutesText(in); got != want {
			t.Errorf("minutesText(%v) = %v, want %v", in, got, want)
		}
	}
	if utcTime("nope") != nil || utcTime("2026-12-01T13:04:00+01:00") != "2026-12-01 12:04 UTC" {
		t.Error("utcTime")
	}
}
