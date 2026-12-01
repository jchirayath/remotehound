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
