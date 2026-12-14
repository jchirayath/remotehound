// Push/chat notification channels end to end in-process (ADR-0008): the real
// API, sealing and audit; outbound HTTP replaced by a capturing client (the
// SSRF guard itself is covered in internal/notify).
//
// @kind:integration
// @feature:notifications @feature:settings
package integration

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type capDoer struct {
	mu     sync.Mutex
	urls   []string
	bodies []string
	status int
}

func (c *capDoer) Do(r *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.urls = append(c.urls, r.URL.String())
	c.bodies = append(c.bodies, string(b))
	st := c.status
	if st == 0 {
		st = 200
	}
	return &http.Response{StatusCode: st, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func (c *capDoer) n() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.urls) }

const slackURL = "https://hooks.slack.com/services/T0ADA/B0ADA/s3cretWebhookPart"

func TestNotificationChannelsLifecycle(t *testing.T) {
	h := start(t)
	d := &capDoer{}
	h.app.Notifier.HTTP = d

	// Validation: https only, no private destinations, known kinds/formats/categories.
	for _, bad := range []map[string]any{
		{"kind": "webhook", "format": "slack", "label": "x", "url": "http://hooks.slack.com/x"},
		{"kind": "webhook", "format": "slack", "label": "x", "url": "https://127.0.0.1/hook"},
		{"kind": "webhook", "format": "slack", "label": "x", "url": "https://169.254.169.254/latest/meta-data"},
		{"kind": "webhook", "format": "slack", "label": "x", "url": "https://localhost/hook"},
		{"kind": "webhook", "format": "irc", "label": "x", "url": slackURL},
		{"kind": "email", "label": "x", "url": slackURL},
		{"kind": "ntfy", "label": "x", "url": "https://ntfy.sh/t", "token": "has space"},
		{"kind": "ntfy", "label": "x", "url": "https://ntfy.sh/t", "categories": []string{"nope"}},
		{"kind": "webhook", "format": "slack", "label": "", "url": slackURL},
	} {
		h.do("POST", "/api/v1/notifications/channels", bad, 400, nil)
	}

	var ch struct {
		Data map[string]any
	}
	h.do("POST", "/api/v1/notifications/channels", map[string]any{"kind": "webhook", "format": "slack", "label": "Ops on Slack", "url": slackURL}, 201, &ch)
	id, _ := ch.Data["id"].(string)
	if ch.Data["url_host"] != "hooks.slack.com" || ch.Data["url"] != nil || ch.Data["url_sealed"] != nil {
		t.Fatalf("create answer: %+v", ch.Data)
	}
	var nt struct{ Data map[string]any }
	h.do("POST", "/api/v1/notifications/channels", map[string]any{"kind": "ntfy", "label": "Ada phone", "url": "https://ntfy.sh/rh-ada-x1", "token": "tk_s3cretToken",
		"categories": []string{"security"}}, 201, &nt)
	if nt.Data["has_token"] != true || nt.Data["token"] != nil {
		t.Fatalf("ntfy answer: %+v", nt.Data)
	}

	// The secrets are never returned and not stored in clear.
	resp, err := h.client.Get(h.srv.URL + "/api/v1/notifications/channels")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	state, _ := os.ReadFile(filepath.Join(h.app.Cfg.DataDir, "state.json"))
	for _, secret := range []string{"s3cretWebhookPart", "tk_s3cretToken", "rh-ada-x1"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("GET channels returned the secret %q", secret)
		}
		if strings.Contains(string(state), secret) {
			t.Fatalf("state.json holds %q in clear", secret)
		}
	}

	// Test button: delivered; a failing endpoint reports the host and status, never the URL.
	h.do("POST", "/api/v1/notifications/channels/"+id+"/test", nil, 200, nil)
	if d.n() != 1 || d.urls[0] != slackURL || !strings.Contains(d.bodies[0], "Test message") {
		t.Fatalf("test delivery: %v", d.urls)
	}
	d.status = 404
	var prob struct{ Detail string }
	h.do("POST", "/api/v1/notifications/channels/"+id+"/test", nil, 502, &prob)
	if !strings.Contains(prob.Detail, "hooks.slack.com answered HTTP 404") || strings.Contains(prob.Detail, "s3cret") {
		t.Fatalf("test failure detail: %q", prob.Detail)
	}
	d.status = 200
	for _, ev := range []string{"notify.channel_create", "notify.channel_test"} {
		if !auditHas(t, h, ev, "success") {
			t.Fatalf("no %s audit record", ev)
		}
	}
	if !auditHas(t, h, "notify.channel_test", "failure") {
		t.Fatal("failed test not audited")
	}

	// Real events reach the channels that take their category, with no e-mail set up at all.
	var grp struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Ops"}, 201, &grp)
	before := d.n()
	enrollOnline(t, h, grp.Data.ID)
	if err := h.app.Notifier.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d.n() != before+1 || d.urls[before] != slackURL || !strings.Contains(d.bodies[before], "New device joined: shared-box") {
		t.Fatalf("event delivery: %v", d.urls[before:])
	}

	// Delete: gone from the notifier at once.
	h.do("DELETE", "/api/v1/notifications/channels/"+id, nil, 204, nil)
	h.do("DELETE", "/api/v1/notifications/channels/"+id, nil, 404, nil)
	if !auditHas(t, h, "notify.channel_delete", "success") {
		t.Fatal("delete not audited")
	}
	before = d.n()
	enrollOnlineAs(t, h, grp.Data.ID, "second-box", "linux", "ssh", 22)
	_ = h.app.Notifier.SendQueued(context.Background())
	if d.n() != before { // the remaining ntfy channel takes only security
		t.Fatalf("a deleted channel still received: %v", d.urls[before:])
	}
}

func TestNotificationChannelsDeniedPaths(t *testing.T) {
	h := start(t)
	h.app.Notifier.HTTP = &capDoer{}
	var ch struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/notifications/channels", map[string]any{"kind": "webhook", "format": "teams", "label": "Teams", "url": "https://example.webhook.office.com/webhookb2/x"}, 201, &ch)
	var grp, op, viewer struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Ops"}, 201, &grp)
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{grp.Data.ID}}, 201, &op)
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "role": "viewer", "group_ids": []string{grp.Data.ID}}, 201, &viewer)
	for _, u := range []*harness{h.as(op.Data.ID), h.as(viewer.Data.ID)} {
		u.do("GET", "/api/v1/notifications/channels", nil, 403, nil)
		u.do("POST", "/api/v1/notifications/channels", map[string]any{"kind": "ntfy", "label": "x", "url": "https://ntfy.sh/x"}, 403, nil)
		u.do("POST", "/api/v1/notifications/channels/"+ch.Data.ID+"/test", nil, 403, nil)
		u.do("DELETE", "/api/v1/notifications/channels/"+ch.Data.ID, nil, 403, nil)
	}
	var list struct{ Data []any }
	h.do("GET", "/api/v1/notifications/channels", nil, 200, &list)
	if len(list.Data) != 1 {
		t.Fatalf("channels after denied attempts: %d", len(list.Data))
	}
}
