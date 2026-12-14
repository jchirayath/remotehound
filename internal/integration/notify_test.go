// E-mail notifications end to end in-process (ADR-0008): the real app and
// audit trail, with a capturing mailer in place of SMTP.
//
// @kind:integration
// @feature:notifications
package integration

import (
	"context"
	"strings"
	"sync"
	"testing"
)

type capMailer struct {
	mu   sync.Mutex
	msgs []struct{ to, subject, body string }
}

func (c *capMailer) Send(_ context.Context, to, subject, body, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = append(c.msgs, struct{ to, subject, body string }{to, subject, body})
	return nil
}

func (c *capMailer) all() []struct{ to, subject, body string } {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]struct{ to, subject, body string }(nil), c.msgs...)
}

func startWithMail(t *testing.T) (*harness, *capMailer) {
	t.Helper()
	h := startWith(t, map[string]string{"RH_SMTP_HOST": "mail.invalid", "RH_SMTP_FROM": "RemoteHound <rh@example.com>"})
	m := &capMailer{}
	h.app.Notifier.Mailer = m // same notifier the audit log and the API use
	return h, m
}

func TestNewDeviceNotifiesAdmins(t *testing.T) {
	h, m := startWithMail(t)
	var me struct {
		Data struct {
			Email         string
			Notifications struct {
				Configured, Receives bool
				Off                  []string
			}
		}
	}
	h.do("GET", "/api/v1/me", nil, 200, &me)
	if !me.Data.Notifications.Configured || !me.Data.Notifications.Receives {
		t.Fatalf("me.notifications: %+v", me.Data.Notifications)
	}
	var grp struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Ops"}, 201, &grp)
	// An operator never receives notifications.
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{grp.Data.ID}}, 201, nil)

	enrollOnline(t, h, grp.Data.ID)
	if err := h.app.Notifier.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := m.all()
	if len(got) != 1 || got[0].to != me.Data.Email || !strings.Contains(got[0].subject, "New device joined: shared-box") ||
		!strings.Contains(got[0].body, "group Ops") {
		t.Fatalf("e-mails: %+v", got)
	}

	// Opting out of "devices" stops them; unknown categories are refused.
	h.do("PUT", "/api/v1/me/notifications", map[string]any{"off": []string{"nope"}}, 400, nil)
	h.do("PUT", "/api/v1/me/notifications", map[string]any{"off": []string{"devices"}}, 200, nil)
	enrollOnlineAs(t, h, grp.Data.ID, "second-box", "linux", "ssh", 22)
	_ = h.app.Notifier.SendQueued(context.Background())
	if n := len(m.all()); n != 1 {
		t.Fatalf("opted-out admin got %d e-mails", n)
	}
	if !auditHas(t, h, "user.notifications", "success") {
		t.Fatal("opt-out not audited")
	}
}

func TestNotificationTestAndDeniedPaths(t *testing.T) {
	h, m := startWithMail(t)
	var st struct {
		Data struct {
			Configured bool
			Recipients int
		}
	}
	h.do("GET", "/api/v1/notifications", nil, 200, &st)
	if !st.Data.Configured || st.Data.Recipients != 1 {
		t.Fatalf("status: %+v", st.Data)
	}
	h.do("POST", "/api/v1/notifications/test", nil, 200, nil)
	if got := m.all(); len(got) != 1 || !strings.Contains(got[0].subject, "Test e-mail") {
		t.Fatalf("test e-mail: %+v", got)
	}
	var op struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op2@example.com", "role": "operator"}, 201, &op)
	opH := h.as(op.Data.ID)
	opH.do("GET", "/api/v1/notifications", nil, 403, nil)
	opH.do("POST", "/api/v1/notifications/test", nil, 403, nil)
}

func TestNotificationsOffAnswers503(t *testing.T) {
	h := start(t)
	h.do("POST", "/api/v1/notifications/test", nil, 503, nil)
}
