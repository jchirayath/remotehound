package notify

// @feature:notifications @feature:auth

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
)

func recipients(m *fakeMailer) []string {
	var out []string
	for _, s := range m.msgs {
		out = append(out, s.to)
	}
	slices.Sort(out)
	return out
}

// (a) A web-page link (or the console's way back) used by a browser that is
// not its owner's console session: mailed at once to the admins and to the
// link's owner, resolved from the user ID at send time.
func TestWrongBrowserMailsAdminsAndTheOwner(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	n.UserEmail = func(id string) string {
		if id == "usr_bob" {
			return "bob@example.com"
		}
		return ""
	}
	n.OnAudit(audit.Event{Event: "session.web_denied", Outcome: audit.Denied, ClientAddress: "198.51.100.4",
		Attrs: map[string]any{"reason": "bad_link", "web": true}}) // anyone can cause this one: no mail
	n.OnAudit(audit.Event{Event: "session.web_denied", Outcome: audit.Denied, ClientAddress: "198.51.100.4",
		Attrs: map[string]any{"reason": "wrong_browser", "service": "svc_1", "owner": "usr_bob", "web": true}})
	if err := n.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := recipients(m); !slices.Equal(got, []string{"ada@example.com", "bob@example.com"}) {
		t.Fatalf("recipients %v", got)
	}
	s := m.msgs[0]
	if !strings.Contains(s.subject, "another browser") || !strings.Contains(s.body, "bob@example.com") || !strings.Contains(s.body, "198.51.100.4") {
		t.Fatalf("mail: %+v", s)
	}
	for _, x := range m.msgs {
		if strings.Contains(x.body, "e-mail") {
			t.Errorf("new text spells e-mail: %q", x.body)
		}
	}
}

// An owner who no longer exists: the admins are still told.
func TestWrongBrowserUnknownOwnerStillMailsAdmins(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	n.UserEmail = func(string) string { return "" }
	n.OnAudit(audit.Event{Event: "session.web_denied", Outcome: audit.Denied, Attrs: map[string]any{"reason": "wrong_browser", "owner": "usr_gone"}})
	_ = n.SendQueued(context.Background())
	if got := recipients(m); !slices.Equal(got, []string{"ada@example.com"}) {
		t.Fatalf("recipients %v", got)
	}
}

// (b) A passkey whose signature counter went backwards: admins and its owner.
func TestSignCountRegressedMailsAdminsAndTheOwner(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	n.OnAudit(audit.Event{Event: "stepup.ok", Outcome: audit.Success, UserEmail: "bob@example.com", Resource: "passkey:pk_1",
		Attrs: map[string]any{"action": "user.role", "passkey": "YubiKey"}}) // a normal confirmation: nothing
	n.OnAudit(audit.Event{Event: "stepup.ok", Outcome: audit.Success, UserEmail: "bob@example.com", Resource: "passkey:pk_1",
		Attrs: map[string]any{"action": "user.role", "passkey": "YubiKey", "sign_count_regressed": true, "sign_count": 4, "stored_sign_count": 9}})
	_ = n.SendQueued(context.Background())
	if got := recipients(m); !slices.Equal(got, []string{"ada@example.com", "bob@example.com"}) {
		t.Fatalf("recipients %v", got)
	}
	if s := m.msgs[0]; !strings.Contains(s.subject, "bob@example.com") || !strings.Contains(s.body, "YubiKey") || !strings.Contains(s.body, "9") {
		t.Fatalf("mail: %+v", s)
	}
}

// (c) A role the identity provider's groups changed at sign-in: admins at
// once, in the accounts category (which an admin can turn off).
func TestRoleMappedAtSignInMailsAdmins(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	var asked []string
	n.Recipients = func(cat string) []string { asked = append(asked, cat); return []string{"ada@example.com"} }
	n.OnAudit(audit.Event{Event: "user.role_mapped", Outcome: audit.Success, UserEmail: "bob@example.com", Resource: "user:usr_bob",
		Attrs: map[string]any{"from": "viewer", "to": "admin", "provider": "proxy"}})
	_ = n.SendQueued(context.Background())
	if len(m.msgs) != 1 || m.msgs[0].to != "ada@example.com" || !slices.Contains(asked, CatAccounts) {
		t.Fatalf("mails %+v, categories %v", m.msgs, asked)
	}
	if s := m.msgs[0]; !strings.Contains(s.subject, "bob@example.com") || !strings.Contains(s.body, "viewer") || !strings.Contains(s.body, "admin") {
		t.Fatalf("mail: %+v", s)
	}
	if !slices.Contains(Categories, CatAccounts) {
		t.Fatal("accounts is not a category people can choose")
	}
}

// (d) Sign-ins refused in proxy mode: never instant, never in the 15-minute
// security digest, but counted into a daily digest (accounts category).
func TestProxyRefusedSignInsGoToTheDailyDigest(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	refuse := func(email string) {
		n.OnAudit(audit.Event{Event: "auth.login", Outcome: audit.Denied, ClientAddress: "10.0.0.2",
			Attrs: map[string]any{"provider": "proxy", "email": email, "reason": "not_authorized"}})
	}
	for range 25 { // more than would set off the security digest on its own
		refuse("eve@example.org")
	}
	refuse("mallory@example.org")
	_ = n.SendQueued(context.Background())
	_ = n.Digest(context.Background())
	if len(m.msgs) != 0 {
		t.Fatalf("mailed before the day was over: %+v", m.msgs)
	}
	now = now.Add(23 * time.Hour)
	_ = n.Digest(context.Background())
	if len(m.msgs) != 0 {
		t.Fatal("daily digest went out early")
	}
	now = now.Add(time.Hour + time.Minute)
	_ = n.Digest(context.Background())
	if len(m.msgs) != 1 {
		t.Fatalf("daily digest: %d mails", len(m.msgs))
	}
	s := m.msgs[0]
	if !strings.Contains(s.body, "26") || !strings.Contains(s.body, "eve@example.org ×25") || !strings.Contains(s.body, "mallory@example.org") {
		t.Fatalf("digest: %+v", s)
	}
	// Nothing new the next day: nothing sent.
	now = now.Add(25 * time.Hour)
	_ = n.Digest(context.Background())
	if len(m.msgs) != 1 {
		t.Fatal("an empty daily digest was sent")
	}
	// A refused OIDC sign-in still goes to the security digest as before.
	for range 20 {
		n.OnAudit(audit.Event{Event: "auth.login", Outcome: audit.Denied, Attrs: map[string]any{"provider": "oidc"}})
	}
	_ = n.Digest(context.Background())
	if len(m.msgs) != 2 || !strings.Contains(m.msgs[1].subject, "Refused sign-ins") {
		t.Fatalf("security digest: %+v", m.msgs[len(m.msgs)-1])
	}
}
