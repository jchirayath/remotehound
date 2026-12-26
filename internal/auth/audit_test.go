package auth

// @feature:users — sign-ins that create users, change roles or are refused are audited.

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/model"
)

func auditedAuth(t *testing.T, now *time.Time) (*Authenticator, *audit.Log) {
	t.Helper()
	a := newAuth(t)
	l, err := audit.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	a.Audit = l
	a.Mode = "proxy"
	a.Sessions = &Sessions{Key: []byte("0123456789abcdef0123456789abcdef"), Now: func() time.Time { return *now }}
	a.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	a.ProxySecret = []byte("proxy-secret")
	a.ProxyEmail, a.ProxyName, a.ProxyGroups = "X-Forwarded-Email", "X-Forwarded-User", "X-Forwarded-Groups"
	_ = a.Store.Update(func(s *model.State) error {
		s.Settings.RolesMap = map[string]string{"rh-ops": model.RoleOperator, "rh-admins": model.RoleAdmin}
		// An admin already exists, so nobody here is the bootstrap admin.
		s.Users["usr_root"] = &model.User{Meta: model.Meta{ID: "usr_root", Version: 1}, Email: "root@example.com", Role: model.RoleAdmin,
			Identities: []model.UserIdentity{{Provider: "oidc", Subject: "root"}}}
		return nil
	})
	return a, l
}

func proxyRequest(a *Authenticator, email, groups string) {
	r := httptest.NewRequest("GET", "/api/v1/me", nil)
	r.RemoteAddr = "10.1.2.3:5555"
	r.Header.Set("X-RemoteHound-Proxy-Secret", "proxy-secret")
	r.Header.Set("X-Forwarded-Email", email)
	if groups != "" {
		r.Header.Set("X-Forwarded-Groups", groups)
	}
	a.Authenticate(httptest.NewRecorder(), r)
}

func events(l *audit.Log, name string) []audit.Event {
	evs, _ := l.List(audit.Query{Event: name, Limit: 500})
	var out []audit.Event
	for _, e := range evs {
		if e.Event == name {
			out = append(out, e)
		}
	}
	return out
}

// A proxy sign-in that creates a user (roles_map) is audited once: the
// requests after it change nothing and record nothing.
func TestProxySignInCreatingAUserIsAudited(t *testing.T) {
	now := time.Now()
	a, l := auditedAuth(t, &now)
	for range 3 {
		proxyRequest(a, "op@example.com", "rh-ops")
	}
	evs := events(l, "user.create")
	if len(evs) != 1 {
		t.Fatalf("user.create records: %d", len(evs))
	}
	e := evs[0]
	if e.Outcome != audit.Success || e.Attrs["role"] != model.RoleOperator || e.Attrs["provider"] != "proxy" || e.Attrs["by"] != "sign_in" || e.UserEmail != "op@example.com" {
		t.Fatalf("record: %+v", e)
	}
}

// A role change from the IdP's groups at sign-in is audited once, with the
// old and new role, in proxy mode and with OIDC alike.
func TestRoleMappedAtSignInIsAudited(t *testing.T) {
	now := time.Now()
	a, l := auditedAuth(t, &now)
	proxyRequest(a, "op@example.com", "rh-ops")
	for range 3 {
		proxyRequest(a, "op@example.com", "rh-admins")
	}
	evs := events(l, "user.role_mapped")
	if len(evs) != 1 || evs[0].Attrs["from"] != model.RoleOperator || evs[0].Attrs["to"] != model.RoleAdmin || evs[0].Attrs["provider"] != "proxy" {
		t.Fatalf("role_mapped: %+v", evs)
	}
	if _, err := a.Resolve(context.Background(), Identity{Provider: "oidc", Subject: "root", Groups: []string{"rh-ops"}}, "", true); err != nil {
		t.Fatal(err)
	}
	if evs := events(l, "user.role_mapped"); len(evs) != 2 || evs[0].Attrs["provider"] != "oidc" || evs[0].Resource != "user:usr_root" {
		t.Fatalf("oidc role_mapped: %+v", evs)
	}
	// No change, no record.
	_, _ = a.Resolve(context.Background(), Identity{Provider: "oidc", Subject: "root", Groups: []string{"rh-ops"}}, "", true)
	if evs := events(l, "user.role_mapped"); len(evs) != 2 {
		t.Fatalf("unchanged role recorded: %d", len(evs))
	}
}

// A refused proxy sign-in is audited (denied), at most once per address and
// reason an hour; the next one says how many were held back. The email of
// someone who is not a user is kept readable only for 30 days.
func TestProxyRefusedSignInIsAuditedOncePerHour(t *testing.T) {
	now := time.Now()
	a, l := auditedAuth(t, &now)
	for range 5 {
		proxyRequest(a, "Eve@Example.org", "")
	}
	evs := events(l, "auth.login")
	if len(evs) != 1 {
		t.Fatalf("auth.login records: %d", len(evs))
	}
	e := evs[0]
	if e.Outcome != audit.Denied || e.Attrs["provider"] != "proxy" || e.Attrs["email"] != "eve@example.org" || e.Attrs["reason"] != "not_authorized" {
		t.Fatalf("record: %+v", e)
	}
	if len(e.Redact) != 1 || e.Redact[0].Attr != "email" || e.Redact[0].At.Sub(e.Timestamp) < 29*24*time.Hour || e.Redact[0].At.Sub(e.Timestamp) > 31*24*time.Hour {
		t.Fatalf("email not scheduled for redaction after 30 days: %+v", e.Redact)
	}
	now = now.Add(time.Hour + time.Second)
	proxyRequest(a, "eve@example.org", "")
	evs = events(l, "auth.login")
	if len(evs) != 2 || evs[0].Attrs["held_back"] != float64(4) && evs[0].Attrs["held_back"] != int64(4) {
		t.Fatalf("second record: %+v", evs[0].Attrs)
	}
}

// A disabled user refused behind the proxy: their own address, which stays
// readable like every user's.
func TestProxyRefusedExistingUserKeepsTheEmail(t *testing.T) {
	now := time.Now()
	a, l := auditedAuth(t, &now)
	proxyRequest(a, "op@example.com", "rh-ops")
	_ = a.Store.Update(func(s *model.State) error {
		for _, u := range s.Users {
			if u.Email == "op@example.com" {
				u.Disabled = true
			}
		}
		return nil
	})
	proxyRequest(a, "op@example.com", "rh-ops")
	evs := events(l, "auth.login")
	if len(evs) != 1 || evs[0].Attrs["reason"] != "disabled" || len(evs[0].Redact) != 0 {
		t.Fatalf("record: %+v", evs)
	}
}

// Requests that are not a sign-in at all (an untrusted peer, a wrong proxy
// secret, no email header) record nothing.
func TestProxyRequestsThatAreNotSignInsAreNotAudited(t *testing.T) {
	now := time.Now()
	a, l := auditedAuth(t, &now)
	r := httptest.NewRequest("GET", "/api/v1/me", nil)
	r.RemoteAddr = "192.0.2.1:5555"
	r.Header.Set("X-RemoteHound-Proxy-Secret", "proxy-secret")
	r.Header.Set("X-Forwarded-Email", "eve@example.org")
	a.Authenticate(httptest.NewRecorder(), r)
	r.RemoteAddr = "10.1.2.3:5555"
	r.Header.Set("X-RemoteHound-Proxy-Secret", "wrong")
	a.Authenticate(httptest.NewRecorder(), r)
	proxyRequest(a, "", "")
	if evs, _ := l.List(audit.Query{}); len(evs) != 0 {
		t.Fatalf("recorded: %+v", evs)
	}
}

// A pre-authorized user's first proxy sign-in binds the proxy identity to
// them: one auth.identity_link (first_sign_in), and nothing on later requests.
func TestProxyFirstSignInOfAPreAuthorizedUserIsAudited(t *testing.T) {
	now := time.Now()
	a, l := auditedAuth(t, &now)
	_ = a.Store.Update(func(s *model.State) error {
		s.Users["usr_pre"] = &model.User{Meta: model.Meta{ID: "usr_pre", Version: 1}, Email: "pre@example.com", Role: model.RoleOperator}
		return nil
	})
	for range 3 {
		proxyRequest(a, "pre@example.com", "")
	}
	evs := events(l, "auth.identity_link")
	if len(evs) != 1 {
		t.Fatalf("identity_link records: %d", len(evs))
	}
	e := evs[0]
	if e.Outcome != audit.Success || e.Resource != "user:usr_pre" || e.Attrs["provider"] != "proxy" || e.Attrs["first_sign_in"] != true || e.UserEmail != "pre@example.com" {
		t.Fatalf("record: %+v", e)
	}
	if n := len(events(l, "user.create")); n != 0 {
		t.Fatalf("binding recorded as a creation: %d", n)
	}
}

// Turning on RH_PROXY_SUBJECT_HEADER converts a user's email-keyed proxy
// identity to the subject on their next sign-in: one auth.identity_link
// (migrated_from proxy), and nothing after.
func TestProxySubjectMigrationIsAudited(t *testing.T) {
	now := time.Now()
	a, l := auditedAuth(t, &now)
	_ = a.Store.Update(func(s *model.State) error {
		s.Users["usr_old"] = &model.User{Meta: model.Meta{ID: "usr_old", Version: 1}, Email: "old@example.com", Role: model.RoleOperator,
			Identities: []model.UserIdentity{{Provider: "proxy", Subject: "old@example.com", Email: "old@example.com"}}}
		return nil
	})
	a.ProxySubject = "X-Auth-Request-User"
	for range 3 {
		r := httptest.NewRequest("GET", "/api/v1/me", nil)
		r.RemoteAddr = "10.1.2.3:5555"
		r.Header.Set("X-RemoteHound-Proxy-Secret", "proxy-secret")
		r.Header.Set("X-Forwarded-Email", "old@example.com")
		r.Header.Set("X-Auth-Request-User", "subject-123")
		if actor, _ := a.Authenticate(httptest.NewRecorder(), r); actor == nil || actor.UserID != "usr_old" {
			t.Fatalf("not signed in as the migrated user: %+v", actor)
		}
	}
	evs := events(l, "auth.identity_link")
	if len(evs) != 1 {
		t.Fatalf("identity_link records: %d", len(evs))
	}
	if e := evs[0]; e.Resource != "user:usr_old" || e.Attrs["provider"] != ProxySubjectProvider || e.Attrs["migrated_from"] != "proxy" || e.Attrs["first_sign_in"] != nil {
		t.Fatalf("record: %+v", e)
	}
}
