package integration

// @feature:users @feature:audit

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/model"
)

// A refused OIDC sign-in by someone who is not a user keeps their email
// readable, scheduled to become a keyed hash after 30 days; the retention
// pass then hashes it and the audit chain still verifies. A sign-in that
// creates a user, and one whose groups change the role, are each audited.
func TestOIDCSignInAuditsCreationRoleChangeAndRedactsRefusedEmail(t *testing.T) {
	e := startOIDC(t)
	e.a.setUser(ada)
	if resp := e.signIn(e.newBrowser(), "oidc", e.a); resp.StatusCode != http.StatusFound {
		t.Fatalf("ada: %d", resp.StatusCode)
	}

	// Nobody with access: refused, email scheduled for redaction.
	e.a.setUser(idpUser{Sub: "eve", Email: "eve@example.org", Name: "Eve", Verified: true, Groups: []string{"staff"}})
	if resp := e.signIn(e.newBrowser(), "oidc", e.a); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("eve: %d", resp.StatusCode)
	}
	ev := e.lastAuth("auth.login")
	if ev.Outcome != audit.Denied || ev.Attrs["email"] != "eve@example.org" || ev.Attrs["reason"] != "not_authorized" ||
		len(ev.Redact) != 1 || ev.Redact[0].Attr != "email" {
		t.Fatalf("refused sign-in: %+v", ev)
	}
	n, err := e.app.Audit.RedactDue(time.Now().Add(31 * 24 * time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("RedactDue: %d %v", n, err)
	}
	if s, _ := e.lastAuth("auth.login").Attrs["email"].(string); !strings.HasPrefix(s, audit.RedactedPrefix) {
		t.Fatalf("email not hashed: %v", s)
	}
	if _, err := e.app.Audit.Verify(); err != nil {
		t.Fatalf("chain after redaction: %v", err)
	}

	// Role mapping lets her in: user.create once, then a group change is
	// user.role_mapped.
	if err := e.app.Store.Update(func(st *model.State) error {
		st.Settings.RolesMap = map[string]string{"staff": model.RoleViewer, "ops": model.RoleOperator}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if resp := e.signIn(e.newBrowser(), "oidc", e.a); resp.StatusCode != http.StatusFound {
		t.Fatalf("eve mapped: %d", resp.StatusCode)
	}
	if c := e.lastAuth("user.create"); c.Attrs["role"] != model.RoleViewer || c.Attrs["by"] != "sign_in" || c.UserEmail != "eve@example.org" {
		t.Fatalf("user.create: %+v", c)
	}
	e.a.setUser(idpUser{Sub: "eve", Email: "eve@example.org", Name: "Eve", Verified: true, Groups: []string{"ops"}})
	if resp := e.signIn(e.newBrowser(), "oidc", e.a); resp.StatusCode != http.StatusFound {
		t.Fatalf("eve remapped: %d", resp.StatusCode)
	}
	if r := e.lastAuth("user.role_mapped"); r.Attrs["from"] != model.RoleViewer || r.Attrs["to"] != model.RoleOperator || r.Attrs["provider"] != "oidc" {
		t.Fatalf("user.role_mapped: %+v", r)
	}
}
