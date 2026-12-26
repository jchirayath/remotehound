package auth

import (
	"context"
	"crypto/subtle"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/model"
)

// Authenticator resolves the actor for each request.
type Authenticator struct {
	Mode           string // oidc | proxy | dev
	Store          store.Store
	Audit          *audit.Log
	Sessions       *Sessions
	Providers      *Registry
	BootstrapAdmin string
	TrustedProxies []netip.Prefix
	ProxyEmail     string
	ProxyName      string
	ProxyGroups    string
	ProxySubject   string // optional header with the IdP's stable subject (identity key when set)
	ProxySecret    []byte
	// OnAccessChange runs after Resolve changed a user's role (an IdP group
	// mapping change), so live desktop sessions can be ended (api.endUserAccess).
	OnAccessChange func(ctx context.Context, userID, reason string)

	// proxyRefused bounds the auth.login denied records of proxy mode, where
	// every request of someone without access is refused again.
	proxyRefused logx.Throttle
}

// Proxy-mode refusals are audited at most once per address and reason an
// hour (the next record carries held_back); every one is still a debug line.
const (
	proxyRefusedEvery = time.Hour
	proxyRefusedMax   = 4096
)

// RefusedEmailFor is how long the email of a refused sign-in by someone who
// is not a user stays readable in the audit log; after it, a keyed hash
// (audit.RedactAfter) that still links the same address across records.
const RefusedEmailFor = 30 * 24 * time.Hour

// msgDisabled is the refusal of a disabled account (RefusalReason).
const msgDisabled = "Your RemoteHound account is disabled."

// timeouts reads the two session limits: only those fields, not a copy of
// all of Settings (its slices and maps included). It runs for every request
// with a validly signed session cookie, never for one without (ReadLimits).
func (a *Authenticator) timeouts() (idle, abs time.Duration) {
	a.Store.View(func(s *model.State) {
		idle = time.Duration(s.Settings.SessionIdleMinutes) * time.Minute
		abs = time.Duration(s.Settings.SessionAbsoluteHours) * time.Hour
	})
	return idle, abs
}

// Authenticate returns the actor and session for r, or (nil, nil).
func (a *Authenticator) Authenticate(w http.ResponseWriter, r *http.Request) (*authz.Actor, *Session) {
	if a.Mode == "proxy" {
		return a.fromProxy(r)
	}
	sess := a.Sessions.ReadLimits(w, r, a.timeouts)
	if sess == nil {
		return nil, nil
	}
	var actor *authz.Actor
	refuse, forged, claimed := false, false, ""
	a.Store.View(func(s *model.State) {
		u, ok := s.Users[sess.UserID]
		if ok {
			claimed = u.Email
		}
		if refuse, forged = ledgerVerdict(s, sess, a.Sessions.now()); refuse {
			return // not a session RemoteHound holds (ADR-0018)
		}
		if !ok || u.Disabled || u.SessionGen != sess.Gen {
			return
		}
		actor = authz.ActorOf(u)
	})
	if forged {
		a.signalForged(r.Context(), sess, claimed)
	}
	if actor == nil {
		a.Sessions.Clear(w)
		return nil, nil
	}
	return actor, sess
}

// TrustedPeer reports whether the direct peer is a configured proxy.
func TrustedPeer(r *http.Request, nets []netip.Prefix) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, p := range nets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// fromProxy trusts identity headers only from trusted peers. In proxy mode the
// "session" is the proxy's; we still derive a stable CSRF token per user.
func (a *Authenticator) fromProxy(r *http.Request) (*authz.Actor, *Session) {
	if !TrustedPeer(r, a.TrustedProxies) {
		logx.L().DebugContext(r.Context(), "Proxy identity ignored: peer is not a trusted proxy", logx.Event("auth.proxy_rejected"),
			slog.String("app.reason", "untrusted_peer"))
		return nil, nil
	}
	// Fail closed: config refuses proxy mode without the shared value, and an
	// empty one here must never mean "no check".
	if len(a.ProxySecret) == 0 || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-RemoteHound-Proxy-Secret")), a.ProxySecret) != 1 {
		// A trusted address without the secret: a misconfigured proxy, or
		// something else on the proxy's network. Worth a warning.
		logx.L().WarnContext(r.Context(), "Proxy identity ignored: proxy secret missing or wrong", logx.Event("auth.proxy_rejected"),
			slog.String("app.reason", "secret_mismatch"))
		return nil, nil
	}
	email := strings.ToLower(strings.TrimSpace(r.Header.Get(a.ProxyEmail)))
	if email == "" || len(email) > 254 || !strings.Contains(email, "@") {
		// Normal for the ungated device paths; for console paths it means the
		// proxy dropped the identity (see the Caddy route ordering note in RUNBOOK).
		logx.L().DebugContext(r.Context(), "Proxy identity missing: no usable email header", logx.Event("auth.proxy_rejected"),
			slog.String("app.reason", "no_email"), slog.String("app.header", a.ProxyEmail))
		return nil, nil
	}
	id := Identity{Provider: "proxy", Subject: email, Email: email, EmailVerified: true, Name: truncateStr(r.Header.Get(a.ProxyName), 128)}
	if a.ProxySubject != "" {
		sub := strings.TrimSpace(r.Header.Get(a.ProxySubject))
		if sub == "" || len(sub) > 256 {
			logx.L().DebugContext(r.Context(), "Proxy identity missing: no usable subject header", logx.Event("auth.proxy_rejected"),
				slog.String("app.reason", "no_subject"), slog.String("app.header", a.ProxySubject))
			return nil, nil
		}
		// Own namespace: a subject can never equal (and so resolve to) a
		// legacy email-keyed "proxy" identity.
		id.Provider, id.Subject, id.MigrateFrom = ProxySubjectProvider, sub, email
	}
	if g := r.Header.Get(a.ProxyGroups); g != "" {
		for _, p := range strings.Split(g, ",") {
			if p = strings.TrimSpace(p); p != "" {
				id.Groups = append(id.Groups, p)
			}
		}
	}
	u, err := a.Resolve(r.Context(), id, "", false)
	if err != nil {
		a.proxyDenied(r, id, err)
		return nil, nil
	}
	sid := "proxy:" + u.ID + ":" + strconv.Itoa(u.SessionGen)
	return authz.ActorOf(u), &Session{UserID: u.ID, Gen: u.SessionGen, SID: sid, CSRF: a.Sessions.CSRFToken(sid), LastSeen: a.Sessions.now()}
}

// proxyDenied audits a refused proxy sign-in (auth.login denied), at most
// once per address and reason an hour.
func (a *Authenticator) proxyDenied(r *http.Request, id Identity, err error) {
	reason := RefusalReason(err)
	logx.L().DebugContext(r.Context(), "Proxy sign-in refused", logx.Event("auth.proxy_rejected"), slog.String("app.reason", reason))
	ok, held := a.proxyRefused.Allow(id.Provider+"\x00"+id.Subject+"\x00"+id.Email+"\x00"+reason, a.now(), proxyRefusedEvery, proxyRefusedMax)
	if !ok {
		return
	}
	attrs := map[string]any{"provider": id.Provider, "email": a.RefusedEmail(id.Email), "reason": reason}
	if held > 0 {
		attrs["held_back"] = held
	}
	a.Audit.Record(r.Context(), "auth.login", audit.Denied, "", attrs)
}

// RefusalReason names why Resolve refused a sign-in, for the audit record.
func RefusalReason(err error) string {
	e := apierr.As(err)
	switch {
	case e == nil:
		return "error"
	case e.Code == apierr.CodeEmailInUse:
		return "email_in_use"
	case e.Detail == msgDisabled:
		return "disabled"
	case e.Status == http.StatusNotFound:
		return "user_not_found"
	case e.Status == http.StatusConflict:
		return "identity_in_use"
	}
	return "not_authorized"
}

// RefusedEmail is the email attr of a refused sign-in: a user's own address
// as it is, anyone else's readable for RefusedEmailFor, then a keyed hash.
func (a *Authenticator) RefusedEmail(email string) any {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return ""
	}
	known := false
	a.Store.View(func(s *model.State) {
		for _, u := range s.Users {
			if strings.EqualFold(u.Email, email) {
				known = true
				return
			}
		}
	})
	if known {
		return email
	}
	return audit.RedactAfter(email, RefusedEmailFor)
}

func (a *Authenticator) now() time.Time {
	if a.Sessions != nil {
		return a.Sessions.now()
	}
	return time.Now()
}

// ProxySubjectProvider is the identity namespace for proxy users keyed on
// RH_PROXY_SUBJECT_HEADER (email-keyed proxy users are "proxy").
const ProxySubjectProvider = "proxy-sub"

// Resolve maps a verified identity to a user:
//  1. the user who already has this provider identity linked;
//  2. linkTo (a signed-in user adding another sign-in method) — refused if the
//     identity already belongs to someone else;
//  3. a pre-authorized user with the same email, only when the provider says
//     the email is VERIFIED and that user has never signed in (no identities) —
//     so an unverified address can never take over an account;
//  4. the bootstrap admin (verified email) while no admin exists;
//  5. just-in-time creation when roles_map grants a role for the identity's groups.
//
// Steps 4 and 5 never create a second user with an e-mail another user already
// has (EMAIL_IN_USE): e-mails pre-authorize, match and attribute people, and an
// IdP can supply any preferred_username.
//
// Otherwise access is denied (no silent self-registration). A role granted by
// roles_map is re-applied at every login so IdP group changes take effect.
func (a *Authenticator) Resolve(ctx context.Context, id Identity, linkTo string, interactive bool) (*model.User, error) {
	if id.Provider == "" || id.Subject == "" {
		return nil, apierr.Forbidden("The sign-in did not return a usable identity.")
	}
	// Proxy mode resolves on EVERY request: answer from a read-only view when
	// nothing would change, so the store is not rewritten (and fsynced) per request.
	if linkTo == "" && !interactive {
		if u, ok, err := a.lookup(id); ok {
			return u, err
		}
	}
	var out *model.User
	roleChanged, created, bound, migrated := false, false, false, false
	roleFrom := ""
	err := a.Store.Update(func(s *model.State) error {
		roleChanged, created, bound, migrated, roleFrom = false, false, false, false, ""
		now := time.Now().UTC()
		mapped := mappedRole(s.Settings.RolesMap, id.Groups)
		var u *model.User
		for _, c := range s.Users {
			if c.HasIdentity(id.Provider, id.Subject) {
				u = c
				break
			}
		}
		if u == nil && id.MigrateFrom != "" && strings.EqualFold(id.MigrateFrom, id.Email) {
			// Only the legacy identity keyed on exactly this request's
			// (proxy-verified) email; never anything matched by the subject.
			for _, c := range s.Users {
				for i := range c.Identities {
					if c.Identities[i].Provider == "proxy" && c.Identities[i].Subject == id.MigrateFrom {
						c.Identities[i].Provider, c.Identities[i].Subject = id.Provider, id.Subject // the email no longer identifies anyone
						c.Touch(now)
						u, migrated = c, true
					}
				}
				if u != nil {
					break
				}
			}
		}
		link := func(c *model.User) {
			c.Identities = append(c.Identities, model.UserIdentity{Provider: id.Provider, Subject: id.Subject, Email: id.Email, LinkedAt: now})
		}
		switch {
		case linkTo != "":
			target, ok := s.Users[linkTo]
			if !ok {
				return apierr.NotFound(apierr.CodeUserNotFound, "Your account no longer exists.")
			}
			if u != nil && u.ID != linkTo {
				return apierr.Conflict(apierr.CodeUserExists, "That "+id.Provider+" account is already linked to another RemoteHound user.")
			}
			if u == nil {
				link(target)
			}
			u = target
		case u == nil && id.Email != "" && id.EmailVerified:
			for _, c := range s.Users {
				if len(c.Identities) == 0 && strings.EqualFold(c.Email, id.Email) {
					u, bound = c, true
					link(u)
					break
				}
			}
		}
		if u == nil {
			role := mapped
			if a.BootstrapAdmin != "" && id.EmailVerified && strings.EqualFold(a.BootstrapAdmin, id.Email) && !hasAdmin(s) {
				role = model.RoleAdmin
			}
			if role == "" {
				who := id.Email
				if who == "" {
					who = "your " + id.Provider + " account"
				}
				return apierr.Forbidden("Your account is not authorized for RemoteHound. Ask an admin to add " + who + ".")
			}
			if id.Email != "" && !id.EmailVerified && !plainEmail(id.Email) {
				return apierr.Forbidden("Your " + id.Provider + " account did not send a usable e-mail address. Ask an admin to add you.")
			}
			if id.Email != "" {
				for _, c := range s.Users {
					if strings.EqualFold(c.Email, id.Email) {
						return apierr.New(http.StatusForbidden, apierr.CodeEmailInUse,
							"Another RemoteHound user already has the e-mail "+id.Email+", and this "+id.Provider+
								" account is not linked to it. Sign in as that user and link it from your profile, or ask an admin.")
					}
				}
			}
			u = &model.User{Meta: model.Meta{ID: ids.New("usr"), CreatedAt: now, UpdatedAt: now, Version: 1},
				Email: id.Email, DisplayName: personName(id.Name), Role: role, GroupIDs: []string{}, Theme: "system"}
			link(u)
			s.Users[u.ID] = u
			created = true
		} else if remap(s, u, mapped) {
			roleFrom = u.Role
			u.Role = mapped
			u.SessionGen++ // new rights apply now, as for an admin's edit
			u.Touch(now)
			roleChanged = true
		}
		if u.Disabled {
			return apierr.Forbidden(msgDisabled)
		}
		// Fill an empty name, and replace one an earlier sign-in stored from a
		// proxy header that carried an ID instead of a name.
		if personName(u.DisplayName) == "" {
			if n := personName(id.Name); n != u.DisplayName {
				u.DisplayName = n
				u.Touch(now)
			}
		}
		if interactive {
			u.LastLoginAt = now
			u.Touch(now)
		}
		cp := *u
		out = &cp
		return nil
	})
	if err == nil && (created || roleChanged || bound || migrated) {
		// Each is a state change of its own; the sign-in itself is auth.login
		// (recorded by the caller for an interactive one).
		uctx := authz.WithActor(ctx, &authz.Actor{UserID: out.ID, Email: out.Email, Role: out.Role})
		if created {
			a.Audit.Record(uctx, "user.create", audit.Success, "user:"+out.ID, map[string]any{"role": out.Role, "provider": id.Provider, "by": "sign_in"})
		}
		switch {
		case bound:
			// A pre-authorized user's first sign-in binds this identity to them
			// (an explicit link from the Profile is audited by its callback).
			a.Audit.Record(uctx, "auth.identity_link", audit.Success, "user:"+out.ID, map[string]any{"provider": id.Provider, "first_sign_in": true})
		case migrated:
			// RH_PROXY_SUBJECT_HEADER turned on: the email-keyed proxy identity
			// is now keyed on the IdP's subject.
			a.Audit.Record(uctx, "auth.identity_link", audit.Success, "user:"+out.ID, map[string]any{"provider": id.Provider, "migrated_from": "proxy"})
		}
		if roleChanged {
			a.Audit.Record(uctx, "user.role_mapped", audit.Success, "user:"+out.ID, map[string]any{"from": roleFrom, "to": out.Role, "provider": id.Provider})
		}
	}
	if err == nil && roleChanged && a.OnAccessChange != nil {
		a.OnAccessChange(ctx, out.ID, "role_mapping")
	}
	return out, err
}

// remap reports whether roles_map now grants u a different role (never
// demoting the last admin).
func remap(s *model.State, u *model.User, mapped string) bool {
	return mapped != "" && mapped != u.Role && !(u.Role == model.RoleAdmin && countAdmins(s) == 1)
}

// lookup is Resolve's read-only fast path: ok=false means "a write may be
// needed, use the transaction". It answers only for an already-linked user
// whose role and name would stay the same.
func (a *Authenticator) lookup(id Identity) (out *model.User, ok bool, err error) {
	a.Store.View(func(s *model.State) {
		var u *model.User
		for _, c := range s.Users {
			if c.HasIdentity(id.Provider, id.Subject) {
				u = c
				break
			}
		}
		if u == nil {
			return
		}
		if u.Disabled {
			err, ok = apierr.Forbidden(msgDisabled), true
			return
		}
		if remap(s, u, mappedRole(s.Settings.RolesMap, id.Groups)) {
			return
		}
		if personName(u.DisplayName) == "" && personName(id.Name) != u.DisplayName {
			return
		}
		cp := *u
		cp.GroupIDs = append([]string{}, u.GroupIDs...)
		out, ok = &cp, true
	})
	return out, ok, err
}

func mappedRole(m map[string]string, groups []string) string {
	best := ""
	rank := map[string]int{model.RoleViewer: 1, model.RoleOperator: 2, model.RoleAdmin: 3}
	for _, g := range groups {
		if r, ok := m[g]; ok && rank[r] > rank[best] {
			best = r
		}
	}
	return best
}

func hasAdmin(s *model.State) bool { return countAdmins(s) > 0 }

func countAdmins(s *model.State) int {
	n := 0
	for _, u := range s.Users {
		if u.Role == model.RoleAdmin && !u.Disabled {
			n++
		}
	}
	return n
}

// DevLogin creates/loads the development admin (dev mode only, loopback only).
func (a *Authenticator) DevLogin(ctx context.Context) (*model.User, error) {
	return a.Resolve(ctx, Identity{Provider: "dev", Subject: "admin", Email: "dev@localhost", EmailVerified: true, Name: "Developer"}, "", true)
}

// opaqueRe: one unbroken run of ID characters, as in an IdP subject
// ("7HFBnaKsHAmdpq…", a GUID) or a token.
var opaqueRe = regexp.MustCompile(`^[A-Za-z0-9_+/=.:-]{16,}$`)

// personName returns name when it reads like a person's name, else "".
// Sign-in proxies often put the IdP subject or an email address in the "user"
// header (oauth2-proxy with Entra sends the opaque subject), and that must not
// become the name the console greets people with.
func personName(name string) string {
	n := strings.TrimSpace(name)
	if n == "" || strings.Contains(n, "@") || (opaqueRe.MatchString(n) && strings.ContainsAny(n, "0123456789")) {
		return ""
	}
	return truncateStr(n, 128)
}

// plainEmail reports whether an e-mail the provider did not verify may be
// stored on a new user: a plain ASCII address, so invisible characters,
// spaces or look-alike letters cannot make it pass for another user's.
func plainEmail(e string) bool {
	for i := 0; i < len(e); i++ {
		if e[i] <= ' ' || e[i] >= 0x7f {
			return false
		}
	}
	var c validate.Collector
	return c.Email("/email", e)
}
