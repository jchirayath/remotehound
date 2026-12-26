package api

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/auth"
	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/guac"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/svcproxy"
)

// Guacamole on its own host name (RH_GUAC_HOST; guac.Host has the handoff).
// Without the key none of this is routed and Guacamole stays on the
// console's own host, gated by requireGuacSession, as before.

// guacNavigation: a request that loads a Guacamole page (what a link, a
// redirect or a reload sends), not one of its API calls or tunnels.
func guacNavigation(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && !strings.Contains(r.URL.Path, "/api/") &&
		!strings.Contains(r.URL.Path, "tunnel") && !strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

// guacToHost serves the console's GuacPath when Guacamole has its own host:
// a page load goes there (path and query kept, the browser keeps the
// fragment), tagged with this console session; nothing of Guacamole is
// served on the console's origin any more.
func (s *Server) guacToHost(w http.ResponseWriter, r *http.Request) {
	if !guacNavigation(r) {
		s.notFound(w, r)
		return
	}
	a := authz.ActorFrom(r.Context())
	sess := sessionFrom(r.Context())
	if a.Anonymous() || sess == nil {
		// Path only, as before: ?data= must not reach access logs inside rd=.
		http.Redirect(w, r, "/auth/login?rd="+urlEscape(r.URL.EscapedPath()), http.StatusFound)
		return
	}
	q := r.URL.Query()
	q.Set(guac.TagParam, guac.Tag(sess.SID))
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, s.GuacHost.URL()+r.URL.EscapedPath()+"?"+q.Encode(), http.StatusFound)
}

// guacHandoff is the console's hop (GET guac.ConsolePath?c=): the browser's
// console session is who gets signed in on the Guacamole host.
func (s *Server) guacHandoff(w http.ResponseWriter, r *http.Request) {
	if s.GuacHost == nil || s.GuacProxy == nil {
		s.notFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !topLevel(r) {
		s.guacHandoffDenied(w, r, "not_navigation", "")
		return
	}
	a := authz.ActorFrom(r.Context())
	sess := sessionFrom(r.Context())
	if a.Anonymous() || sess == nil {
		// The code waits 60 s at most; after sign-in the session page
		// starts a fresh handoff.
		http.Redirect(w, r, "/auth/login?rd="+urlEscape(s.GuacPath+"/"), http.StatusFound)
		return
	}
	tok, reason := s.GuacHost.Mint(r.URL.Query().Get("c"), guac.Owner{UserID: a.UserID, SID: sess.SID, Gen: sess.Gen, IssuedAt: sess.IssuedAt})
	if reason != "" {
		s.guacHandoffDenied(w, r, reason, a.UserID)
		return
	}
	http.Redirect(w, r, s.GuacHost.URL()+guac.HandoffPath+"?"+url.Values{"token": {tok}}.Encode(), http.StatusSeeOther)
}

// topLevel: where the browser says what a request is (Sec-Fetch-*), only a
// top-level navigation; no image, script or frame on another page.
func topLevel(r *http.Request) bool {
	m := r.Header.Get("Sec-Fetch-Mode")
	return m == "" || (m == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document")
}

func (s *Server) guacHandoffDenied(w http.ResponseWriter, r *http.Request, reason, owner string) {
	attrs := map[string]any{"reason": reason, "host": s.GuacHost.Name}
	if owner != "" {
		attrs["owner"] = owner
	}
	s.Audit.Record(r.Context(), "session.guacamole_handoff", audit.Denied, "", attrs)
	msg := "This sign-in link for remote sessions is invalid, expired or already used. Go back to RemoteHound and select Connect again."
	if reason == guac.ReasonWrongBrowser {
		msg = "This sign-in link for remote sessions was started in another browser. Go back to RemoteHound in this browser and select Connect again."
	}
	s.fail(w, r, apierr.Forbidden(msg))
}

// guacHostRoutes is everything the Guacamole host serves: Guacamole's own
// paths behind a sign-in of that host, the handoff, and 404 for the rest.
// The console's routes, cookie and API are not reachable on it.
// The handoff has limiters of its own (per client address, not shared with
// sign-in): starting one, and redeeming one.
func (s *Server) guacHostRoutes() http.Handler {
	starts, redeems := newLimiter(60, 20), newLimiter(60, 20)
	// A lineage of sign-ins (one console session's) keeps its start while a
	// binding that began then could still be within the limits.
	s.GuacHost.LineHeld = func(o guac.Owner, start, lastUsed time.Time, inUse bool) bool {
		_, reason := s.guacHostLive(o, start, lastUsed, inUse, s.GuacHost.Clock())
		return reason == ""
	}
	mux := http.NewServeMux()
	mux.Handle("GET "+guac.HandoffPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.guacHostRedeem(w, r, redeems) }))
	mux.Handle(s.GuacPath+"/", s.guacHostSession(starts, s.guacGate(s.GuacProxy)))
	mux.Handle("/", http.HandlerFunc(s.notFound))
	return s.observe(guacHostHeaders(s.geoGate(mux)))
}

// guacHostHeaders: Guacamole's own pages bring the CSP the proxy sets
// (frame-ancestors 'self', X-Frame-Options SAMEORIGIN: only Guacamole frames
// itself); everything else on the host gets the strictest policy. No page on
// another origin may embed or read the host's resources.
func guacHostHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if !strings.HasPrefix(r.URL.Path, guacPrefix) {
			h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
			h.Set("X-Frame-Options", "DENY")
		}
		next.ServeHTTP(w, r)
	})
}

// guacHostSession gates Guacamole's paths on its host: the browser's sign-in
// there must belong to a console session that is still live, checked on
// every request. A page load without one (or tagged by another console
// session) starts a handoff; anything else is refused.
func (s *Server) guacHostSession(login *limiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := s.GuacHost.Clock()
		g := s.GuacHost.Grant(r)
		var actor *authz.Actor
		if g != nil {
			var reason string
			if actor, reason = s.grantLive(g, now); reason != "" {
				// The console session no longer holds: the sign-in and the
				// Guacamole sessions opened through it end, as on revocation.
				s.endGuacHostGrant(r.Context(), g, reason)
				s.GuacHost.ClearCookie(w)
				g = nil
			} else if s.GuacHost.Capped(g) {
				// Only old: no longer a sign-in, its desktops kept (timed on
				// their binding by the expiry job); a page load hands off
				// again through the console, and the new sign-in inherits the
				// binding. Kept until then, so the cookie stays.
				logx.L().InfoContext(r.Context(), "Guacamole host sign-in ended", logx.Event("guacamole.host_signin_ended"),
					slog.String("app.reason", guac.ReasonCapped))
				g = nil
			}
		}
		tag := r.URL.Query().Get(guac.TagParam)
		if guacNavigation(r) && (g == nil || (tag != "" && !guac.TagMatches(tag, g.Owner.SID))) {
			s.guacHostStart(w, r, login)
			return
		}
		if g == nil {
			s.fail(w, r, apierr.Unauthenticated())
			return
		}
		if !svcproxy.SameOrigin(r) {
			// The sign-in cookie is SameSite=Lax: a sibling name's page could
			// otherwise post to Guacamole, or open a tunnel, with it.
			s.fail(w, r, apierr.Forbidden("This request came from another page. Open the session from RemoteHound."))
			return
		}
		if tag != "" {
			q := r.URL.Query()
			q.Del(guac.TagParam)
			r.URL.RawQuery = q.Encode()
		}
		g.Touch(now)
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			defer g.TunnelOpened()() // an open desktop is not idle
		}
		// Behind a sign-in proxy the binding's start stands in for the issue
		// time, so the expiry job applies Settings' absolute and idle limits
		// to its Guacamole sessions even after the sign-in itself is gone.
		sess := &auth.Session{UserID: g.Owner.UserID, Gen: g.Owner.Gen, SID: guacSID(g), IssuedAt: bindStart(g), LastSeen: now}
		if s.GuacSessions != nil {
			s.GuacSessions.Seen(sess.SID, now) // the idle clock of its Guacamole sessions, as on the console
		}
		ctx := authz.WithActor(r.Context(), actor)
		ctx = context.WithValue(ctx, ctxSession{}, sess)
		logx.UpdateScope(ctx, func(sc *logx.Scope) { sc.UserID, sc.UserRoles = actor.UserID, actor.Role })
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// guacHostStart sends a browser with no sign-in on the Guacamole host to the
// console to get one (guac.Host step 1).
func (s *Server) guacHostStart(w http.ResponseWriter, r *http.Request, login *limiter) {
	ip := clientIP(r, s.TrustedProxies)
	if !login.allowIn(ids.ClientKey(ip), ids.ClientNetKey(ip)) {
		w.Header().Set("Retry-After", "30")
		s.fail(w, r, apierr.New(http.StatusTooManyRequests, apierr.CodeRateLimited, "Too many requests. Wait a moment and try again."))
		return
	}
	console := ""
	if s.GuacHost.ConsoleURL != nil {
		console = strings.TrimSuffix(s.GuacHost.ConsoleURL(), "/")
	}
	if console == "" {
		s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeUnavailable, "This server has no public URL, so remote sessions cannot sign in."))
		return
	}
	q := r.URL.Query()
	tag := q.Get(guac.TagParam)
	q.Del(guac.TagParam) // after the handoff the sign-in is that session's: no second round
	next := r.URL.EscapedPath()
	if len(q) > 0 {
		next += "?" + q.Encode()
	}
	if len(next) > 8192 || len(tag) > 64 {
		// Kept in memory until the console answers: bounded (a connect link
		// is well under 4 KiB).
		s.fail(w, r, apierr.BadRequest(apierr.CodeValidation, "This address is too long to open a remote session from."))
		return
	}
	code := s.GuacHost.Start(w, next, tag, ids.ClientKey(ip))
	if code == "" {
		s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeUnavailable, "Too many remote sessions are being opened at once. Try again in a moment."))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, console+guac.ConsolePath+"?"+url.Values{"c": {code}}.Encode(), http.StatusSeeOther)
}

// guacHostRedeem finishes a handoff on the Guacamole host (guac.Host step 3)
// and audits it, once, either way.
func (s *Server) guacHostRedeem(w http.ResponseWriter, r *http.Request, redeems *limiter) {
	w.Header().Set("Cache-Control", "no-store")
	// Spent on arrival, whatever follows: a refused request (another page's
	// image, a rate-limited one) never leaves the token usable.
	o, next, reason := s.GuacHost.Redeem(w, r)
	ip := clientIP(r, s.TrustedProxies)
	if !redeems.allowIn(ids.ClientKey(ip), ids.ClientNetKey(ip)) {
		w.Header().Set("Retry-After", "30")
		s.fail(w, r, apierr.New(http.StatusTooManyRequests, apierr.CodeRateLimited, "Too many requests. Wait a moment and try again."))
		return
	}
	if !topLevel(r) {
		s.guacHandoffDenied(w, r, "not_navigation", o.UserID)
		return
	}
	if reason != "" {
		s.guacHandoffDenied(w, r, reason, o.UserID)
		return
	}
	now := s.GuacHost.Clock()
	actor, reason := s.guacHostLive(o, now, now, false, now)
	if reason != "" {
		s.guacHandoffDenied(w, r, reason, o.UserID)
		return
	}
	if !strings.HasPrefix(next, guacPrefix) || strings.HasPrefix(next, "//") || strings.Contains(next, "\\") {
		next = guacPrefix
	}
	if s.GuacHost.SignIn(w, r, o) == nil {
		s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeUnavailable, "Too many people are signed in to remote sessions. Try again later."))
		return
	}
	ctx := authz.WithActor(r.Context(), actor)
	s.Audit.Record(ctx, "session.guacamole_handoff", audit.Success, "user:"+o.UserID, map[string]any{"host": s.GuacHost.Name})
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// guacSID is the session a Guacamole host sign-in binds its Guacamole
// sessions to: the console session, or behind a sign-in proxy (where every
// browser of a user shares one) the console session and this sign-in, so
// ending one browser's sign-in ends only that browser's desktops.
func guacSID(g *guac.HostGrant) string {
	if g.Owner.IssuedAt.IsZero() {
		return g.Owner.SID + "#" + g.BindID()
	}
	return g.Owner.SID
}

// bindStart is when the absolute limit of a sign-in and its Guacamole
// sessions runs from: the console sign-in, or behind a sign-in proxy (which
// RemoteHound does not time) the binding's first handoff.
func bindStart(g *guac.HostGrant) time.Time {
	if g.Owner.IssuedAt.IsZero() {
		return g.Start()
	}
	return g.Owner.IssuedAt
}

// grantLive is guacHostLive for a sign-in: the absolute limit runs from the
// console sign-in, or behind a sign-in proxy (which RemoteHound does not
// time) from this sign-in's handoff; idle from its last request unless a
// tunnel of it is open.
func (s *Server) grantLive(g *guac.HostGrant, now time.Time) (*authz.Actor, string) {
	return s.guacHostLive(g.Owner, bindStart(g), g.LastUsed(), g.InUse(), now)
}

// endGuacHostGrant ends a sign-in whose console session no longer holds, and
// the Guacamole sessions opened through it (Guacamole is asked to end them,
// which closes their tunnels), audited like the expiry job's.
func (s *Server) endGuacHostGrant(ctx context.Context, g *guac.HostGrant, reason string) {
	s.GuacHost.End(g)
	logx.L().InfoContext(ctx, "Guacamole host sign-in ended", logx.Event("guacamole.host_signin_ended"), slog.String("app.reason", reason))
	if s.GuacSessions == nil {
		return
	}
	sid := guacSID(g)
	ended := s.GuacSessions.Expire(ctx, func(o guac.Owner, _ time.Time, _ bool) string {
		if o.UserID == g.Owner.UserID && o.SID == sid {
			return reason
		}
		return ""
	})
	for _, e := range ended {
		s.Audit.Record(ctx, "session.guacamole_expired", audit.Success, "user:"+e.UserID,
			map[string]any{"reason": e.Reason, "guacamole_sessions": e.Tokens, "via": "guacamole_host"})
	}
	s.recordUploadEnds(s.GuacSessions.TakeUserUploadEnds(g.Owner.UserID)) // uploads open on them: session_ended
}

// guacHostLive is the per-request check of a Guacamole host sign-in: the
// console session it came from must still be one the console would accept
// (user present and enabled, same session generation — Sign out and every
// access change bump it —, held by the sign-in ledger), and within the idle
// and absolute limits in Settings, the absolute one counted from start and
// idle from lastUsed unless inUse. It returns the user as an actor, or why not.
func (s *Server) guacHostLive(o guac.Owner, start, lastUsed time.Time, inUse bool, now time.Time) (*authz.Actor, string) {
	var actor *authz.Actor
	reason := ""
	s.Store.View(func(st *model.State) {
		u, ok := st.Users[o.UserID]
		switch {
		case !ok:
			reason = "user_deleted"
		case u.Disabled:
			reason = "user_disabled"
		case u.SessionGen != o.Gen:
			reason = "sessions_ended"
		case !auth.SignInHeld(st, o.UserID, o.SID, o.IssuedAt, now):
			reason = "session_ended"
		case st.Settings.SessionAbsoluteHours > 0 &&
			now.Sub(start) > time.Duration(st.Settings.SessionAbsoluteHours)*time.Hour:
			reason = "absolute_timeout"
		case !inUse && st.Settings.SessionIdleMinutes > 0 &&
			now.Sub(lastUsed) > time.Duration(st.Settings.SessionIdleMinutes)*time.Minute:
			reason = "idle_timeout"
		default:
			actor = authz.ActorOf(u)
		}
	})
	return actor, reason
}

// sweepGuacHost ends the Guacamole host's sign-ins whose console session no
// longer holds, with their Guacamole sessions (each request checks its own as
// well), and drops those only past their cap; run with the session expiry job.
func (s *Server) sweepGuacHost(ctx context.Context) {
	if s.GuacHost == nil {
		return
	}
	now := s.GuacHost.Clock()
	for _, e := range s.GuacHost.Sweep(func(g *guac.HostGrant) string {
		_, reason := s.grantLive(g, now)
		return reason
	}) {
		if e.Reason != guac.ReasonCapped {
			s.endGuacHostGrant(ctx, e.Grant, e.Reason)
		}
	}
}
