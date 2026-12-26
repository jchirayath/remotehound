// Package svcproxy serves the web pages of devices (ADR-0020 §2): each
// approved http/https service on its own host under RH_SERVICE_DOMAIN, a
// separate site from the console, reached through the device's tunnel.
//
// Sign-in on a service host: the console mints a one-time link (60 s, bound
// to the person, their console session and the service). Redeeming it on the
// service's host sets a host-only cookie there and nowhere else. Every
// request then asks Hooks.Live whether the person may still use the service
// (console session live, device.connect, device not at risk, service still
// approved); a "no" ends the sign-in and closes its connections. The console's
// own cookie never reaches a service host (another site), and nothing
// RemoteHound holds is forwarded to the device: the proxy's cookie, the
// sign-in proxy's identity headers and its shared secret are removed.
//
// Toward the browser the proxy removes Strict-Transport-Security (a device
// must not pin the whole service domain), Set-Cookie with a Domain attribute
// (a service must not set cookies for another) or with the proxy's own
// cookie name, and Alt-Svc; it adds X-Robots-Tag: noindex. A Location that
// points at the device's own address for the service (localhost, 127.0.0.1,
// [::1] or its target, on the target's port) is pointed at the service's
// host instead. Bodies are streamed, never rewritten. WebSockets pass
// through.
//
// No page may install a service worker on its host (a request with
// Service-Worker: script is refused): one would keep answering for the page
// after access ended, where the proxy no longer sees the requests. When a
// sign-in or public link has ended, the host's answers to a browser that
// presents the host's marker cookie carry Clear-Site-Data: "storage", which
// also unregisters any service worker. The marker is set with the access
// cookie, outlives it (30 days), grants nothing and is a MAC of the host's
// label, so a made-up one wipes nothing and tells nobody anything. Every proxied answer has Vary:
// Service-Worker, so the HTTP cache cannot hand a plain fetch's copy of a
// script to a service worker request.
package svcproxy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"html"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
)

// Limits.
const (
	LinkTTL   = 60 * time.Second // a one-time link
	MaxSignIn = 8 * time.Hour    // a sign-in on a service host, at most
	MaxConns  = 32               // concurrent requests per sign-in
	OpenPath  = "/__remotehound/open"
	// BackPath is where the console sends the browser back after checking
	// that it belongs to the link's owner (ADR-0021 5a), with a second code.
	BackPath = "/__remotehound/back"
	// CertPath is the warning page's Continue (POST, ADR-0021 5b).
	CertPath = "/__remotehound/certificate"
	// ConfirmPath is the console's own route that makes that check.
	ConfirmPath    = "/api/v1/web/confirm"
	BounceTTL      = 30 * time.Second // each of the two hops through the console
	maxLinks       = 10000
	maxGrants      = 10000
	labelLen       = 10
	maxPerUser     = 16 // sign-ins per person; a 17th ends their oldest
	headerTimeout  = 60 * time.Second
	handshakeLimit = 10 * time.Second
	// MarkerMaxAge: how long a host's marker cookie (no access, only "this
	// browser opened this host") outlives any sign-in or link on it.
	MarkerMaxAge = 30 * 24 * time.Hour
)

// Target is one web service as the console approved it.
type Target struct {
	DeviceID   string
	ServiceID  string
	Kind       string // "http" or "https"
	TargetHost string // as the device reported it ("localhost" for itself)
	TargetPort int
	// CertFingerprint pins an https target's certificate (lower-case hex
	// pairs joined by ':'): any other is refused. Without a pin, the first
	// certificate is remembered (CertHooks) and a different one later shows
	// a warning, unless CertAny says an admin chose to accept any (device
	// services often make a new self-signed one at every start).
	CertFingerprint string
	CertAny         bool
}

// CertHooks remembers https certificates on first use (ADR-0021 5b). Hooks
// that do not implement it accept any certificate without a pin.
type CertHooks interface {
	// CertSeen remembers fp as t's certificate when none is remembered yet,
	// and returns the remembered one.
	CertSeen(t Target, fp string) string
	// CertChanged records that t presented fp, not the remembered one.
	CertChanged(t Target, remembered, fp string)
	// CertContinued records that o chose to open t anyway.
	CertContinued(r *http.Request, o Owner, t Target, remembered, fp string)
}

// CertChangedError is a handshake refused because the certificate is not
// the remembered one.
type CertChangedError struct{ Remembered, Presented string }

func (e *CertChangedError) Error() string {
	return "the certificate is not the one remembered for this page"
}

// Owner is the person a link or sign-in belongs to, with their console
// session (the same shape as a Guacamole owner).
type Owner struct {
	UserID   string
	SID      string
	Gen      int
	IssuedAt time.Time // zero behind a sign-in proxy
}

// Hooks connects the proxy to the rest of the server.
type Hooks interface {
	// Resolve finds the approved web service whose host label is label.
	Resolve(label string) (Target, bool)
	// Live says why o may no longer use t ("" = may), lastUsed being the
	// sign-in's last request. Asked on every request, from memory.
	Live(o Owner, t Target, lastUsed, now time.Time) string
	// Dial opens one connection to t through the device's tunnel.
	Dial(ctx context.Context, t Target) (net.Conn, error)
	// Opened records a sign-in as a session in connection history and
	// returns its ID; Closed ends it with the bytes moved.
	Opened(o Owner, t Target, clientAddr string) string
	Closed(sessionID string, in, out int64)
	// Denied audits a refused link or request (reason is a short code).
	Denied(r *http.Request, reason string, attrs map[string]any)
	// ClientIP is the browser's address, as the API's trusted-proxy rules
	// read it.
	ClientIP(r *http.Request) string
}

// Proxy is the handler for every host under Domain.
type Proxy struct {
	Domain     string        // lower case, e.g. rh-services.net
	ConsoleURL func() string // where "open it again" sends people; read per request (Settings can change it)
	Insecure   bool          // development over http: a cookie without __Host-/Secure
	Hooks      Hooks
	// StripHeaders are request headers never forwarded to a device: the
	// sign-in proxy's identity headers and shared secret.
	StripHeaders []string
	// MarkerMAC is the server's keyed MAC (auth.Sessions.MAC under a purpose
	// of its own) that binds a host's marker cookie to that host. Without it
	// no marker is set, and only a sign-in the per-request check ends clears
	// the host's storage.
	MarkerMAC func([]byte) []byte
	Now       func() time.Time

	mu      sync.Mutex
	bounces map[string]*link  // sha256(code) -> a link redeemed, on its way through the console (ADR-0021 5a)
	backs   map[string]*link  // sha256(code) -> a link the console confirmed, on its way back
	links   map[string]*link  // sha256(token) -> link
	grants  map[string]*grant // sha256(cookie) -> grant
	pub     map[string]*grant // public link host label -> its proxy (public.go)
	rate    map[string]*bucket
	ratePer map[string]int // buckets per link label
}

type link struct {
	owner   Owner
	target  Target
	label   string
	expires time.Time
	// browser: SHA-256 of the one-time cookie set on the page's host when the
	// link was redeemed; the way back from the console needs that same
	// browser, so a confirmed code cannot be forwarded either (ADR-0021 5a).
	browser string
}

type grant struct {
	owner     Owner
	target    Target
	label     string
	sessionID string
	expires   time.Time
	created   time.Time
	lastUsed  atomic.Int64 // unix nanoseconds
	slots     chan struct{}
	transport *http.Transport
	proxy     *httputil.ReverseProxy
	in, out   atomic.Int64
	connMu    sync.Mutex
	conns     map[net.Conn]struct{}
	ended     atomic.Bool
	swLogged  atomic.Bool // a refused service worker was logged for this sign-in or link
	publicID  string      // a public link's proxy (public.go): its link ID
	// ADR-0021 5b: the changed certificate last shown on the warning page,
	// and the one the person chose to continue with.
	certPending atomic.Pointer[CertChangedError]
	certOK      atomic.Pointer[string]
}

// Ended is one sign-in (or, with LinkID, one public link) that ended, for
// the audit trail.
type Ended struct {
	UserID    string
	DeviceID  string
	ServiceID string
	SessionID string
	Reason    string
	LinkID    string // a public link (public.go)
}

func (p *Proxy) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Proxy) cookieName() string {
	if p.Insecure {
		return "rh_svc"
	}
	return "__Host-rh_svc"
}

// openCookie marks the browser that redeemed l, until it comes back from
// the console. Each link has its own (named from the nonce's hash), so two
// pages opened at once do not overwrite each other. Its name starts with
// cookieName, so the device never sees it nor can set it by a header; a
// page's own script can still plant one on its host (THREAT_MODEL E10).
func (p *Proxy) openCookie(l *link) string { return p.cookieName() + "_open_" + l.browser[:8] }

// ownCookie: the proxy's own cookies on a host are every name that starts
// with its cookie name (rh_svc, rh_svc_open; rh_pub on a public link).
func ownCookie(name, prefix string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), strings.ToLower(prefix))
}

func hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// Label returns the service label of host when it is <label>.<Domain>.
func (p *Proxy) Label(host string) (string, bool) {
	if p == nil || p.Domain == "" {
		return "", false
	}
	h := strings.ToLower(host)
	if hp, _, err := net.SplitHostPort(h); err == nil {
		h = hp
	}
	h = strings.TrimSuffix(h, ".")
	label, ok := strings.CutSuffix(h, "."+p.Domain)
	if !ok || (len(label) != labelLen && len(label) != PublicLabelLen) {
		return "", false
	}
	for _, c := range label {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return "", false
		}
	}
	return label, true
}

// Handles reports whether host belongs to the service domain (the domain
// itself or any name under it): such requests never reach the console.
func (p *Proxy) Handles(host string) bool {
	if p == nil || p.Domain == "" {
		return false
	}
	h := strings.ToLower(host)
	if hp, _, err := net.SplitHostPort(h); err == nil {
		h = hp
	}
	h = strings.TrimSuffix(h, ".")
	return h == p.Domain || strings.HasSuffix(h, "."+p.Domain)
}

// URL is the origin of a service's host.
func (p *Proxy) URL(label string) string {
	scheme := "https"
	if p.Insecure {
		scheme = "http"
	}
	return scheme + "://" + label + "." + p.Domain
}

// Mint makes a one-time link that signs o in on t's host.
func (p *Proxy) Mint(o Owner, t Target, label string) (string, error) {
	if _, ok := p.Label(label + "." + p.Domain); !ok {
		return "", errors.New("bad service label")
	}
	tok := ids.Hex(32)
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.links == nil {
		p.links = map[string]*link{}
	}
	for k, l := range p.links {
		if now.After(l.expires) {
			delete(p.links, k)
		}
	}
	if len(p.links) >= maxLinks {
		return "", errors.New("too many open links")
	}
	p.links[hash(tok)] = &link{owner: o, target: t, label: label, expires: now.Add(LinkTTL)}
	return p.URL(label) + OpenPath + "?" + url.Values{"token": {tok}}.Encode(), nil
}

// ServeHTTP serves one request on a service host.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	label, ok := p.Label(r.Host)
	if !ok {
		p.page(w, http.StatusNotFound, "No such page", "This address does not belong to any service.")
		return
	}
	if len(label) == PublicLabelLen {
		p.servePublic(w, r, label)
		return
	}
	t, ok := p.Hooks.Resolve(label)
	if !ok {
		p.page(w, http.StatusNotFound, "No such page", "This service does not exist or is no longer approved.")
		return
	}
	if r.URL.Path == OpenPath {
		p.redeem(w, r, label, t)
		return
	}
	if r.URL.Path == BackPath {
		p.finish(w, r, label, t)
		return
	}
	if !sameOrigin(r) {
		metrics.Default.Inc("remotehound_webproxy_requests_total", "Requests to device web pages (ADR-0020).", "outcome", "cross_origin")
		p.page(w, http.StatusForbidden, "Not allowed", "This request came from another page. Open the page itself instead.")
		return
	}
	g := p.grantOf(r, label)
	if g == nil {
		// No live sign-in: the host's marker shows that this browser had one
		// here (revoked, signed out, End, or expired and its access cookie
		// dropped). Without it nothing is wiped: from another site SameSite
		// holds both cookies back, even while the browser is signed in.
		p.clearIfMarked(w, r, label, false)
		p.signedOut(w, r, "no_sign_in")
		return
	}
	now := p.now()
	if reason := p.check(g, t, now); reason != "" {
		p.end(g, reason)
		p.wipe(w, false) // the request carried the sign-in's own cookie
		p.signedOut(w, r, reason)
		return
	}
	if serviceWorker(r) {
		p.refuseServiceWorker(w, g)
		return
	}
	select {
	case g.slots <- struct{}{}:
	default:
		metrics.Default.Inc("remotehound_webproxy_requests_total", "Requests to device web pages (ADR-0020).", "outcome", "busy")
		p.page(w, http.StatusTooManyRequests, "Too many connections", "This page has too many requests open at once. Wait a moment and reload.")
		return
	}
	defer func() { <-g.slots }()
	g.lastUsed.Store(now.UnixNano())
	if r.URL.Path == CertPath {
		p.certContinue(w, r, g)
		return
	}
	metrics.Default.Inc("remotehound_webproxy_requests_total", "Requests to device web pages (ADR-0020).", "outcome", "proxied")
	g.proxy.ServeHTTP(w, r)
}

// SameOrigin is sameOrigin for another host of RemoteHound's own (the
// Guacamole host, RH_GUAC_HOST), whose sign-in cookie is SameSite=Lax too.
func SameOrigin(r *http.Request) bool { return sameOrigin(r) }

// sameOrigin refuses requests another page started. Every service host is
// under one service domain, so to the browser they are the same site and a
// SameSite=Lax cookie rides along on requests between them: without this, a
// compromised device's page could post to, or open a WebSocket on, another
// device's page as the signed-in person. A top-level navigation (a link, a
// bookmark) is still let in; subrequests, form posts and WebSocket upgrades
// from another origin are not. A GET with neither Sec-Fetch-Site nor Origin
// is let in, because a navigation in an older browser (Safari before 16.4)
// looks exactly like that: there, a sibling page can still trigger a signed-in
// GET (an image or script load), as THREAT_MODEL E10 records.
func sameOrigin(r *http.Request) bool {
	navigation := (r.Method == http.MethodGet || r.Method == http.MethodHead) && !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
		r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
	if o := r.Header.Get("Origin"); o != "" {
		if u, err := url.Parse(o); err == nil && o != "null" && strings.EqualFold(u.Host, r.Host) {
			return true
		}
		return navigation
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "": // an older browser: it sends Origin on every POST and WebSocket
		return r.Method == http.MethodGet || r.Method == http.MethodHead
	}
	return navigation
}

// check is the per-request decision for a live sign-in.
func (p *Proxy) check(g *grant, t Target, now time.Time) string {
	switch {
	case g.ended.Load():
		return "ended"
	case now.After(g.expires):
		return "expired"
	case t.ServiceID != g.target.ServiceID || t.DeviceID != g.target.DeviceID || t.CertFingerprint != g.target.CertFingerprint ||
		t.CertAny != g.target.CertAny:
		return "service_changed"
	}
	return p.Hooks.Live(g.owner, g.target, time.Unix(0, g.lastUsed.Load()), now)
}

func (p *Proxy) grantOf(r *http.Request, label string) *grant {
	c, err := r.Cookie(p.cookieName())
	if err != nil || c.Value == "" {
		return nil
	}
	p.mu.Lock()
	g := p.grants[hash(c.Value)]
	p.mu.Unlock()
	if g == nil || g.label != label {
		return nil
	}
	return g
}

func (p *Proxy) redeem(w http.ResponseWriter, r *http.Request, label string, t Target) {
	if r.Method != http.MethodGet {
		p.page(w, http.StatusMethodNotAllowed, "Not allowed", "Open this page from RemoteHound.")
		return
	}
	// Only a top-level navigation signs in (where the browser says what it
	// is): no image, script or frame on another page can redeem a link.
	if m := r.Header.Get("Sec-Fetch-Mode"); m != "" && (m != "navigate" || r.Header.Get("Sec-Fetch-Dest") != "document") {
		p.Hooks.Denied(r, "not_navigation", nil)
		p.signedOut(w, r, "bad_link")
		return
	}
	tok := r.URL.Query().Get("token")
	now := p.now()
	p.mu.Lock()
	l := p.links[hash(tok)]
	if l != nil {
		delete(p.links, hash(tok)) // one use, whatever happens next
	}
	p.mu.Unlock()
	switch {
	case tok == "" || l == nil:
		p.Hooks.Denied(r, "bad_link", nil)
		p.signedOut(w, r, "bad_link")
		return
	case now.After(l.expires):
		p.Hooks.Denied(r, "link_expired", map[string]any{"service": l.target.ServiceID})
		p.signedOut(w, r, "link_expired")
		return
	case subtle.ConstantTimeCompare([]byte(l.label), []byte(label)) != 1 || l.target.ServiceID != t.ServiceID:
		p.Hooks.Denied(r, "wrong_host", map[string]any{"service": l.target.ServiceID})
		p.signedOut(w, r, "bad_link")
		return
	}
	if reason := p.Hooks.Live(l.owner, t, now, now); reason != "" {
		p.Hooks.Denied(r, reason, map[string]any{"service": t.ServiceID})
		p.signedOut(w, r, reason)
		return
	}
	// ADR-0021 5a: the link alone signs nobody in. The browser goes to the
	// console, top level, where its own session cookie shows whose it is;
	// only the link's owner is sent back with a second code. A link sent to
	// someone else (login CSRF) ends there.
	if p.console() == "" {
		p.page(w, http.StatusServiceUnavailable, "Not set up", "This server has no public URL, so it cannot check who opens this page.")
		return
	}
	nonce := ids.Hex(32)
	l.browser = hash(nonce)
	code := p.stash(&p.bounces, l, now)
	if code == "" {
		p.page(w, http.StatusServiceUnavailable, "Busy", "Too many pages are being opened at once. Try again in a moment.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: p.openCookie(l), Value: nonce, Path: "/", HttpOnly: true, Secure: !p.Insecure,
		SameSite: http.SameSiteLaxMode, MaxAge: int(2 * BounceTTL / time.Second)})
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, strings.TrimSuffix(p.console(), "/")+ConfirmPath+"?"+url.Values{"c": {code}}.Encode(), http.StatusSeeOther)
}

// stash keeps l under a new one-time code for BounceTTL and returns the code
// ("" when too many are waiting).
func (p *Proxy) stash(m *map[string]*link, l *link, now time.Time) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if *m == nil {
		*m = map[string]*link{}
	}
	for k, x := range *m {
		if now.After(x.expires) {
			delete(*m, k)
		}
	}
	if len(*m) >= maxLinks {
		return ""
	}
	code := ids.Hex(32)
	c := *l
	c.expires = now.Add(BounceTTL)
	(*m)[hash(code)] = &c
	return code
}

// take removes and returns the link kept under code, if it has not expired.
func (p *Proxy) take(m map[string]*link, code string, now time.Time) *link {
	if code == "" || len(code) > 128 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	l := m[hash(code)]
	delete(m, hash(code)) // one use, whatever happens next
	if l == nil || now.After(l.expires) {
		return nil
	}
	return l
}

// Confirm is the console's half of opening a page (GET ConfirmPath?c=):
// o is the browser's console sign-in (nil when it has none). Only the
// link's owner, in the same console session, is sent back to the page's
// host; anyone else gets a page that says so, and the link is spent.
func (p *Proxy) Confirm(w http.ResponseWriter, r *http.Request, o *Owner) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	now := p.now()
	l := p.take(p.bounces, r.URL.Query().Get("c"), now)
	switch {
	case l == nil:
		p.Hooks.Denied(r, "bad_link", nil)
		p.page(w, http.StatusForbidden, "Open it from RemoteHound", "This link has expired or was already used. Open the page from the device's page in RemoteHound.")
		return
	case o == nil:
		p.Hooks.Denied(r, "wrong_browser", map[string]any{"service": l.target.ServiceID, "owner": l.owner.UserID})
		p.page(w, http.StatusForbidden, "Sign in to RemoteHound",
			"This browser is not signed in to RemoteHound at "+p.console()+". Sign in there, then open the page again from the device's page.")
		return
	case o.UserID != l.owner.UserID || o.SID != l.owner.SID || o.Gen != l.owner.Gen:
		p.Hooks.Denied(r, "wrong_browser", map[string]any{"service": l.target.ServiceID, "owner": l.owner.UserID})
		p.page(w, http.StatusForbidden, "This link is not yours",
			"This page was opened by another RemoteHound user, or in another browser. Open it yourself from the device's page in RemoteHound.")
		return
	}
	code := p.stash(&p.backs, l, now)
	if code == "" {
		p.page(w, http.StatusServiceUnavailable, "Busy", "Too many pages are being opened at once. Try again in a moment.")
		return
	}
	http.Redirect(w, r, p.URL(l.label)+BackPath+"?"+url.Values{"r": {code}}.Encode(), http.StatusSeeOther)
}

// finish signs the browser in on the page's host once the console has
// confirmed it (GET BackPath?r=).
func (p *Proxy) finish(w http.ResponseWriter, r *http.Request, label string, t Target) {
	if r.Method != http.MethodGet {
		p.page(w, http.StatusMethodNotAllowed, "Not allowed", "Open this page from RemoteHound.")
		return
	}
	if m := r.Header.Get("Sec-Fetch-Mode"); m != "" && (m != "navigate" || r.Header.Get("Sec-Fetch-Dest") != "document") {
		p.Hooks.Denied(r, "not_navigation", nil)
		p.signedOut(w, r, "bad_link")
		return
	}
	now := p.now()
	l := p.take(p.backs, r.URL.Query().Get("r"), now)
	switch {
	case l == nil:
		p.Hooks.Denied(r, "bad_link", nil)
		p.signedOut(w, r, "bad_link")
		return
	case subtle.ConstantTimeCompare([]byte(l.label), []byte(label)) != 1 || l.target.ServiceID != t.ServiceID:
		p.Hooks.Denied(r, "wrong_host", map[string]any{"service": l.target.ServiceID})
		p.signedOut(w, r, "bad_link")
		return
	}
	nonce := ""
	if c, err := r.Cookie(p.openCookie(l)); err == nil {
		nonce = c.Value
		http.SetCookie(w, &http.Cookie{Name: p.openCookie(l), Value: "", Path: "/", HttpOnly: true, Secure: !p.Insecure,
			SameSite: http.SameSiteLaxMode, MaxAge: -1})
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(hash(nonce)), []byte(l.browser)) != 1 {
		p.Hooks.Denied(r, "wrong_browser", map[string]any{"service": t.ServiceID, "owner": l.owner.UserID})
		p.page(w, http.StatusForbidden, "This link is not yours",
			"This page was opened in another browser. Open it yourself from the device's page in RemoteHound.")
		return
	}
	if reason := p.Hooks.Live(l.owner, t, now, now); reason != "" {
		p.Hooks.Denied(r, reason, map[string]any{"service": t.ServiceID})
		p.signedOut(w, r, reason)
		return
	}
	if old := p.grantOf(r, label); old != nil && !old.ended.Load() {
		if old.owner.UserID != l.owner.UserID {
			// Never swap a person's live sign-in for someone else's link
			// (login CSRF): they would act on the page as the other person.
			p.Hooks.Denied(r, "signed_in_as_other", map[string]any{"service": t.ServiceID})
			p.page(w, http.StatusConflict, "Signed in as someone else", "This browser is already signed in to this page as another RemoteHound user. Sign out of RemoteHound in this browser first, or use another browser.")
			return
		}
		p.end(old, "replaced")
	}
	expires := now.Add(MaxSignIn)
	cookie := ids.Hex(32)
	g := p.newGrant(l.owner, t, label, expires, now)
	var oldest *grant
	p.mu.Lock()
	if p.grants == nil {
		p.grants = map[string]*grant{}
	}
	mine := 0
	for _, x := range p.grants {
		if x.owner.UserID == l.owner.UserID {
			mine++
			if oldest == nil || x.created.Before(oldest.created) {
				oldest = x
			}
		}
	}
	full := len(p.grants) >= maxGrants && mine < maxPerUser
	p.mu.Unlock()
	if full {
		p.page(w, http.StatusServiceUnavailable, "Busy", "Too many people are signed in to device pages. Try again later.")
		return
	}
	if mine >= maxPerUser && oldest != nil {
		p.end(oldest, "too_many_sign_ins")
	}
	g.sessionID = p.Hooks.Opened(l.owner, t, p.Hooks.ClientIP(r)) // before anyone can see the grant
	p.mu.Lock()
	p.grants[hash(cookie)] = g
	p.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: p.cookieName(), Value: cookie, Path: "/", HttpOnly: true, Secure: !p.Insecure,
		SameSite: http.SameSiteLaxMode, MaxAge: int(MaxSignIn / time.Second)})
	p.setMarker(w, label, false)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (p *Proxy) newGrant(o Owner, t Target, label string, expires, now time.Time) *grant {
	return p.newGrantWith(o, t, label, expires, now, MaxConns, p.cookieName())
}

// newGrantWith: slots requests at once; cookieName is the proxy's own cookie
// on that host, never sent to the device nor settable by it.
func (p *Proxy) newGrantWith(o Owner, t Target, label string, expires, now time.Time, slots int, cookieName string) *grant {
	g := &grant{owner: o, target: t, label: label, expires: expires, created: now, slots: make(chan struct{}, slots), conns: map[net.Conn]struct{}{}}
	g.lastUsed.Store(now.UnixNano())
	dial := func(ctx context.Context) (net.Conn, error) {
		if g.ended.Load() {
			return nil, errors.New("signed out")
		}
		c, err := p.Hooks.Dial(ctx, t)
		if err != nil {
			return nil, err
		}
		cc := &countConn{Conn: c, g: g}
		g.connMu.Lock()
		g.conns[cc] = struct{}{}
		g.connMu.Unlock()
		if g.ended.Load() {
			cc.Close()
			return nil, errors.New("signed out")
		}
		return cc, nil
	}
	tr := &http.Transport{
		DialContext:           func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) },
		MaxConnsPerHost:       slots,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: headerTimeout,
		TLSHandshakeTimeout:   handshakeLimit,
		DisableCompression:    true,
		Proxy:                 nil,
	}
	if t.Kind == "https" {
		tr.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := dial(ctx)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(c, upstreamTLS(t))
			hctx, cancel := context.WithTimeout(ctx, handshakeLimit)
			defer cancel()
			if err := tc.HandshakeContext(hctx); err != nil {
				c.Close()
				return nil, err
			}
			if err := p.certCheck(g, t, tc.ConnectionState()); err != nil {
				tc.Close()
				return nil, err
			}
			return tc, nil
		}
	}
	g.transport = tr
	scheme := "http"
	if t.Kind == "https" {
		scheme = "https"
	}
	hostHeader := targetHost(t)
	strip := append([]string{}, p.StripHeaders...)
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host = scheme, hostHeader
			pr.Out.Host = hostHeader
			for _, h := range strip {
				pr.Out.Header.Del(h)
			}
			for k := range pr.Out.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-remotehound-") {
					pr.Out.Header.Del(k)
				}
			}
			pr.Out.Header.Del("Forwarded")
			dropCookie(pr.Out.Header, cookieName)
			// X-Forwarded-*: Rewrite has already removed what the browser sent.
			pr.Out.Header.Set("X-Forwarded-For", p.Hooks.ClientIP(pr.In))
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			if p.Insecure {
				pr.Out.Header.Set("X-Forwarded-Proto", "http")
			} else {
				pr.Out.Header.Set("X-Forwarded-Proto", "https")
			}
		},
		Transport:     tr,
		FlushInterval: -1,
		ErrorLog:      slog.NewLogLogger(logx.L().Handler(), slog.LevelDebug),
		ModifyResponse: func(res *http.Response) error {
			cleanResponse(res.Header, cookieName)
			if loc := res.Header.Get("Location"); loc != "" {
				res.Header.Set("Location", rewriteLocation(loc, t, p.URL(label)))
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var ce *CertChangedError
			if errors.As(err, &ce) {
				p.certChanged(w, r, g, ce)
				return
			}
			logx.L().WarnContext(r.Context(), "Device web page unreachable", logx.Event("webproxy.upstream_error"), logx.Err(err),
				slog.String("app.device.id", t.DeviceID), slog.String("app.service", t.ServiceID))
			metrics.Default.Inc("remotehound_webproxy_requests_total", "Requests to device web pages (ADR-0020).", "outcome", "upstream_error")
			p.page(w, http.StatusBadGateway, "The page did not answer", "The device is online, but the service behind it did not answer. Check that it is running on the device.")
		},
	}
	return g
}

// certCheck runs once the handshake is complete, so the device's service has
// proven it holds the certificate's key, and before any request is sent
// (ADR-0021 5b). Without a pin (upstreamTLS checks that) and without "any
// certificate", the first certificate is remembered and a later different
// one is refused until the person continues past the warning or an admin
// accepts it.
func (p *Proxy) certCheck(g *grant, t Target, cs tls.ConnectionState) error {
	ch, ok := p.Hooks.(CertHooks)
	if !ok || t.CertFingerprint != "" || t.CertAny {
		return nil
	}
	if len(cs.PeerCertificates) == 0 {
		return errors.New("no certificate")
	}
	fp := Fingerprint(cs.PeerCertificates[0].Raw)
	seen := ch.CertSeen(t, fp)
	if seen == "" || seen == fp {
		return nil
	}
	if ok := g.certOK.Load(); ok != nil && *ok == fp {
		ch.CertChanged(t, seen, fp) // still a change for admins (rate-limited there), only not for this sign-in
		return nil
	}
	return &CertChangedError{Remembered: seen, Presented: fp}
}

// upstreamTLS: device services usually have self-signed certificates, so
// none is checked against a CA. An admin's pin must match (certCheck does
// the rest).
func upstreamTLS(t Target) *tls.Config {
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} // nosemgrep: std.go.tls-bypass -- device services have self-signed certificates; an admin may pin one (VerifyConnection below, ADR-0020 §2, THREAT_MODEL E10)
	if h := t.TargetHost; h != "" && h != "localhost" && net.ParseIP(h) == nil {
		cfg.ServerName = h
	}
	if pin := strings.ToLower(t.CertFingerprint); pin != "" {
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			if Fingerprint(cs.PeerCertificates[0].Raw) != pin {
				return errors.New("certificate does not match the pinned fingerprint")
			}
			return nil
		}
	}
	return cfg
}

// Fingerprint is the SHA-256 of a DER certificate as lower-case hex pairs
// joined by ':' (the RDP pin's format).
func Fingerprint(der []byte) string {
	h := sha256.Sum256(der)
	b := make([]string, len(h))
	for i, x := range h {
		b[i] = hex.EncodeToString([]byte{x})
	}
	return strings.Join(b, ":")
}

// targetHost is the Host the device's service expects: its target as the
// device reported it, without the scheme's default port.
func targetHost(t Target) string {
	h := t.TargetHost
	if h == "" {
		h = "localhost"
	}
	if (t.Kind == "http" && t.TargetPort == 80) || (t.Kind == "https" && t.TargetPort == 443) {
		return h
	}
	return net.JoinHostPort(h, strconv.Itoa(t.TargetPort))
}

// dropCookie removes the proxy's own cookie from a request's Cookie headers.
func dropCookie(h http.Header, name string) {
	vs := h.Values("Cookie")
	if len(vs) == 0 {
		return
	}
	h.Del("Cookie")
	var kept []string
	for _, v := range vs {
		for _, part := range strings.Split(v, ";") {
			part = strings.TrimSpace(part)
			n, _, _ := strings.Cut(part, "=")
			if part == "" || ownCookie(n, name) {
				continue
			}
			kept = append(kept, part)
		}
	}
	if len(kept) > 0 {
		h.Set("Cookie", strings.Join(kept, "; "))
	}
}

// cleanResponse removes what a device must not send to the browser.
func cleanResponse(h http.Header, cookieName string) {
	h.Del("Strict-Transport-Security")
	h.Del("Public-Key-Pins")
	h.Del("Public-Key-Pins-Report-Only")
	h.Del("Alt-Svc")
	h.Del("Clear-Site-Data")            // browsers apply it to the whole service domain: every other page's sign-in
	h.Set("Origin-Agent-Cluster", "?1") // no document.domain games between service hosts
	if vs := h.Values("Set-Cookie"); len(vs) > 0 {
		h.Del("Set-Cookie")
		for _, v := range vs {
			c, err := http.ParseSetCookie(v)
			if err != nil || c.Domain != "" || ownCookie(c.Name, cookieName) || hasDomainAttr(v) {
				continue
			}
			h.Add("Set-Cookie", v)
		}
	}
	h.Set("X-Robots-Tag", "noindex, nofollow")
	// A script the browser cached from a plain fetch must not answer a later
	// service worker request (refused by the proxy) from the HTTP cache.
	h.Add("Vary", "Service-Worker")
}

// rewriteLocation points a redirect at the device's own address for the
// service (localhost, 127.0.0.1, [::1] or the target host as the device
// reported it, on the target's port; http or https, with or without a
// scheme) at origin, the service's host, keeping path, query and fragment
// as they were. A page that builds absolute redirects from its own address
// would otherwise send the browser to the person's own machine. Any other
// host or port, a relative Location and anything unparsable are left alone.
func rewriteLocation(loc string, t Target, origin string) string {
	scheme, rest := "", ""
	if strings.HasPrefix(loc, "//") { // network-path reference: the device's own scheme
		scheme, rest = t.Kind, loc[2:]
	} else {
		s, r, ok := strings.Cut(loc, "://")
		if !ok {
			return loc
		}
		scheme, rest = strings.ToLower(s), r
	}
	if scheme != "http" && scheme != "https" {
		return loc
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority, tail := rest[:end], rest[end:]
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		authority = authority[i+1:] // user info in a redirect is dropped with the host
	}
	host, port := authority, ""
	if h, pt, err := net.SplitHostPort(authority); err == nil {
		host, port = h, pt
	} else if strings.HasPrefix(authority, "[") && strings.HasSuffix(authority, "]") {
		host = authority[1 : len(authority)-1]
	} else if strings.Contains(authority, ":") {
		return loc
	}
	n := 80
	if scheme == "https" {
		n = 443
	}
	if port != "" {
		v, err := strconv.Atoi(port)
		if err != nil || v < 1 || v > 65535 {
			return loc
		}
		n = v
	}
	if n != t.TargetPort {
		return loc
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	own := strings.TrimSuffix(strings.ToLower(strings.Trim(t.TargetHost, "[]")), ".")
	if host != "localhost" && host != "127.0.0.1" && host != "::1" && (own == "" || host != own) {
		return loc
	}
	return origin + tail
}

// serviceWorker reports whether r is a browser fetching a service worker's
// script (to register or update it).
func serviceWorker(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Service-Worker")), "script")
}

// refuseServiceWorker answers a service worker's script with 403: nothing
// reaches the device. Counted every time, logged once per sign-in or link
// (a page may try at every load).
func (p *Proxy) refuseServiceWorker(w http.ResponseWriter, g *grant) {
	if g.publicID != "" {
		countPublic("service_worker")
	} else {
		metrics.Default.Inc("remotehound_webproxy_requests_total", "Requests to device web pages (ADR-0020).", "outcome", "service_worker")
	}
	if g.swLogged.CompareAndSwap(false, true) {
		logx.L().Info("Device web page tried to install a service worker; refused", logx.Event("webproxy.service_worker_denied"),
			slog.String("app.device.id", g.target.DeviceID), slog.String("app.service", g.target.ServiceID), slog.String("app.link.id", g.publicID))
	}
	p.pageWith(w, http.StatusForbidden, "Not allowed", "Pages opened through RemoteHound cannot install a service worker.", g.publicID == "")
}

// clearSite tells the browser to drop everything the page's host stored:
// local storage, IndexedDB, caches and service worker registrations. It is
// scoped to the origin (this host), unlike "cookies", which would reach every
// host under the service domain.
func clearSite(w http.ResponseWriter) { w.Header().Set("Clear-Site-Data", `"storage"`) }

// markerName is the host's marker cookie: it starts with the proxy's cookie
// name, so the device never sees it nor can set it.
func (p *Proxy) markerName(public bool) string {
	if public {
		return p.publicCookie() + "_m"
	}
	return p.cookieName() + "_m"
}

// markerValue binds a marker to the host's label ("" without MarkerMAC).
func (p *Proxy) markerValue(label string) string {
	if p.MarkerMAC == nil {
		return ""
	}
	return hex.EncodeToString(p.MarkerMAC([]byte("svcproxy-marker-v1:" + label)))
}

func (p *Proxy) setMarker(w http.ResponseWriter, label string, public bool) {
	v := p.markerValue(label)
	if v == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: p.markerName(public), Value: v, Path: "/", HttpOnly: true, Secure: !p.Insecure,
		SameSite: http.SameSiteLaxMode, MaxAge: int(MarkerMaxAge / time.Second)})
}

// wipe clears the host's storage and expires its marker.
func (p *Proxy) wipe(w http.ResponseWriter, public bool) {
	clearSite(w)
	if p.MarkerMAC != nil {
		http.SetCookie(w, &http.Cookie{Name: p.markerName(public), Value: "", Path: "/", HttpOnly: true, Secure: !p.Insecure,
			SameSite: http.SameSiteLaxMode, MaxAge: -1})
	}
}

// clearIfMarked wipes the host when r carries its genuine marker; any other
// value changes nothing in the answer.
func (p *Proxy) clearIfMarked(w http.ResponseWriter, r *http.Request, label string, public bool) {
	want := p.markerValue(label)
	if want == "" {
		return
	}
	c, err := r.Cookie(p.markerName(public))
	if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(want)) != 1 {
		return
	}
	p.wipe(w, public)
}

// hasDomainAttr catches a Domain attribute the parser might not report
// (an empty or odd value still scopes the cookie in some browsers).
func hasDomainAttr(v string) bool {
	for i, part := range strings.Split(v, ";") {
		if i == 0 {
			continue
		}
		n, _, _ := strings.Cut(strings.TrimSpace(part), "=")
		if strings.EqualFold(strings.TrimSpace(n), "domain") {
			return true
		}
	}
	return false
}

// end finishes a sign-in: no more requests, its connections closed, its
// session ended. Safe to call more than once.
func (p *Proxy) end(g *grant, reason string) bool {
	if !g.ended.CompareAndSwap(false, true) {
		return false
	}
	p.mu.Lock()
	for k, x := range p.grants {
		if x == g {
			delete(p.grants, k)
		}
	}
	if x, ok := p.pub[g.label]; ok && x == g {
		delete(p.pub, g.label)
	}
	p.mu.Unlock()
	g.connMu.Lock()
	cs := make([]net.Conn, 0, len(g.conns))
	for c := range g.conns {
		cs = append(cs, c)
	}
	g.connMu.Unlock()
	// In the background: a TLS close or a channel close can wait on a device
	// that stopped reading, and sign out, access changes and the sweep must
	// not. New requests are already refused (ended is set).
	go func() {
		for _, c := range cs {
			c.Close()
		}
		g.transport.CloseIdleConnections()
	}()
	if g.sessionID != "" {
		p.Hooks.Closed(g.sessionID, g.in.Load(), g.out.Load())
	}
	logx.L().Info("Device web page sign-in ended", logx.Event("webproxy.signin_end"), slog.String("user.id", g.owner.UserID),
		slog.String("app.device.id", g.target.DeviceID), slog.String("app.service", g.target.ServiceID), slog.String("app.reason", reason))
	return true
}

func (p *Proxy) snapshot() []*grant {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]*grant, 0, len(p.grants))
	for _, g := range p.grants {
		out = append(out, g)
	}
	return out
}

// Sweep ends every sign-in that may no longer be used (also those with a
// WebSocket open and no new request) and drops expired links. Run it every
// half minute or so.
func (p *Proxy) Sweep() []Ended {
	now := p.now()
	p.mu.Lock()
	for k, l := range p.links {
		if now.After(l.expires) {
			delete(p.links, k)
		}
	}
	p.mu.Unlock()
	var out []Ended
	for _, g := range p.snapshot() {
		t, ok := p.Hooks.Resolve(g.label)
		reason := "service_gone"
		if ok {
			reason = p.check(g, t, now)
		}
		if reason != "" && p.end(g, reason) {
			out = append(out, Ended{UserID: g.owner.UserID, DeviceID: g.target.DeviceID, ServiceID: g.target.ServiceID, SessionID: g.sessionID, Reason: reason})
		}
	}
	return append(out, p.sweepPublic(now)...)
}

// RevokeUser ends every sign-in of a user (sign out, access changes).
func (p *Proxy) RevokeUser(userID, reason string) int {
	n := 0
	for _, g := range p.snapshot() {
		if g.owner.UserID == userID && p.end(g, reason) {
			n++
		}
	}
	return n
}

// EndSession ends the sign-in recorded as session id (End in the console).
func (p *Proxy) EndSession(id string) bool {
	for _, g := range p.snapshot() {
		if g.sessionID == id {
			return p.end(g, "ended_by_user")
		}
	}
	return false
}

// Sessions lists the session IDs of live sign-ins.
func (p *Proxy) Sessions() map[string]bool {
	out := map[string]bool{}
	for _, g := range p.snapshot() {
		if g.sessionID != "" && !g.ended.Load() {
			out[g.sessionID] = true
		}
	}
	return out
}

// EndAll ends every sign-in (shutdown).
func (p *Proxy) EndAll() {
	for _, g := range p.snapshot() {
		p.end(g, "server_stopped")
	}
	for _, g := range p.publicSnapshot() {
		p.endPublic(g, "server_stopped")
	}
}

// signedOut tells a browser it is not (or no longer) signed in here.
func (p *Proxy) signedOut(w http.ResponseWriter, r *http.Request, reason string) {
	metrics.Default.Inc("remotehound_webproxy_requests_total", "Requests to device web pages (ADR-0020).", "outcome", "signed_out")
	msg := "Open this page from the device's page in RemoteHound."
	switch reason {
	case "link_expired", "bad_link":
		msg = "This link has expired or was already used. " + msg
	case "no_sign_in":
	default:
		msg = "Your access to this page ended. " + msg
	}
	p.page(w, http.StatusForbidden, "Open it from RemoteHound", msg)
}

// page writes a small HTML page of the proxy's own: no script, no styles
// from anywhere, never framed.
func (p *Proxy) page(w http.ResponseWriter, status int, title, msg string) {
	p.pageWith(w, status, title, msg, true)
}

func (p *Proxy) pageWith(w http.ResponseWriter, status int, title, msg string, consoleLink bool) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(status)
	link := ""
	if consoleLink && p.console() != "" {
		link = `<p><a href="` + html.EscapeString(p.console()) + `">Go to RemoteHound</a></p>`
	}
	_, _ = w.Write([]byte("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>" +
		html.EscapeString(title) + "</title><h1>" + html.EscapeString(title) + "</h1><p>" + html.EscapeString(msg) + "</p>" + link + "</html>\n"))
}

// countConn counts a sign-in's bytes and forgets itself when closed.
type countConn struct {
	net.Conn
	g    *grant
	once sync.Once
}

func (c *countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.g.in.Add(int64(n))
	return n, err
}

func (c *countConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.g.out.Add(int64(n))
	return n, err
}

func (c *countConn) Close() error {
	c.once.Do(func() {
		c.g.connMu.Lock()
		delete(c.g.conns, c)
		c.g.connMu.Unlock()
	})
	return c.Conn.Close()
}

// certChanged answers a request whose handshake met a certificate other
// than the remembered one. Nothing was sent to the page. A person sees a
// warning they may continue past; a public link's visitor cannot judge it,
// so the link's page is gone until an admin accepts the certificate.
func (p *Proxy) certChanged(w http.ResponseWriter, r *http.Request, g *grant, ce *CertChangedError) {
	if ch, ok := p.Hooks.(CertHooks); ok {
		ch.CertChanged(g.target, ce.Remembered, ce.Presented)
	}
	if g.publicID != "" {
		countPublic("cert_changed")
		p.publicPage(w, http.StatusNotFound, "This link has ended", "This shared page is no longer available. Ask the person who shared it for a new link.")
		return
	}
	metrics.Default.Inc("remotehound_webproxy_requests_total", "Requests to device web pages (ADR-0020).", "outcome", "cert_changed")
	if m := r.Header.Get("Sec-Fetch-Mode"); m != "" && (m != "navigate" || r.Header.Get("Sec-Fetch-Dest") != "document") {
		// A script's request (perhaps the real page's, still open): no
		// fingerprint to continue with, only that the page is held back.
		p.page(w, http.StatusConflict, "The page's certificate changed", "Reload the page to see why it is held back.")
		return
	}
	g.certPending.Store(ce)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(http.StatusConflict) // not a server error: the page is up, its certificate is in question
	console := ""
	if p.console() != "" {
		console = `<p><a href="` + html.EscapeString(p.console()) + `">Go back to RemoteHound</a></p>`
	}
	_, _ = w.Write([]byte("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">" +
		"<title>The page's certificate changed</title><h1>The page's certificate changed</h1>" +
		"<p>This page now presents a different certificate from the one RemoteHound remembered the first time it was opened. " +
		"That is expected after the service was reinstalled or its certificate renewed. It can also mean something on the device's network " +
		"is pretending to be the page, and would see what you type there.</p>" +
		"<p>Remembered: <code>" + html.EscapeString(ce.Remembered) + "</code><br>Now: <code>" + html.EscapeString(ce.Presented) + "</code></p>" +
		"<p>RemoteHound's admins were told. If you continue, this holds for your sign-in on this page only, and is recorded.</p>" +
		"<form method=\"post\" action=\"" + CertPath + "\"><input type=\"hidden\" name=\"fp\" value=\"" + html.EscapeString(ce.Presented) + "\">" +
		"<button type=\"submit\">Continue anyway</button></form>" + console + "</html>\n"))
}

// certContinue: the person continues past the warning, for this sign-in and
// this certificate only (POST CertPath, from the warning page itself).
func (p *Proxy) certContinue(w http.ResponseWriter, r *http.Request, g *grant) {
	if r.Method != http.MethodPost {
		p.page(w, http.StatusMethodNotAllowed, "Not allowed", "Continue from the warning page.")
		return
	}
	// Only a person's click on the warning page continues: a browser marks it
	// with Sec-Fetch-User, which no script can set (an older browser without
	// Sec-Fetch headers is let in, as for sameOrigin).
	if m := r.Header.Get("Sec-Fetch-Mode"); m != "" && (m != "navigate" || r.Header.Get("Sec-Fetch-Dest") != "document" || r.Header.Get("Sec-Fetch-User") != "?1") {
		p.page(w, http.StatusForbidden, "Not allowed", "Continue from the warning page, with its button.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	fp := ""
	if err := r.ParseForm(); err == nil {
		fp = r.PostForm.Get("fp")
	}
	ce := g.certPending.Load()
	if ce == nil || fp == "" || subtle.ConstantTimeCompare([]byte(fp), []byte(ce.Presented)) != 1 {
		p.page(w, http.StatusConflict, "The certificate changed again", "Reload the page to see the certificate it presents now.")
		return
	}
	g.certOK.Store(&ce.Presented)
	if ch, ok := p.Hooks.(CertHooks); ok {
		ch.CertContinued(r, g.owner, g.target, ce.Remembered, ce.Presented)
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// console is the console's public URL now, or "" when none is set.
func (p *Proxy) console() string {
	if p.ConsoleURL == nil {
		return ""
	}
	return p.ConsoleURL()
}
