package svcproxy

// Public links (ADR-0020 §5): a web service shown to people without an
// account, for a limited time, on a host of its own under the service
// domain. Nobody signs in; instead, every request is checked against the
// link (PublicHooks.PublicLive), bounded per link and per address, and the
// first visit in a browser shows a banner naming the server, never the
// device.

import (
	"crypto/subtle"
	"html"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
)

// Public link limits (ADR-0020 §5).
const (
	PublicLabelLen      = 12                     // web pages' labels are 10: the two never collide
	PublicMaxConns      = 20                     // concurrent requests per link
	PublicPerMinute     = 60                     // requests a minute per address and link
	PublicMaxBody       = 10 << 20               // request bodies
	SharePath           = "/__remotehound/share" // the link itself: SharePath?k=<key>
	ContinuePath        = "/__remotehound/continue"
	publicKeyLen        = 32               // bytes (256 bits)
	maxRateEntries      = 20000            // per-address buckets kept at most, all links together
	maxRatePerLink      = 2000             // and per link, so one link's flood cannot lock out the others
	rateIdle            = 10 * time.Minute // a bucket unused this long is dropped
	publicCookieMaxSecs = 7 * 24 * 3600
)

// PublicTarget is one live public link.
type PublicTarget struct {
	Target
	LinkID string
	// KeyHash is the SHA-256 (hex) of the link's key. The host label is no
	// secret (certificate transparency logs publish every host that gets a
	// certificate); the key, shown once when the link is made, is.
	KeyHash    string
	Expires    time.Time
	ServerName string // shown on the banner; never the device's name
}

// NewPublicKey makes a public link's key and the hash to store.
func NewPublicKey() (key, keyHash string) {
	key = ids.Hex(publicKeyLen)
	return key, hash(key)
}

// ShareURL is the address of a public link with its key.
func (p *Proxy) ShareURL(label, key string) string {
	return p.URL(label) + SharePath + "?" + url.Values{"k": {key}}.Encode()
}

func keyMatches(key, keyHash string) bool {
	if key == "" || len(key) > 128 || keyHash == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hash(key)), []byte(keyHash)) == 1
}

// PublicHooks is implemented by Hooks that serve public links.
type PublicHooks interface {
	// PublicResolve finds the live public link whose host label is label.
	PublicResolve(label string) (PublicTarget, bool)
	// PublicLive says why the link may no longer be used ("" = may).
	PublicLive(linkID string, now time.Time) string
	// PublicEnded records that the proxy stopped serving a link, with the
	// bytes it moved since it started serving it.
	PublicEnded(linkID, reason string, in, out int64)
}

// bucket is a token bucket of PublicPerMinute.
type bucket struct {
	tokens float64
	last   time.Time
	label  string
}

func (p *Proxy) publicHooks() PublicHooks {
	ph, _ := p.Hooks.(PublicHooks)
	return ph
}

func (p *Proxy) publicCookie() string {
	if p.Insecure {
		return "rh_pub"
	}
	return "__Host-rh_pub"
}

func countPublic(outcome string) {
	metrics.Default.Inc("remotehound_publiclink_requests_total", "Requests to public links (ADR-0020 §5).", "outcome", outcome)
}

// rateKey is the address a limit counts: an IPv6 address by its /64, which
// one customer usually holds whole (as device.new_address counts them).
func rateKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if a.Is4() || a.Is4In6() {
		return a.Unmap().String()
	}
	pfx, _ := a.Prefix(64)
	return pfx.String()
}

// allow takes one request from the bucket of (label, address). A full table
// refuses new addresses without scanning it (the sweep drops idle buckets),
// and each link has its own share of it.
func (p *Proxy) allow(label, ip string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rate == nil {
		p.rate = map[string]*bucket{}
		p.ratePer = map[string]int{}
	}
	k := label + "|" + rateKey(ip)
	b := p.rate[k]
	if b == nil {
		if len(p.rate) >= maxRateEntries || p.ratePer[label] >= maxRatePerLink {
			return false // full of live addresses: refuse new ones rather than grow
		}
		b = &bucket{tokens: PublicPerMinute, last: now, label: label}
		p.rate[k] = b
		p.ratePer[label]++
	}
	b.tokens += now.Sub(b.last).Minutes() * PublicPerMinute
	if b.tokens > PublicPerMinute {
		b.tokens = PublicPerMinute
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// publicGrant returns the proxy for a live link, making it on first use.
func (p *Proxy) publicGrant(pt PublicTarget, label string, now time.Time) *grant {
	var stale *grant
	defer func() {
		if stale != nil { // the target changed (a pinned certificate): its connections end with it
			p.end(stale, "service_changed")
		}
	}()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pub == nil {
		p.pub = map[string]*grant{}
	}
	if g, ok := p.pub[label]; ok && !g.ended.Load() {
		if g.target == pt.Target && g.publicID == pt.LinkID {
			return g
		}
		stale = g
	}
	g := p.newGrantWith(Owner{}, pt.Target, label, pt.Expires, now, PublicMaxConns, p.publicCookie())
	g.publicID = pt.LinkID
	// Visitors share this proxy, so no connection to the device is reused
	// between requests: a page that signs in per connection (NTLM,
	// Negotiate) would otherwise hand one visitor's sign-in to the next.
	g.transport.DisableKeepAlives = true
	clean := g.proxy.ModifyResponse
	g.proxy.ModifyResponse = func(res *http.Response) error {
		if err := clean(res); err != nil {
			return err
		}
		res.Header.Set("X-Robots-Tag", "noindex, nofollow")
		return nil
	}
	p.pub[label] = g
	return g
}

func (p *Proxy) publicSnapshot() []*grant {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]*grant, 0, len(p.pub))
	for _, g := range p.pub {
		out = append(out, g)
	}
	return out
}

// endPublic stops serving a link and reports it once.
func (p *Proxy) endPublic(g *grant, reason string) bool {
	if !p.end(g, reason) {
		return false
	}
	if ph := p.publicHooks(); ph != nil {
		ph.PublicEnded(g.publicID, reason, g.in.Load(), g.out.Load())
	}
	return true
}

// EndPublic stops serving the link linkID now (revoked, service changed).
func (p *Proxy) EndPublic(linkID, reason string) bool {
	for _, g := range p.publicSnapshot() {
		if g.publicID == linkID {
			return p.endPublic(g, reason)
		}
	}
	return false
}

// EndAllPublic stops serving every link (public links turned off).
func (p *Proxy) EndAllPublic(reason string) int {
	n := 0
	for _, g := range p.publicSnapshot() {
		if p.endPublic(g, reason) {
			n++
		}
	}
	return n
}

func (p *Proxy) sweepPublic(now time.Time) []Ended {
	ph := p.publicHooks()
	if ph == nil {
		return nil
	}
	var out []Ended
	for _, g := range p.publicSnapshot() {
		reason := ""
		if now.After(g.expires) {
			reason = "expired"
		} else {
			reason = ph.PublicLive(g.publicID, now)
		}
		if reason != "" && p.endPublic(g, reason) {
			out = append(out, Ended{DeviceID: g.target.DeviceID, ServiceID: g.target.ServiceID, Reason: reason, LinkID: g.publicID})
		}
	}
	p.mu.Lock()
	for k, b := range p.rate {
		if now.Sub(b.last) > rateIdle {
			delete(p.rate, k)
			if p.ratePer[b.label]--; p.ratePer[b.label] <= 0 {
				delete(p.ratePer, b.label)
			}
		}
	}
	p.mu.Unlock()
	return out
}

// servePublic serves one request on a public link's host.
func (p *Proxy) servePublic(w http.ResponseWriter, r *http.Request, label string) {
	ph := p.publicHooks()
	// gone answers like a host that does not exist. ended: the link has
	// really ended (or there is none); only then, and only to a browser
	// holding the host's genuine marker (a MAC of its label), is it told to
	// drop what the page stored. A wrong key for a live link (any page can
	// make a browser send one) wipes nothing, and without the marker the
	// answer is the same for a live, ended or unknown host.
	gone := func(ended bool) {
		countPublic("unknown")
		if ended {
			p.clearIfMarked(w, r, label, true)
		}
		p.publicPage(w, http.StatusNotFound, "This link has ended", "This shared page is no longer available. Ask the person who shared it for a new link.")
	}
	if ph == nil {
		gone(true)
		return
	}
	pt, ok := ph.PublicResolve(label)
	if !ok {
		gone(true)
		return
	}
	now := p.now()
	reason := ph.PublicLive(pt.LinkID, now)
	if reason == "" && now.After(pt.Expires) {
		reason = "expired"
	}
	if reason != "" {
		if !p.EndPublic(pt.LinkID, reason) {
			ph.PublicEnded(pt.LinkID, reason, 0, 0) // nothing served yet: still record the end
		}
		gone(true)
		return
	}
	// The key first: in the link (the banner), the banner's form (Continue)
	// or the cookie (everything else). A 256-bit key cannot be guessed, so a
	// request without it is answered like a host that does not exist and
	// never takes a place in the rate table that visitors depend on.
	key := ""
	share := r.URL.Path == SharePath && (r.Method == http.MethodGet || r.Method == http.MethodHead)
	switch {
	case share:
		key = r.URL.Query().Get("k")
	case r.URL.Path == ContinuePath:
		if r.Method == http.MethodPost && sameOrigin(r) {
			r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
			if err := r.ParseForm(); err == nil {
				key = r.PostForm.Get("k")
			}
		}
	default:
		if c, err := r.Cookie(p.publicCookie()); err == nil {
			key = c.Value
		}
	}
	if !keyMatches(key, pt.KeyHash) {
		gone(false)
		return
	}
	if !p.allow(label, p.Hooks.ClientIP(r), now) {
		countPublic("rate_limited")
		w.Header().Set("Retry-After", "60")
		p.publicPage(w, http.StatusTooManyRequests, "Too many requests", "Wait a minute, then reload the page.")
		return
	}
	switch {
	case share:
		p.banner(w, pt, key)
		return
	case r.URL.Path == ContinuePath:
		p.continuePublic(w, r, pt, label, key)
		return
	}
	if !sameOrigin(r) { // a sibling page under the service domain, riding the cookie
		countPublic("cross_origin")
		p.publicPage(w, http.StatusForbidden, "Not allowed", "This request came from another page. Open the shared link itself.")
		return
	}
	g := p.publicGrant(pt, label, now)
	if serviceWorker(r) {
		p.refuseServiceWorker(w, g)
		return
	}
	select {
	case g.slots <- struct{}{}:
	default:
		countPublic("busy")
		p.publicPage(w, http.StatusTooManyRequests, "Too many connections", "This page has too many visitors at once. Wait a moment and reload.")
		return
	}
	defer func() { <-g.slots }()
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, PublicMaxBody)
	}
	countPublic("proxied")
	g.proxy.ServeHTTP(w, r)
}

// banner is the page a browser sees before its first visit to a link.
func (p *Proxy) banner(w http.ResponseWriter, pt PublicTarget, key string) {
	countPublic("banner")
	server := pt.ServerName
	if server == "" {
		server = "a RemoteHound server"
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">" +
		"<title>Shared page</title><h1>You are opening a service shared from " + html.EscapeString(server) + "</h1>" +
		"<p>Someone with access to " + html.EscapeString(server) + " shared this page with a link that works until " +
		html.EscapeString(pt.Expires.UTC().Format("2 January 2006 15:04 UTC")) + ". The page is not part of " + html.EscapeString(server) +
		" itself. Do not enter passwords or payment details you would not give to whoever shared it.</p>" +
		"<form method=\"post\" action=\"" + ContinuePath + "\"><input type=\"hidden\" name=\"k\" value=\"" + html.EscapeString(key) + "\">" +
		"<button type=\"submit\">Continue to the page</button></form></html>\n"))
}

// continuePublic checks the key again, keeps it in a host-only cookie and
// sends the browser to the page.
func (p *Proxy) continuePublic(w http.ResponseWriter, r *http.Request, pt PublicTarget, label, key string) {
	maxAge := int(pt.Expires.Sub(p.now()).Seconds())
	if maxAge > publicCookieMaxSecs {
		maxAge = publicCookieMaxSecs
	}
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(w, &http.Cookie{Name: p.publicCookie(), Value: key, Path: "/", MaxAge: maxAge, HttpOnly: true,
		Secure: !p.Insecure, SameSite: http.SameSiteLaxMode})
	p.setMarker(w, label, true)
	countPublic("continued")
	logx.L().Debug("Public link banner passed", logx.Event("publiclink.continue"), slog.String("app.link.id", pt.LinkID))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// publicPage is page without the way to the console: visitors have no
// account there.
func (p *Proxy) publicPage(w http.ResponseWriter, status int, title, msg string) {
	p.pageWith(w, status, title, msg, false)
}
