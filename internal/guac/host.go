package guac

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jchirayath/remotehound/internal/core/ids"
)

// Host signs browsers in on Guacamole's own host name (RH_GUAC_HOST), so
// Guacamole's web app runs on an origin of its own and a script flaw in it
// cannot act as the user in the console.
//
// The console's session cookie is host-only and never reaches that host;
// access there is a host-only cookie of its own, set only by a handoff:
//
//  1. The Guacamole host, asked for a page by a browser it has no sign-in for,
//     keeps where it was going under a one-time code (60 s), marks the browser
//     with a hop cookie (one per handoff, named from the nonce's hash) and
//     sends it, top level, to the console (ConsolePath?c=).
//  2. The console, whose own cookie shows whose browser it is, spends the
//     code and mints a token for that user and console session (Mint): sealed
//     with the secrets module, its audience (the AAD and a field) the
//     Guacamole host, 60 s, and recorded here so it is good once and only in
//     this server run.
//  3. The Guacamole host redeems it (HandoffPath?token=): single use, not
//     expired, minted for this host, and only in the browser holding the hop
//     cookie of step 1 (a token or code sent to someone else signs nobody in:
//     login CSRF). It then sets the sign-in cookie and sends the browser on.
//
// A sign-in remembers the console session (Owner) it came from; the API
// layer checks that session on every request (user, generation, sign-in
// ledger, idle and absolute limits), so Sign out and every access change end
// it at once. State is in memory, like Sessions: a restart ends every sign-in
// (and every tunnel), and the next page load hands off again.
type Host struct {
	Name     string // host[:port] as configured, lower case
	Insecure bool   // development over http: cookies without __Host-/Secure
	Seal     Sealer
	// ConsoleURL is the console's public origin (Settings → public URL),
	// read per handoff.
	ConsoleURL func() string
	Now        func() time.Time
	// LineHeld reports whether a lineage (every sign-in of one console
	// session, started at start, last used at lastUsed, inUse with a tunnel
	// open) is still within the console's limits; nil: always. A lineage
	// that is not is dropped, so the next handoff starts a new one.
	LineHeld func(o Owner, start, lastUsed time.Time, inUse bool) bool

	mu      sync.Mutex
	hops    map[string]*hop       // hash(code) -> a handoff waiting for the console
	minted  map[string]*hop       // token nonce -> a handoff the console confirmed
	signIns map[string]*HostGrant // hash(cookie) -> sign-in
	lines   map[string]*lineage   // lineKey(owner) -> its sign-ins' common start
}

// lineage is what the server keeps of one console session's sign-ins on the
// Guacamole host, whatever the browser keeps: when the first was made and the
// last use of any, so a browser that loses its cookie (Max-Age, or cleared on
// purpose) and hands off again does not restart the absolute or idle limits.
// Behind a sign-in proxy the "console session" is the person's sign-in
// generation, shared by all of their browsers: limits then run from their
// first handoff in it.
type lineage struct {
	owner Owner
	start time.Time
	last  atomic.Int64 // unix nanoseconds
	open  atomic.Int32 // tunnels open through any of its sign-ins
}

func lineKey(o Owner) string { return o.UserID + "\n" + o.SID + "\n" + strconv.Itoa(o.Gen) }

// Sealer is the secrets module's authenticated encryption (*secrets.Set).
type Sealer interface {
	Seal(plaintext, aad string) (string, error)
	Open(sealed, aad string) (string, error)
}

// Limits and paths.
const (
	HandoffTTL = 60 * time.Second // each hop: the code and the token
	// MaxHostSignIn caps one sign-in on the Guacamole host, whatever the
	// console's limits. Past it the sign-in is dropped (not its Guacamole
	// sessions): the next page load hands off again through the console,
	// which re-proves the browser's console session.
	MaxHostSignIn = time.Hour
	// HandoffPath is the Guacamole host's own route that redeems a token.
	HandoffPath = "/__remotehound/guacamole"
	// ConsolePath is the console's route that confirms whose browser it is.
	ConsolePath = "/auth/guacamole"
	// TagParam marks a console redirect with a hash of its session ID, so a
	// browser signed in on the Guacamole host as another console session
	// (another user since) hands off again.
	TagParam = "rh_s"
	maxHops  = 10000
	// maxHopsPerClient bounds one client's waiting handoffs (a few tabs at
	// once); more drop that client's oldest, so nobody fills the table for
	// others, and a full table drops its oldest instead of refusing.
	maxHopsPerClient = 4
	maxSignIns       = 10000
	maxHostPerUser   = 16 // sign-ins per person; a 17th ends their oldest
)

// HostGrant is one browser's sign-in on the Guacamole host.
type HostGrant struct {
	Owner    Owner
	created  time.Time
	expires  time.Time
	lastUsed atomic.Int64 // unix nanoseconds
	open     atomic.Int32 // WebSocket tunnels open through this sign-in
	key      string       // hash of the cookie
	// bind and start name and time the binding of the Guacamole sessions
	// opened through this sign-in: its own at the first handoff, inherited by
	// the sign-in that replaces it in the same browser for the same console
	// session (after the cap), so those sessions keep one identity and one
	// absolute clock however often the browser hands off again.
	bind  string
	start time.Time
	line  *lineage
}

// BindID names the binding of this sign-in's Guacamole sessions (a prefix of
// the first sign-in's cookie hash; never a cookie).
func (g *HostGrant) BindID() string { return g.bind }

// Start is when the binding began: the first handoff of the chain.
func (g *HostGrant) Start() time.Time { return g.start }

// Created is when the sign-in was made (the handoff).
func (g *HostGrant) Created() time.Time { return g.created }

// TunnelOpened counts an open WebSocket tunnel as use until closed is called:
// an open remote desktop is not idle, as in Sessions.
func (g *HostGrant) TunnelOpened() (closed func()) {
	g.open.Add(1)
	if g.line != nil {
		g.line.open.Add(1)
	}
	return func() {
		g.open.Add(-1)
		if g.line != nil {
			g.line.open.Add(-1)
		}
	}
}

// InUse reports an open tunnel.
func (g *HostGrant) InUse() bool { return g.open.Load() > 0 }

// LastUsed is the sign-in's last request.
func (g *HostGrant) LastUsed() time.Time { return time.Unix(0, g.lastUsed.Load()) }

// Touch records a request.
func (g *HostGrant) Touch(now time.Time) {
	g.lastUsed.Store(now.UnixNano())
	if g.line != nil {
		g.line.last.Store(now.UnixNano())
	}
}

type hop struct {
	next    string // path and query on the Guacamole host
	browser string // hash of the hop cookie's nonce
	tag     string // TagParam of the console redirect that sent the browser ("" = none)
	owner   Owner  // set by Mint
	client  string // who started it (ids.ClientKey: an IPv4 address or IPv6 /64)
	expires time.Time
}

// handoffToken is the sealed payload; the rest stays in memory under N.
type handoffToken struct {
	N   string `json:"n"`
	Aud string `json:"aud"`
	SID string `json:"sid"`
	Exp int64  `json:"exp"` // unix ms
}

// Handoff refusal reasons (audited as session.guacamole_handoff).
const (
	ReasonBadLink      = "bad_link"      // no such code or token, or one that does not open
	ReasonLinkExpired  = "link_expired"  // older than HandoffTTL
	ReasonWrongHost    = "wrong_host"    // minted for another Guacamole host
	ReasonWrongSession = "wrong_session" // confirmed by another console session than the one that sent the browser, or a token not matching its record
	ReasonWrongBrowser = "wrong_browser" // redeemed by a browser that did not start the handoff
)

func (h *Host) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func hashHex(s string) string {
	b := sha256.Sum256([]byte(s))
	return hex.EncodeToString(b[:])
}

func (h *Host) aad() string { return "guacamole-handoff:" + h.Name }

// CookieName is the sign-in cookie: host-only (__Host-: Secure, Path=/, no
// Domain), so neither the console nor any sibling name can read or set it.
func (h *Host) CookieName() string {
	if h.Insecure {
		return "rh_guac"
	}
	return "__Host-rh_guac"
}

func (h *Host) hopCookie(browser string) string { return h.CookieName() + "_hop_" + browser[:8] }

// URL is the Guacamole host's origin.
func (h *Host) URL() string {
	if h.Insecure {
		return "http://" + h.Name
	}
	return "https://" + h.Name
}

// Handles reports whether a request's Host header names the Guacamole host
// (its default port may be spelled out or left off).
func (h *Host) Handles(host string) bool {
	if h == nil || h.Name == "" {
		return false
	}
	x := strings.TrimSuffix(strings.ToLower(host), ".")
	if x == h.Name {
		return true
	}
	if strings.Contains(h.Name, ":") {
		return false
	}
	name, port, err := net.SplitHostPort(x)
	if err != nil {
		return false
	}
	def := "443"
	if h.Insecure {
		def = "80"
	}
	return strings.TrimSuffix(name, ".") == h.Name && port == def
}

// Tag is the TagParam value for a console session ID: a one-way hash.
func Tag(sid string) string { return hashHex("guacamole-host-tag:" + sid)[:16] }

// TagMatches compares a TagParam value with a session ID in constant time.
func TagMatches(tag, sid string) bool {
	return subtle.ConstantTimeCompare([]byte(tag), []byte(Tag(sid))) == 1
}

func (h *Host) cookie(name, value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: !h.Insecure,
		// Lax, not Strict: the sign-in arrives by a top-level redirect from the
		// console, which may be another site; Strict cookies would not be sent
		// on the navigation that follows.
		SameSite: http.SameSiteLaxMode, MaxAge: maxAge}
}

// Start begins a handoff for this browser toward next (a path and query on
// the Guacamole host): it sets the hop cookie and returns the code for the
// console. tag is the TagParam the console's redirect carried: then only
// that console session can confirm it. client is who asks (ids.ClientKey):
// past maxHopsPerClient its own oldest handoff is dropped, and a full table
// drops the oldest of all, so a flood from many addresses delays real
// handoffs by at most that turnover, never refuses them outright.
func (h *Host) Start(w http.ResponseWriter, next, tag, client string) string {
	now := h.now()
	nonce, code := ids.Hex(32), ids.Hex(32)
	x := &hop{next: next, browser: hashHex(nonce), tag: tag, client: client, expires: now.Add(HandoffTTL)}
	h.mu.Lock()
	if h.hops == nil {
		h.hops = map[string]*hop{}
	}
	pruneHops(h.hops, now)
	mine := 0
	for _, y := range h.hops {
		if y.client == client {
			mine++
		}
	}
	for ; mine >= maxHopsPerClient; mine-- {
		dropOldest(h.hops, func(y *hop) bool { return y.client == client })
	}
	if len(h.hops) >= maxHops {
		dropOldest(h.hops, func(*hop) bool { return true })
	}
	h.hops[hashHex(code)] = x
	h.mu.Unlock()
	http.SetCookie(w, h.cookie(h.hopCookie(x.browser), nonce, int(2*HandoffTTL/time.Second)))
	return code
}

// dropOldest removes the entry of m that expires first among those which
// selects.
func dropOldest(m map[string]*hop, which func(*hop) bool) {
	key := ""
	var at time.Time
	for k, y := range m {
		if which(y) && (key == "" || y.expires.Before(at)) {
			key, at = k, y.expires
		}
	}
	if key != "" {
		delete(m, key)
	}
}

func pruneHops(m map[string]*hop, now time.Time) {
	for k, x := range m {
		if now.After(x.expires) {
			delete(m, k)
		}
	}
}

// Mint is the console's half: it spends code and returns a token that signs
// o in on the Guacamole host, in the browser that started the handoff.
func (h *Host) Mint(code string, o Owner) (string, string) {
	if code == "" || len(code) > 128 {
		return "", ReasonBadLink
	}
	now := h.now()
	h.mu.Lock()
	x := h.hops[hashHex(code)]
	delete(h.hops, hashHex(code)) // one use, whatever happens next
	if x == nil || now.After(x.expires) {
		h.mu.Unlock()
		if x != nil {
			return "", ReasonLinkExpired
		}
		return "", ReasonBadLink
	}
	if x.tag != "" && !TagMatches(x.tag, o.SID) {
		// The console sent this browser for another of its sessions: whoever
		// confirms it now is not who opened the session.
		h.mu.Unlock()
		return "", ReasonWrongSession
	}
	if h.minted == nil {
		h.minted = map[string]*hop{}
	}
	pruneHops(h.minted, now)
	if len(h.minted) >= maxHops {
		dropOldest(h.minted, func(*hop) bool { return true })
	}
	n := ids.Hex(16)
	m := *x
	m.owner, m.expires = o, now.Add(HandoffTTL)
	h.minted[n] = &m
	h.mu.Unlock()
	b, _ := json.Marshal(handoffToken{N: n, Aud: h.Name, SID: o.SID, Exp: m.expires.UnixMilli()}) // plain struct
	tok, err := h.Seal.Seal(string(b), h.aad())
	if err != nil {
		h.mu.Lock()
		delete(h.minted, n)
		h.mu.Unlock()
		return "", ReasonBadLink
	}
	return tok, ""
}

// Redeem checks a token on the Guacamole host (request r, query token=) and
// returns whose console session it signs in and where the browser goes next;
// reason is set when it is refused. The token is spent whatever the outcome,
// and the hop cookie is cleared.
func (h *Host) Redeem(w http.ResponseWriter, r *http.Request) (o Owner, next, reason string) {
	tok := r.URL.Query().Get("token")
	if tok == "" || len(tok) > 2048 {
		return Owner{}, "", ReasonBadLink
	}
	plain, err := h.Seal.Open(tok, h.aad()) // another host's token does not open: its AAD differs
	var t handoffToken
	if err != nil || json.Unmarshal([]byte(plain), &t) != nil || t.N == "" {
		return Owner{}, "", ReasonBadLink
	}
	now := h.now()
	h.mu.Lock()
	x := h.minted[t.N]
	delete(h.minted, t.N) // one use
	h.mu.Unlock()
	switch {
	case subtle.ConstantTimeCompare([]byte(t.Aud), []byte(h.Name)) != 1:
		return Owner{}, "", ReasonWrongHost
	case x == nil:
		return Owner{}, "", ReasonBadLink // used already, or minted before a restart
	case now.UnixMilli() > t.Exp || now.After(x.expires):
		return Owner{}, "", ReasonLinkExpired
	case subtle.ConstantTimeCompare([]byte(t.SID), []byte(x.owner.SID)) != 1:
		return Owner{}, "", ReasonWrongSession
	}
	nonce := ""
	if c, err := r.Cookie(h.hopCookie(x.browser)); err == nil {
		nonce = c.Value
		http.SetCookie(w, h.cookie(h.hopCookie(x.browser), "", -1))
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(hashHex(nonce)), []byte(x.browser)) != 1 {
		return x.owner, "", ReasonWrongBrowser
	}
	return x.owner, x.next, ""
}

// SignIn sets the sign-in cookie for o, replacing this browser's earlier
// sign-in (r's cookie, capped or not); nil when the table is full of other
// people's. A replaced sign-in of the same user and console session hands
// its binding (BindID) on; Start is its lineage's, kept on the server, so
// it does not depend on the browser keeping a cookie.
func (h *Host) SignIn(w http.ResponseWriter, r *http.Request, o Owner) *HostGrant {
	now := h.now()
	cookie := ids.Hex(32)
	key := hashHex(cookie)
	g := &HostGrant{Owner: o, created: now, expires: now.Add(MaxHostSignIn), key: key, bind: key[:16]}
	lk := lineKey(o)
	h.mu.Lock()
	ln := h.lines[lk]
	h.mu.Unlock()
	if ln != nil && !h.lineHeld(ln) {
		h.mu.Lock()
		if h.lines[lk] == ln {
			delete(h.lines, lk) // run out: this handoff starts a new lineage
		}
		h.mu.Unlock()
	}
	h.mu.Lock()
	if h.signIns == nil {
		h.signIns = map[string]*HostGrant{}
	}
	if h.lines == nil {
		h.lines = map[string]*lineage{}
	}
	if ln = h.lines[lk]; ln == nil {
		if len(h.lines) >= maxSignIns {
			h.dropOldestLine()
		}
		ln = &lineage{owner: o, start: now}
		h.lines[lk] = ln
	}
	g.line, g.start = ln, ln.start
	g.Touch(now)
	if c, err := r.Cookie(h.CookieName()); err == nil {
		if old := h.signIns[hashHex(c.Value)]; old != nil {
			if old.Owner.UserID == o.UserID && old.Owner.SID == o.SID && old.Owner.Gen == o.Gen {
				g.bind = old.bind
			}
			delete(h.signIns, old.key)
		}
	}
	var oldest *HostGrant
	mine := 0
	for k, x := range h.signIns {
		if h.forgotten(x, now) {
			delete(h.signIns, k)
			continue
		}
		if x.Owner.UserID == o.UserID {
			mine++
			if oldest == nil || x.created.Before(oldest.created) {
				oldest = x
			}
		}
	}
	if mine >= maxHostPerUser && oldest != nil {
		delete(h.signIns, oldest.key)
	} else if len(h.signIns) >= maxSignIns {
		h.mu.Unlock()
		return nil
	}
	h.signIns[g.key] = g
	h.mu.Unlock()
	// The cookie lives as long as the server keeps the sign-in (until
	// forgotten), not just its cap: Capped stops it signing in after
	// MaxHostSignIn, and until then it lets the next handoff inherit the
	// binding.
	http.SetCookie(w, h.cookie(h.CookieName(), cookie, int(signInKept/time.Second)))
	return g
}

// Grant is r's sign-in, or nil. It may be past its cap (Capped): the caller
// re-checks the console session first, so a session that ended is still
// treated as ended, not merely as an old sign-in.
func (h *Host) Grant(r *http.Request) *HostGrant {
	c, err := r.Cookie(h.CookieName())
	if err != nil || c.Value == "" || len(c.Value) > 128 {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.signIns[hashHex(c.Value)]
}

// Capped reports a sign-in past MaxHostSignIn: it no longer signs anything
// in, but is kept (until forgotten) so the next handoff in that browser
// inherits its binding.
func (h *Host) Capped(g *HostGrant) bool { return h.now().After(g.expires) }

// forgotten: a capped sign-in no handoff replaced within another
// MaxHostSignIn. Its Guacamole sessions stay timed by Sessions.Expire on
// their own binding.
func (h *Host) forgotten(g *HostGrant, now time.Time) bool {
	return now.After(g.created.Add(signInKept))
}

// signInKept is how long the server keeps a sign-in (and its cookie lives):
// its cap and as long again.
const signInKept = 2 * MaxHostSignIn

func (h *Host) lineHeld(ln *lineage) bool {
	if h.LineHeld == nil {
		return true
	}
	return h.LineHeld(ln.owner, ln.start, time.Unix(0, ln.last.Load()), ln.open.Load() > 0)
}

// dropOldestLine makes room in a full lineage table (h.mu held): the oldest
// lineage no sign-in uses, or else the oldest.
func (h *Host) dropOldestLine() {
	used := map[*lineage]bool{}
	for _, g := range h.signIns {
		used[g.line] = true
	}
	key, unused := "", false
	var at time.Time
	for k, ln := range h.lines {
		u := !used[ln]
		if key == "" || (u && !unused) || (u == unused && ln.start.Before(at)) {
			key, at, unused = k, ln.start, u
		}
	}
	delete(h.lines, key)
}

// Clock is the host's time (tests move it).
func (h *Host) Clock() time.Time { return h.now() }

// End ends one sign-in.
func (h *Host) End(g *HostGrant) {
	h.mu.Lock()
	delete(h.signIns, g.key)
	h.mu.Unlock()
}

// ClearCookie removes the sign-in cookie from the browser.
func (h *Host) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, h.cookie(h.CookieName(), "", -1))
}

// RevokeUser ends every sign-in of userID and returns how many.
func (h *Host) RevokeUser(userID string) int {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for k, g := range h.signIns {
		if g.Owner.UserID == userID {
			delete(h.signIns, k)
			n++
		}
	}
	for k, ln := range h.lines {
		if ln.owner.UserID == userID {
			delete(h.lines, k)
		}
	}
	return n
}

// EndedGrant is a sign-in Sweep ended, and why (ReasonCapped: only its cap).
type EndedGrant struct {
	Grant  *HostGrant
	Reason string
}

// ReasonCapped: a sign-in older than MaxHostSignIn whose console session
// still holds.
const ReasonCapped = "max_lifetime"

// Sweep drops expired handoffs and ends every sign-in for which dead gives a
// reason, or that is past its cap; it returns those it ended.
func (h *Host) Sweep(dead func(g *HostGrant) string) []EndedGrant {
	if h == nil {
		return nil
	}
	now := h.now()
	h.mu.Lock()
	pruneHops(h.hops, now)
	pruneHops(h.minted, now)
	gs := make([]*HostGrant, 0, len(h.signIns))
	for _, g := range h.signIns {
		gs = append(gs, g)
	}
	h.mu.Unlock()
	var out []EndedGrant
	for _, g := range gs {
		reason := dead(g)
		if reason == "" && h.forgotten(g, now) {
			reason = ReasonCapped
		}
		if reason != "" {
			h.End(g)
			out = append(out, EndedGrant{Grant: g, Reason: reason})
		}
	}
	h.sweepLines(now)
	return out
}

// sweepLines drops the lineages no sign-in uses any more once they are past
// the console's limits (LineHeld), or, without LineHeld, unused for as long
// as a sign-in is kept.
func (h *Host) sweepLines(now time.Time) {
	h.mu.Lock()
	used := map[*lineage]bool{}
	for _, g := range h.signIns {
		used[g.line] = true
	}
	idle := map[string]*lineage{}
	for k, ln := range h.lines {
		if !used[ln] {
			idle[k] = ln
		}
	}
	h.mu.Unlock()
	for k, ln := range idle {
		drop := !h.lineHeld(ln)
		if h.LineHeld == nil {
			drop = now.Sub(time.Unix(0, ln.last.Load())) > signInKept
		}
		if drop {
			h.mu.Lock()
			if h.lines[k] == ln {
				delete(h.lines, k)
			}
			h.mu.Unlock()
		}
	}
}
