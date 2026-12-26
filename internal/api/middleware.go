// Package api is the HTTP layer: routing, middleware and thin handlers over
// the domain services. Handlers decode → validate (CORE-9) → authorize
// (CORE-5) → call a service → respond {data, meta} or problem+json (CORE-7).
package api

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jchirayath/remotehound/internal/auth"
	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/geoblock"
)

type ctxSession struct{}

func sessionFrom(ctx context.Context) *auth.Session {
	s, _ := ctx.Value(ctxSession{}).(*auth.Session)
	return s
}

var traceparentRe = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$`)
var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{8,64}$`)

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// statusWriter captures the status code and supports hijacking (websockets,
// the Guacamole tunnel) and flushing (SSE).
type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijack not supported")
	}
	w.status = http.StatusSwitchingProtocols
	return h.Hijack()
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// clientIP returns the caller's address, honoring X-Forwarded-For only from
// trusted proxies (rightmost untrusted hop).
func clientIP(r *http.Request, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if !auth.TrustedPeer(r, trusted) {
		return host
	}
	parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		p := strings.TrimSpace(parts[i])
		ip, err := netip.ParseAddr(p)
		if err != nil {
			continue
		}
		inTrusted := false
		for _, t := range trusted {
			if t.Contains(ip.Unmap()) {
				inTrusted = true
				break
			}
		}
		if !inTrusted {
			return ip.String()
		}
	}
	return host
}

// observe is the outermost middleware: request ID + trace context, panic
// recovery, one summary log record per request (LOG-7) and the duration metric.
func (s *Server) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqID := r.Header.Get("X-Request-Id")
		if !requestIDRe.MatchString(reqID) {
			reqID = randHex(8)
		}
		traceID, parentSpan := randHex(16), ""
		if m := traceparentRe.FindStringSubmatch(r.Header.Get("traceparent")); m != nil {
			traceID, parentSpan = m[1], m[2]
		}
		_ = parentSpan
		ip := clientIP(r, s.TrustedProxies)
		ctx := logx.WithScope(r.Context(), logx.Scope{RequestID: reqID, TraceID: traceID, SpanID: randHex(8)})
		ctx = audit.WithOrigin(ctx, audit.Origin{ClientAddress: ip, UserAgent: truncate(r.UserAgent(), 256)})
		w.Header().Set("X-Request-Id", reqID)
		sw := &statusWriter{ResponseWriter: w}
		r = r.WithContext(ctx)

		defer func() {
			if p := recover(); p != nil {
				if p == http.ErrAbortHandler {
					panic(p)
				}
				logx.L().ErrorContext(ctx, "Handler panicked", logx.Event("http.panic"), slog.String("exception.stacktrace", string(debug.Stack())))
				if sw.status == 0 {
					apierr.Write(sw, r, reqID, apierr.Internal(errors.New("panic")))
				}
			}
			route := r.Pattern
			if route == "" {
				route = "unmatched"
			}
			dur := time.Since(start)
			if sw.status == 0 {
				sw.status = http.StatusOK
			}
			lvl := slog.LevelInfo
			if sw.status >= 500 {
				lvl = slog.LevelError
			} else if strings.HasPrefix(route, "GET /healthz") || strings.HasPrefix(route, "GET /readyz") || strings.Contains(route, "/ui/") || route == "WEB" {
				lvl = slog.LevelDebug
			}
			logx.L().Log(ctx, lvl, "HTTP request", logx.Event("http.request"),
				slog.String("http.request.method", r.Method), slog.String("http.route", route),
				slog.Int("http.response.status_code", sw.status), slog.String("url.path", logPath(r.URL.Path)),
				slog.String("client.address", ip), slog.String("user_agent.original", truncate(r.UserAgent(), 256)),
				slog.Int64("app.duration_ms", dur.Milliseconds()))
			metrics.Default.Observe("http_server_request_duration_seconds", "HTTP server request duration.", dur.Seconds(),
				"http_request_method", r.Method, "http_route", route, "http_response_status_code", strconv.Itoa(sw.status))
		}()
		next.ServeHTTP(sw, r)
	})
}

// truncate cuts s to at most n bytes, at a rune boundary, after replacing
// invalid UTF-8 with U+FFFD: the result (a User-Agent in logs and audit
// records) is always valid UTF-8.
func truncate(s string, n int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && cut > n-(utf8.UTFMax-1) && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// logPath is the request path as logged: a Guacamole file stream
// (…/api/session/tunnels/<tunnel>/streams/<index>/<filename>, an upload chunk
// or a download) loses its file name, which can say what a person moved.
func logPath(p string) string {
	_, rest, ok := strings.Cut(p, "/api/session/tunnels/")
	if !ok {
		return p
	}
	seg := strings.SplitN(rest, "/", 4)
	if len(seg) == 4 && seg[1] == "streams" {
		return p[:len(p)-len(seg[3])] + "…"
	}
	return p
}

// guacPrefix is set from config at startup (the proxied Guacamole path).
var guacPrefix = "/guacamole/"

// securityHeaders applies BRW-1 headers. /guacamole/* gets a relaxed CSP set
// by the proxy because the Guacamole client needs inline styles and eval-free
// but dynamic scripts of its own, only while guacHere: with Guacamole on its
// own host (RH_GUAC_HOST) the console serves none of it, so the strict policy
// covers that path too.
func securityHeaders(next http.Handler, guacHere bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if !guacHere || !strings.HasPrefix(r.URL.Path, guacPrefix) {
			h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
			h.Set("X-Frame-Options", "DENY")
		}
		next.ServeHTTP(w, r)
	})
}

// publicPath reports routes that never need an identity. Identity headers or
// cookies on them are not even looked at, so a request to an ungated path can
// never create or modify a user (and costs no store access).
func publicPath(p string) bool {
	switch p {
	case "/healthz", "/readyz", "/signed-out", "/auth/providers", "/api/v1/enroll", "/api/v1/enroll/status", "/favicon.ico", "/e":
		return true
	}
	return strings.HasPrefix(p, "/ui/") || strings.HasPrefix(p, "/e/") || strings.HasPrefix(p, "/docs/")
}

// authenticate loads the actor (if any) into the context.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if publicPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		actor, sess := s.Auth.Authenticate(w, r)
		ctx := r.Context()
		if actor != nil && sess != nil && s.GuacSessions != nil {
			s.GuacSessions.Seen(sess.SID, sess.LastSeen) // the idle clock of its Guacamole sessions
		}
		if actor != nil {
			ctx = authz.WithActor(ctx, actor)
			ctx = context.WithValue(ctx, ctxSession{}, sess)
			logx.UpdateScope(ctx, func(sc *logx.Scope) { sc.UserID, sc.UserRoles = actor.UserID, actor.Role })
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// requireAuth rejects anonymous callers and enforces CSRF on mutations.
func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := authz.ActorFrom(r.Context())
		if a.Anonymous() {
			if s.Auth.Mode == "proxy" {
				// Not "sign in": the proxy already did that. Something between
				// it and us dropped or refused the identity — say so, so the UI
				// shows an explanation instead of bouncing to /auth/login.
				s.fail(w, r, apierr.New(http.StatusUnauthorized, apierr.CodeProxyIdentity,
					"Your sign-in proxy let this request through without identifying you. Sign in again; if it keeps happening, an admin should check the proxy's email header and secret."))
				return
			}
			s.fail(w, r, apierr.Unauthenticated())
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			sess := sessionFrom(r.Context())
			if sess == nil || !auth.CheckCSRF(r, sess) {
				s.Audit.Record(r.Context(), "auth.csrf", audit.Denied, "", map[string]any{"path": r.URL.Path})
				s.fail(w, r, apierr.New(http.StatusForbidden, apierr.CodeCSRF, "Your session token is missing or stale. Reload the page and try again."))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ---- country rules (ADR-0014) --------------------------------------------------

// geoGate refuses requests from a blocked country (Settings → Location and
// rate limits, with "apply to the console" on) with 403 GEO_BLOCKED. Health
// probes are never blocked; the break-glass list, the allowlist and knock
// openings are exempt (internal/geoblock). Monitor mode only counts.
func (s *Server) geoGate(next http.Handler) http.Handler {
	if s.GeoGate == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" && r.URL.Path != "/readyz" {
			if d := s.GeoGate.Check(geoblock.SurfaceWeb, clientIP(r, s.TrustedProxies)); d.Block {
				s.fail(w, r, apierr.New(http.StatusForbidden, apierr.CodeGeoBlocked, "Access from your location is blocked by this server's administrator."))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ---- rate limiting (API-4) ---------------------------------------------------

// limiter is a per-key token bucket.
type limiter struct {
	mu               sync.Mutex
	rate             float64 // tokens per second
	burst            float64
	buckets          map[string]*bucket
	nets             map[string]*bucket // anonymous IPv6 /48s together (netShare times one client's allowance)
	swept, sweptNets time.Time          // last idle sweep of each table when full
	// perMinute, when set, is read on every request (Settings-tunable limits);
	// the burst follows it (see burstFor).
	perMinute func() int
}

const (
	// limiterMax bounds each bucket table. A full table drops idle buckets (at
	// most one sweep a second) and then the least recently used of a few
	// sampled ones: a new client is never refused because others filled it.
	limiterMax = 50000
	// netShare: one IPv6 /48 (65,536 /64s) gets this many clients' allowance in
	// all, so one site cannot fill the table or spend the allowance of many.
	netShare = 8
)

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter(perMinute, burst int) *limiter {
	return &limiter{rate: float64(perMinute) / 60, burst: float64(burst), buckets: map[string]*bucket{}, nets: map[string]*bucket{}}
}

// newTunableLimiter is a limiter whose rate Settings can change at runtime.
func newTunableLimiter(perMinute func() int) *limiter {
	l := newLimiter(1, 1)
	l.perMinute = perMinute
	return l
}

// burstFor: a third of a minute's allowance, at least 10 (or the whole
// allowance when that is smaller). 30/min → 10, 20/min → 10, 300/min → 100.
func burstFor(perMinute int) int {
	return max(min(perMinute, 10), perMinute/3)
}

func (l *limiter) allow(key string) bool { return l.allowIn(key, "") }

// allowIn admits a request for key and, when net is set (an anonymous IPv6
// client's /48), only if that network's shared bucket has room too. A token is
// spent from both or from neither, so a client already refused never drains
// its neighbors' shared allowance, and a client entry is only added when the
// network still has room (rotating /64s cannot fill the client table).
func (l *limiter) allowIn(key, net string) bool {
	var pm int
	if l.perMinute != nil {
		pm = max(1, l.perMinute())
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if pm > 0 {
		l.rate, l.burst = float64(pm)/60, float64(burstFor(pm))
	}
	now := time.Now()
	cb := l.buckets[key]
	if cb != nil {
		l.refill(cb, 1, now)
		if cb.tokens < 1 {
			return false
		}
	}
	var nb *bucket
	if net != "" {
		nb = l.bucketLocked(l.nets, &l.sweptNets, net, netShare, now)
		if nb.tokens < 1 {
			return false
		}
	}
	if cb == nil {
		cb = l.bucketLocked(l.buckets, &l.swept, key, 1, now)
	}
	cb.tokens--
	if nb != nil {
		nb.tokens--
	}
	return true
}

// refill adds the tokens earned since b was last used (rate and burst times scale).
func (l *limiter) refill(b *bucket, scale float64, now time.Time) {
	b.tokens = min(l.burst*scale, b.tokens+now.Sub(b.last).Seconds()*l.rate*scale)
	b.last = now
}

// bucketLocked returns key's refilled bucket in m, adding a full one (and
// making room for it in a full table) when it is new.
func (l *limiter) bucketLocked(m map[string]*bucket, swept *time.Time, key string, scale float64, now time.Time) *bucket {
	if b, ok := m[key]; ok {
		l.refill(b, scale, now)
		return b
	}
	if len(m) >= limiterMax {
		l.makeRoomLocked(m, swept, l.rate*scale, l.burst*scale, now)
	}
	b := &bucket{tokens: l.burst * scale, last: now}
	m[key] = b
	return b
}

// makeRoomLocked frees a slot in a full table with bounded work. Idle (full)
// buckets are dropped first, in a sweep that runs at most once a second per
// table; otherwise the least recently used of up to 64 sampled buckets is
// dropped (map order is random). Dropping an active bucket gives its client a
// fresh burst, never a refusal.
func (l *limiter) makeRoomLocked(m map[string]*bucket, swept *time.Time, rate, burst float64, now time.Time) {
	if now.Sub(*swept) >= time.Second {
		*swept = now
		for k, b := range m {
			if now.Sub(b.last).Seconds()*rate >= burst {
				delete(m, k)
			}
		}
		if len(m) < limiterMax {
			return
		}
	}
	var oldest string
	var at time.Time
	n := 0
	for k, b := range m {
		if oldest == "" || b.last.Before(at) {
			oldest, at = k, b.last
		}
		if n++; n >= 64 {
			break
		}
	}
	delete(m, oldest)
}

func (s *Server) limit(l *limiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r, s.TrustedProxies)
		key, net := ids.ClientKey(ip), ids.ClientNetKey(ip)
		if a := authz.ActorFrom(r.Context()); !a.Anonymous() {
			key, net = a.UserID, "" // a signed-in user is limited as one, wherever they are
		}
		if !l.allowIn(key, net) {
			w.Header().Set("Retry-After", "30")
			s.fail(w, r, apierr.New(http.StatusTooManyRequests, apierr.CodeRateLimited, "Too many requests. Wait a moment and try again."))
			return
		}
		next.ServeHTTP(w, r)
	})
}
