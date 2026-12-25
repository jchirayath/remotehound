package api

// Web pages on devices (ADR-0020 §2): the console side of internal/svcproxy.

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/auth"
	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/device"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/stepup"
	"github.com/jchirayath/remotehound/internal/svcproxy"
)

// openWebService mints a one-time link that signs the person in on a web
// service's own host. The checks are Connect's (device.connect, enabled, not
// at risk, approved, online); "connect anyway" does not apply to web pages.
func (s *Server) openWebService(w http.ResponseWriter, r *http.Request) {
	if s.WebProxy == nil {
		s.fail(w, r, apierr.Conflict(apierr.CodeWebPagesOff, "Web pages on devices are off on this server: it has no service domain (RH_SERVICE_DOMAIN)."))
		return
	}
	a := authz.ActorFrom(r.Context())
	t, label, err := s.Devices.OpenWeb(r.Context(), a, r.PathValue("id"), r.PathValue("svc"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	link, err := s.WebProxy.Mint(s.webOwner(r, a), t, label)
	if err != nil {
		s.fail(w, r, apierr.Internal(err))
		return
	}
	s.Devices.AuditWebOpen(r.Context(), t)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"url": link, "expires_in": int(svcproxy.LinkTTL.Seconds())}, nil)
}

// webOwner is the console sign-in a web-page link belongs to: the person,
// their session and its generation (behind a sign-in proxy, no session ID
// and the user's generation).
func (s *Server) webOwner(r *http.Request, a *authz.Actor) svcproxy.Owner {
	o := svcproxy.Owner{UserID: a.UserID}
	if sess := sessionFrom(r.Context()); sess != nil {
		o.SID, o.Gen, o.IssuedAt = sess.SID, sess.Gen, sess.IssuedAt
	} else {
		s.Store.View(func(st *model.State) {
			if u, ok := st.Users[a.UserID]; ok {
				o.Gen = u.SessionGen
			}
		})
	}
	return o
}

// confirmWebOpen: GET /api/v1/web/confirm?c= (ADR-0021 5a). A page's host
// sends the browser here, top level, after a link was redeemed; the console
// session the browser carries must be the link's owner's. The proxy answers
// with a redirect back to the page or a page that says why not.
func (s *Server) confirmWebOpen(w http.ResponseWriter, r *http.Request) {
	if s.WebProxy == nil {
		http.NotFound(w, r)
		return
	}
	var o *svcproxy.Owner
	if a := authz.ActorFrom(r.Context()); !a.Anonymous() {
		x := s.webOwner(r, a)
		o = &x
	}
	s.WebProxy.Confirm(w, r, o)
}

// putExtraCertificate sets how an https service's certificate is checked:
// pin one (or unpin with ""), accept any, or accept the changed one the page
// presented (ADR-0021 5b). Exactly one per request. Admins only
// (device.certificates), step-up confirmed, audited by the service.
func (s *Server) putExtraCertificate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Fingerprint *string `json:"fingerprint"`
		Any         *bool   `json:"any"`
		Accept      *string `json:"accept"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var v validate.Collector
	var ch device.CertChange
	n := 0
	for _, set := range []bool{in.Fingerprint != nil, in.Any != nil, in.Accept != nil} {
		if set {
			n++
		}
	}
	switch {
	case n != 1:
		v.Add("", "REQUIRED", "Send exactly one of fingerprint (pin, or \"\" for none), any, or accept.")
	case in.Fingerprint != nil:
		fp := ""
		if strings.TrimSpace(*in.Fingerprint) != "" {
			var ok bool
			if fp, ok = validate.CertFingerprint(*in.Fingerprint); !ok {
				v.Add("/fingerprint", "INVALID", "A SHA-256 fingerprint: 64 hex digits, run together or in 32 pairs separated by : or -.")
			}
		}
		ch.Pin = &fp
	case in.Any != nil:
		ch.Any = in.Any
	default:
		fp, ok := validate.CertFingerprint(*in.Accept)
		if !ok {
			v.Add("/accept", "INVALID", "The changed certificate's SHA-256 fingerprint, as the device page shows it.")
		}
		ch.Accept = fp
	}
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	a := authz.ActorFrom(r.Context())
	if err := s.Devices.CheckExtraCertificate(r.Context(), a, r.PathValue("id"), r.PathValue("svc")); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.stepUp(w, r, stepup.ActServiceCertificate) {
		return
	}
	out, err := s.Devices.SetExtraCertificate(r.Context(), a, r.PathValue("id"), r.PathValue("svc"), ch)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", out.ETag)
	writeJSON(w, http.StatusOK, out, nil)
}

// TLSAsk answers Caddy's on-demand TLS question (GET /internal/tls-ask?domain=):
// 200 only for the host of an approved web service, so Caddy never asks a
// certificate authority for a name that does not exist. It is served only to
// a direct request from a trusted proxy address (Caddy itself), never to one
// that Caddy forwarded from the internet.
func (s *Server) TLSAsk(w http.ResponseWriter, r *http.Request) {
	if s.WebProxy == nil || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Forwarded") != "" || !s.trustedPeer(r) {
		http.NotFound(w, r)
		return
	}
	label, ok := s.WebProxy.Label(r.URL.Query().Get("domain"))
	if ok {
		if len(label) == svcproxy.PublicLabelLen {
			var pt svcproxy.PublicTarget
			if pt, ok = s.Devices.PublicResolve(label); ok {
				ok = s.Devices.PublicLive(pt.LinkID, time.Now().UTC()) == ""
			}
		} else {
			_, ok = s.Devices.WebResolve(label)
		}
	}
	if !ok {
		http.Error(w, "unknown", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// trustedPeer: the direct peer is loopback or a configured proxy network.
func (s *Server) trustedPeer(r *http.Request) bool {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return true
		}
	}
	return auth.TrustedPeer(r, s.TrustedProxies)
}

// WebHooks adapts the server to svcproxy.Hooks.
type WebHooks struct{ S *Server }

func (h WebHooks) Resolve(label string) (svcproxy.Target, bool) { return h.S.Devices.WebResolve(label) }
func (h WebHooks) Dial(ctx context.Context, t svcproxy.Target) (net.Conn, error) {
	return h.S.Devices.WebDial(ctx, t)
}
func (h WebHooks) Opened(o svcproxy.Owner, t svcproxy.Target, addr string) string {
	return h.S.Devices.WebOpened(o, t, addr)
}
func (h WebHooks) Closed(id string, in, out int64) { h.S.Devices.SessionClosed(id, in, out) }

// Certificates remembered on first use (svcproxy.CertHooks, ADR-0021 5b).
func (h WebHooks) CertSeen(t svcproxy.Target, fp string) string {
	return h.S.Devices.WebCertSeen(t, fp)
}
func (h WebHooks) CertChanged(t svcproxy.Target, remembered, fp string) {
	h.S.Devices.WebCertChanged(t, remembered, fp)
}
func (h WebHooks) CertContinued(r *http.Request, o svcproxy.Owner, t svcproxy.Target, remembered, fp string) {
	h.S.Devices.WebCertContinued(r.Context(), o, t, remembered, fp)
}

// Public links (svcproxy.PublicHooks).
func (h WebHooks) PublicResolve(label string) (svcproxy.PublicTarget, bool) {
	return h.S.Devices.PublicResolve(label)
}
func (h WebHooks) PublicLive(id string, now time.Time) string { return h.S.Devices.PublicLive(id, now) }
func (h WebHooks) PublicEnded(id, reason string, in, out int64) {
	h.S.Devices.PublicEnded(id, reason, in, out)
}
func (h WebHooks) ClientIP(r *http.Request) string { return clientIP(r, h.S.TrustedProxies) }

// Web-page denials anyone can cause without a secret (a made-up or spent
// link, a non-navigation request) are audited per client (IPv4
// address / IPv6 /64, as every other limit) at most a burst of 10, then 30 a
// minute. The rest are counted (remotehound_web_denied_total) and summed in
// one WARN line per client and reason a minute, so a loop of refused links
// from anyone who knows a host name cannot fill the audit log. Every other
// reason needs a real link a signed-in person minted, spent on that use
// (link_expired, wrong_host, wrong_browser: a leaked link; signed_in_as_other;
// access lost), and is always audited, so a flood of
// cheap refusals first cannot hide it.
const (
	webDeniedPerMinute = 30
	webDeniedBurst     = 10
	webDeniedLogEvery  = time.Minute
	webDeniedLogMax    = 4096
)

// webDeniedCheap: the reasons subject to the per-client bound.
var webDeniedCheap = map[string]bool{"bad_link": true, "not_navigation": true}

func (h WebHooks) Denied(r *http.Request, reason string, attrs map[string]any) {
	metrics.Default.Inc("remotehound_web_denied_total", "Web-page and public-link requests refused, by reason (all of them, audited or not).", "reason", reason)
	if webDeniedCheap[reason] {
		h.S.webDeniedOnce.Do(func() { h.S.webDeniedLim = newLimiter(webDeniedPerMinute, webDeniedBurst) })
		ip := h.ClientIP(r)
		client := ids.ClientKey(ip)
		if !h.S.webDeniedLim.allowIn(client, ids.ClientNetKey(ip)) { // a /48 shares a bound too: new /64s cannot each get a fresh burst
			if ok, held := h.S.webDeniedLog.Allow(client+"\x00"+reason, time.Now(), webDeniedLogEvery, webDeniedLogMax); ok {
				logx.L().WarnContext(r.Context(), "Refused web-page requests not audited (over the per-client limit)",
					logx.Event("session.web_denied"), slog.String("client.address", ip), slog.String("app.reason", reason), slog.Int64("app.held_back", held+1))
			}
			return
		}
	}
	m := map[string]any{"reason": reason, "web": true}
	for k, v := range attrs {
		m[k] = v
	}
	h.S.Audit.Record(r.Context(), "session.web_denied", audit.Denied, "", m)
}

// ExpireWebSignIns ends web-page sign-ins that may no longer be used (the
// person signed out, lost access, the service was refused, the device is at
// risk, or the session limits ran out). One audit record per sign-in ended.
func (s *Server) ExpireWebSignIns(ctx context.Context) error {
	if s.WebProxy == nil {
		return nil
	}
	for _, e := range s.WebProxy.Sweep() {
		if e.LinkID != "" {
			continue // a public link's proxy: its end is recorded below, once per link
		}
		s.Audit.Record(ctx, "session.web_expired", audit.Success, "device:"+e.DeviceID,
			map[string]any{"reason": e.Reason, "service": e.ServiceID, "session": e.SessionID, "user": e.UserID})
	}
	for _, e := range s.Devices.ExpirePublicLinks(ctx, time.Now().UTC()) {
		s.WebProxy.EndPublic(e.LinkID, e.Reason)
	}
	return nil
}

// endAllPublic stops the proxy serving every public link (the setting went off).
func (s *Server) endAllPublic(reason string) int {
	if s.WebProxy == nil {
		return 0
	}
	return s.WebProxy.EndAllPublic(reason)
}

// revokeWeb ends a user's web-page sign-ins at once.
func (s *Server) revokeWeb(userID, reason string) int {
	if s.WebProxy == nil {
		return 0
	}
	return s.WebProxy.RevokeUser(userID, reason)
}

func (h WebHooks) Live(o svcproxy.Owner, t svcproxy.Target, lastUsed, now time.Time) string {
	return h.S.Devices.WebLive(o, t, lastUsed, now)
}
