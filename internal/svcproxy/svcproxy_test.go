package svcproxy

// @feature:devices

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const label = "abcde23456"

type fakeHooks struct {
	mu      sync.Mutex
	target  Target
	addr    string // the upstream's address
	live    string // Live's answer
	opened  int
	closed  map[string][2]int64
	denied  []string
	tls     bool
	dialErr error
}

func (h *fakeHooks) Resolve(l string) (Target, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.target, l == label && h.target.ServiceID != ""
}
func (h *fakeHooks) Live(Owner, Target, time.Time, time.Time) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.live
}
func (h *fakeHooks) Dial(ctx context.Context, _ Target) (net.Conn, error) {
	if h.dialErr != nil {
		return nil, h.dialErr
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", h.addr)
}
func (h *fakeHooks) Opened(Owner, Target, string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.opened++
	return "ses_1"
}
func (h *fakeHooks) Closed(id string, in, out int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed == nil {
		h.closed = map[string][2]int64{}
	}
	h.closed[id] = [2]int64{in, out}
}
func (h *fakeHooks) Denied(_ *http.Request, reason string, _ map[string]any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.denied = append(h.denied, reason)
}
func (h *fakeHooks) ClientIP(*http.Request) string { return "203.0.113.9" }

func (h *fakeHooks) set(f func(h *fakeHooks)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f(h)
}

// setup: an upstream (the device's page) and a proxy in front of it.
func setup(t *testing.T, upstream http.Handler) (*Proxy, *fakeHooks, *httptest.Server) {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	h := &fakeHooks{target: Target{DeviceID: "dev_1", ServiceID: "svc_1", Kind: "http", TargetHost: "localhost", TargetPort: 8123},
		addr: up.Listener.Addr().String()}
	p := &Proxy{Domain: "rh-services.net", ConsoleURL: func() string { return "https://rh.example.com" }, Hooks: h, StripHeaders: []string{"X-Auth-Request-Email"},
		MarkerMAC: testMAC}
	t.Cleanup(p.EndAll)
	return p, h, up
}

func do(p *Proxy, method, target string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	return w
}

// testMAC stands in for the server's keyed MAC (auth.Sessions.MAC).
func testMAC(b []byte) []byte {
	m := hmac.New(sha256.New, []byte("test key"))
	m.Write(b)
	return m.Sum(nil)
}

var owner = Owner{UserID: "usr_1", SID: "sid", Gen: 1, IssuedAt: time.Now()}

// signIn mints and redeems a link; it returns the cookie header to send.
func signIn(t *testing.T, p *Proxy, h *fakeHooks) string {
	t.Helper()
	link, err := p.Mint(owner, h.target, label)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(link)
	if u.Host != label+".rh-services.net" || u.Path != OpenPath || u.Scheme != "https" {
		t.Fatalf("link %s", link)
	}
	return follow(t, p, link, owner, nil)
}

// follow takes a link through all three hops (ADR-0021 5a): the page's host
// (which marks the browser and sends it to the console), the console's
// check with the browser's console sign-in o, and back. It returns the
// sign-in cookie to send.
func follow(t *testing.T, p *Proxy, link string, o Owner, hdr map[string]string) string {
	t.Helper()
	ck, _ := followBoth(t, p, link, o, hdr)
	return ck
}

// signInBoth is signIn that also returns the host's marker cookie header.
func signInBoth(t *testing.T, p *Proxy, h *fakeHooks) (string, string) {
	t.Helper()
	link, err := p.Mint(owner, h.target, label)
	if err != nil {
		t.Fatal(err)
	}
	return followBoth(t, p, link, owner, nil)
}

// followBoth is follow that also returns the marker cookie header.
func followBoth(t *testing.T, p *Proxy, link string, o Owner, hdr map[string]string) (string, string) {
	t.Helper()
	w := do(p, "GET", link, hdr)
	loc := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(loc, p.ConsoleURL()+ConfirmPath+"?c=") {
		t.Fatalf("redeem: %d %s", w.Code, w.Body)
	}
	open := cookiePrefixed(t, w, "__Host-rh_svc_open_")
	if !open.Secure || !open.HttpOnly || open.Domain != "" || open.MaxAge <= 0 || open.MaxAge > 60 {
		t.Fatalf("open cookie %+v", open)
	}
	cw := httptest.NewRecorder()
	p.Confirm(cw, httptest.NewRequest("GET", loc, nil), &o)
	back := cw.Header().Get("Location")
	if cw.Code != http.StatusSeeOther || !strings.HasPrefix(back, "https://"+label+".rh-services.net"+BackPath+"?r=") {
		t.Fatalf("confirm: %d %s", cw.Code, cw.Body)
	}
	h2 := map[string]string{"Cookie": open.Name + "=" + open.Value}
	for k, v := range hdr {
		if k == "Cookie" {
			v = h2["Cookie"] + "; " + v
		}
		h2[k] = v
	}
	w = do(p, "GET", back, h2)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("back: %d %s", w.Code, w.Body)
	}
	c := cookieNamed(t, w, "__Host-rh_svc")
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Domain != "" || c.Path != "/" {
		t.Fatalf("cookie %+v", c)
	}
	if cookiePrefixed(t, w, "__Host-rh_svc_open_").MaxAge >= 0 {
		t.Fatal("the open cookie was not cleared")
	}
	m := cookieNamed(t, w, "__Host-rh_svc_m")
	if !m.Secure || !m.HttpOnly || m.SameSite != http.SameSiteLaxMode || m.Domain != "" || m.Path != "/" || m.MaxAge != 30*24*3600 || m.Value == "" {
		t.Fatalf("marker %+v", m)
	}
	return c.Name + "=" + c.Value, m.Name + "=" + m.Value
}

func cookiePrefixed(t *testing.T, w *httptest.ResponseRecorder, prefix string) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if strings.HasPrefix(c.Name, prefix) {
			return c
		}
	}
	t.Fatalf("no cookie %s* in %v", prefix, w.Result().Cookies())
	return nil
}

func cookieNamed(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no cookie %s in %v", name, w.Result().Cookies())
	return nil
}

func TestHostsOutsideTheServiceDomain(t *testing.T) {
	p, _, _ := setup(t, http.NotFoundHandler())
	for host, want := range map[string]bool{
		"abcde23456.rh-services.net": true, "ABCDE23456.RH-Services.net.": true, "abcde23456.rh-services.net:443": true,
		"rh-services.net": false, "x.abcde23456.rh-services.net": false, "abcde2345.rh-services.net": false,
		"abcde_2345.rh-services.net": false, "abcde23456.rh-services.net.evil.com": false, "rh.example.com": false,
	} {
		if _, ok := p.Label(host); ok != want {
			t.Errorf("Label(%q) = %v", host, ok)
		}
	}
	if !p.Handles("rh-services.net") || !p.Handles("x.y.rh-services.net") || p.Handles("rh.example.com") || p.Handles("evilrh-services.net") {
		t.Fatal("Handles")
	}
	if w := do(p, "GET", "https://zzzzz23456.rh-services.net/", nil); w.Code != 404 {
		t.Fatalf("unknown label: %d", w.Code)
	}
}

func TestOneTimeLink(t *testing.T) {
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "DEVICE-CONTENT") }))
	// No sign-in: refused, nothing reaches the device.
	if w := do(p, "GET", "https://"+label+".rh-services.net/", nil); w.Code != 403 || strings.Contains(w.Body.String(), "DEVICE-CONTENT") {
		t.Fatalf("no cookie: %d", w.Code)
	}
	link, _ := p.Mint(owner, h.target, label)
	if w := do(p, "POST", link, nil); w.Code != 405 {
		t.Fatalf("POST redeem: %d", w.Code)
	}
	if w := do(p, "GET", link, nil); w.Code != 303 {
		t.Fatalf("first use: %d", w.Code)
	}
	if w := do(p, "GET", link, nil); w.Code != 403 || len(w.Result().Cookies()) != 0 {
		t.Fatalf("second use: %d", w.Code)
	}
	// A link for one service does not sign in on another's host.
	link, _ = p.Mint(owner, h.target, "zzzzz23456")
	if w := do(p, "GET", strings.Replace(link, "zzzzz23456", label, 1), nil); w.Code != 403 {
		t.Fatalf("other host: %d", w.Code)
	}
	// Expired.
	now := time.Now()
	p.Now = func() time.Time { return now }
	link, _ = p.Mint(owner, h.target, label)
	p.Now = func() time.Time { return now.Add(LinkTTL + time.Second) }
	if w := do(p, "GET", link, nil); w.Code != 403 {
		t.Fatalf("expired: %d", w.Code)
	}
	p.Now = nil
	// Not live any more when redeemed (signed out between Open and the click).
	link, _ = p.Mint(owner, h.target, label)
	h.set(func(h *fakeHooks) { h.live = "sessions_ended" })
	if w := do(p, "GET", link, nil); w.Code != 403 {
		t.Fatalf("not live: %d", w.Code)
	}
	if strings.Join(h.denied, ",") != "bad_link,wrong_host,link_expired,sessions_ended" {
		t.Fatalf("audited: %v", h.denied)
	}
}

func TestRequestAndResponseHeaders(t *testing.T) {
	var got http.Header
	var gotHost string
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, gotHost = r.Header.Clone(), r.Host
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		w.Header().Set("Alt-Svc", `h3=":443"`)
		w.Header().Add("Set-Cookie", "app=1; Path=/; HttpOnly")
		w.Header().Add("Set-Cookie", "wide=1; Domain=rh-services.net; Path=/")
		w.Header().Add("Set-Cookie", "odd=1; Path=/; domain=")
		w.Header().Add("Set-Cookie", "__Host-rh_svc=stolen; Path=/; Secure")
		io.WriteString(w, "ok")
	}))
	ck := signIn(t, p, h)
	w := do(p, "GET", "https://"+label+".rh-services.net/x?y=1", map[string]string{
		"Cookie": ck + "; app=1", "X-Forwarded-For": "1.2.3.4", "X-Forwarded-Host": "evil", "Forwarded": "for=1.2.3.4",
		"X-RemoteHound-Proxy-Secret": "s3cret", "X-Auth-Request-Email": "a@b.c", "Authorization": "Basic dTpw",
	})
	if w.Code != 200 || w.Body.String() != "ok" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if gotHost != "localhost:8123" {
		t.Errorf("Host %q", gotHost)
	}
	if c := got.Get("Cookie"); c != "app=1" {
		t.Errorf("cookie forwarded: %q", c)
	}
	if got.Get("X-Remotehound-Proxy-Secret") != "" || got.Get("X-Auth-Request-Email") != "" || got.Get("Forwarded") != "" {
		t.Errorf("RemoteHound headers forwarded: %v", got)
	}
	if got.Get("X-Forwarded-For") != "203.0.113.9" || got.Get("X-Forwarded-Host") != label+".rh-services.net" || got.Get("X-Forwarded-Proto") != "https" {
		t.Errorf("X-Forwarded: %v", got)
	}
	if got.Get("Authorization") != "Basic dTpw" {
		t.Error("the page's own Authorization must pass")
	}
	rh := w.Header()
	if rh.Get("Strict-Transport-Security") != "" || rh.Get("Alt-Svc") != "" || rh.Get("X-Robots-Tag") == "" {
		t.Errorf("response headers: %v", rh)
	}
	if sc := rh.Values("Set-Cookie"); len(sc) != 1 || !strings.HasPrefix(sc[0], "app=1") {
		t.Errorf("Set-Cookie: %q", sc)
	}
}

func TestEndingASignIn(t *testing.T) {
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "DEVICE-CONTENT") }))
	page := "https://" + label + ".rh-services.net/"
	ck := signIn(t, p, h)
	if w := do(p, "GET", page, map[string]string{"Cookie": ck}); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if !p.Sessions()["ses_1"] {
		t.Fatal("live session not listed")
	}
	// Live says no: refused at once, session ended with its bytes.
	h.set(func(h *fakeHooks) { h.live = "no_access" })
	if w := do(p, "GET", page, map[string]string{"Cookie": ck}); w.Code != 403 || strings.Contains(w.Body.String(), "DEVICE-CONTENT") {
		t.Fatalf("after access ended: %d", w.Code)
	}
	h.set(func(h *fakeHooks) { h.live = "" })
	if w := do(p, "GET", page, map[string]string{"Cookie": ck}); w.Code != 403 {
		t.Fatal("an ended sign-in came back")
	}
	if b := h.closed["ses_1"]; b[0] == 0 || b[1] == 0 {
		t.Fatalf("bytes not recorded: %v", h.closed)
	}
	// Revoke and End.
	ck = signIn(t, p, h)
	if p.RevokeUser("usr_other", "x") != 0 || p.RevokeUser(owner.UserID, "signed_out") != 1 {
		t.Fatal("RevokeUser")
	}
	if w := do(p, "GET", page, map[string]string{"Cookie": ck}); w.Code != 403 {
		t.Fatal("revoked sign-in still works")
	}
	ck = signIn(t, p, h)
	if !p.EndSession("ses_1") || p.EndSession("ses_1") {
		t.Fatal("EndSession")
	}
	if w := do(p, "GET", page, map[string]string{"Cookie": ck}); w.Code != 403 {
		t.Fatal("ended sign-in still works")
	}
	// The service changed (refused and re-added, or a new pin).
	ck = signIn(t, p, h)
	h.set(func(h *fakeHooks) { h.target.CertFingerprint = "aa" })
	if w := do(p, "GET", page, map[string]string{"Cookie": ck}); w.Code != 403 {
		t.Fatal("pin change kept the sign-in")
	}
	// Expired after MaxSignIn.
	h.set(func(h *fakeHooks) { h.target.CertFingerprint = "" })
	ck = signIn(t, p, h)
	now := time.Now()
	p.Now = func() time.Time { return now.Add(MaxSignIn + time.Minute) }
	if w := do(p, "GET", page, map[string]string{"Cookie": ck}); w.Code != 403 {
		t.Fatal("sign-in outlived MaxSignIn")
	}
}

// A long-lived connection (a WebSocket) with no new request is closed by
// Sweep once the person may no longer use the page.
func TestSweepClosesLiveConnections(t *testing.T) {
	release := make(chan struct{})
	var started atomic.Bool
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		started.Store(true)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer close(release)
	ck := signIn(t, p, h)
	srv := httptest.NewServer(p)
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/stream", nil)
	req.Host = label + ".rh-services.net"
	req.Header.Set("Cookie", ck)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || !started.Load() {
		t.Fatalf("stream: %d", res.StatusCode)
	}
	if ended := p.Sweep(); len(ended) != 0 {
		t.Fatalf("a live sign-in ended: %v", ended)
	}
	h.set(func(h *fakeHooks) { h.live = "device_at_risk" })
	ended := p.Sweep()
	if len(ended) != 1 || ended[0].Reason != "device_at_risk" || ended[0].SessionID != "ses_1" {
		t.Fatalf("Sweep: %+v", ended)
	}
	done := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, res.Body); done <- err }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the open connection stayed up after the sign-in ended")
	}
}

func TestConcurrentRequestLimit(t *testing.T) {
	release := make(chan struct{})
	var in atomic.Int32
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		in.Add(1)
		<-release
	}))
	ck := signIn(t, p, h)
	var wg sync.WaitGroup
	for i := 0; i < MaxConns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			do(p, "GET", "https://"+label+".rh-services.net/", map[string]string{"Cookie": ck})
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for in.Load() < MaxConns && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if w := do(p, "GET", "https://"+label+".rh-services.net/", map[string]string{"Cookie": ck}); w.Code != http.StatusTooManyRequests {
		t.Fatalf("over the limit: %d", w.Code)
	}
	close(release)
	wg.Wait()
}

func TestHTTPSPin(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "secure") }))
	defer up.Close()
	right := Fingerprint(up.Certificate().Raw)
	for _, tc := range []struct {
		pin  string
		want int
	}{{"", 200}, {right, 200}, {strings.Repeat("ab:", 31) + "ab", http.StatusBadGateway}} {
		h := &fakeHooks{addr: up.Listener.Addr().String(),
			target: Target{DeviceID: "dev_1", ServiceID: "svc_1", Kind: "https", TargetHost: "192.168.1.1", TargetPort: 443, CertFingerprint: tc.pin}}
		p := &Proxy{Domain: "rh-services.net", ConsoleURL: func() string { return "https://rh.example.com" }, Hooks: h, MarkerMAC: testMAC}
		ck := signIn(t, p, h)
		w := do(p, "GET", "https://"+label+".rh-services.net/", map[string]string{"Cookie": ck})
		if w.Code != tc.want {
			t.Errorf("pin %q: %d %s", tc.pin, w.Code, w.Body)
		}
		p.EndAll()
	}
	_ = tls.VersionTLS12
}

func TestUpstreamDown(t *testing.T) {
	p, h, up := setup(t, http.NotFoundHandler())
	ck := signIn(t, p, h)
	up.Close()
	w := do(p, "GET", "https://"+label+".rh-services.net/", map[string]string{"Cookie": ck})
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
}

// Requests another service host's page starts are refused: the hosts share a
// site, so the cookie would ride along (cross-site WebSocket hijacking, CSRF).
func TestCrossOriginRequestsRefused(t *testing.T) {
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "DEVICE-CONTENT") }))
	ck := signIn(t, p, h)
	page := "https://" + label + ".rh-services.net/"
	sibling := "https://zzzzz23456.rh-services.net"
	for _, tc := range []struct {
		name, method string
		hdr          map[string]string
		ok           bool
	}{
		{"same origin fetch", "POST", map[string]string{"Origin": "https://" + label + ".rh-services.net", "Sec-Fetch-Site": "same-origin"}, true},
		{"plain GET, no browser headers", "GET", nil, true},
		{"typed address", "GET", map[string]string{"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}, true},
		{"link from a sibling", "GET", map[string]string{"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}, true},
		{"form post from a sibling", "POST", map[string]string{"Origin": sibling, "Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}, false},
		{"fetch from a sibling", "GET", map[string]string{"Origin": sibling, "Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}, false},
		{"image from a sibling", "GET", map[string]string{"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}, false},
		{"websocket from a sibling", "GET", map[string]string{"Origin": sibling, "Upgrade": "websocket", "Connection": "Upgrade", "Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "websocket"}, false},
		{"websocket, old browser", "GET", map[string]string{"Origin": sibling, "Upgrade": "websocket", "Connection": "Upgrade"}, false},
		{"null origin post", "POST", map[string]string{"Origin": "null"}, false},
		{"post with no browser headers", "POST", nil, false},
	} {
		hdr := map[string]string{"Cookie": ck}
		for k, v := range tc.hdr {
			hdr[k] = v
		}
		w := do(p, tc.method, page, hdr)
		if got := strings.Contains(w.Body.String(), "DEVICE-CONTENT"); got != tc.ok {
			t.Errorf("%s: reached the device = %v (%d)", tc.name, got, w.Code)
		}
	}
}

// One person cannot fill the server's sign-ins: their 17th ends their oldest.
func TestSignInsPerPerson(t *testing.T) {
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "DEVICE-CONTENT") }))
	first := signIn(t, p, h)
	for i := 1; i < maxPerUser; i++ {
		signIn(t, p, h)
	}
	if n := len(p.snapshot()); n != maxPerUser {
		t.Fatalf("%d sign-ins", n)
	}
	signIn(t, p, h)
	if n := len(p.snapshot()); n != maxPerUser {
		t.Fatalf("cap not kept: %d", n)
	}
	if w := do(p, "GET", "https://"+label+".rh-services.net/", map[string]string{"Cookie": first}); w.Code != 403 {
		t.Fatalf("the oldest sign-in still works: %d", w.Code)
	}
}

// Ending a sign-in never waits on a device that stopped reading.
func TestEndDoesNotBlockOnAStalledDevice(t *testing.T) {
	p, h, _ := setup(t, http.NotFoundHandler())
	ck := signIn(t, p, h)
	_ = ck
	g := p.snapshot()[0]
	g.connMu.Lock()
	g.conns[stuckConn{}] = struct{}{}
	g.connMu.Unlock()
	done := make(chan struct{})
	go func() { p.RevokeUser(owner.UserID, "signed_out"); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RevokeUser blocked on a connection's Close")
	}
}

type stuckConn struct{ net.Conn }

func (stuckConn) Close() error { select {} }

// A link signs in only through a top-level navigation, and never replaces
// another person's live sign-in in the same browser (login CSRF).
func TestRedeemOnlyByNavigationAndNeverSwapsPeople(t *testing.T) {
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "DEVICE-CONTENT") }))
	link, _ := p.Mint(owner, h.target, label)
	if w := do(p, "GET", link, map[string]string{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}); w.Code != 403 || len(w.Result().Cookies()) != 0 {
		t.Fatalf("image redeemed a link: %d", w.Code)
	}
	ck := signIn(t, p, h)
	// Signed in to the console as someone else, a person cannot sign in
	// with another's link at all; and a browser already signed in on the page
	// as one person is never switched to another (both: login CSRF).
	other := Owner{UserID: "usr_attacker", Gen: 1, IssuedAt: time.Now()}
	link, _ = p.Mint(other, h.target, label)
	w := do(p, "GET", link, map[string]string{"Cookie": ck, "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"})
	cw := httptest.NewRecorder()
	p.Confirm(cw, httptest.NewRequest("GET", w.Header().Get("Location"), nil), &owner)
	if cw.Code != http.StatusForbidden || cw.Header().Get("Location") != "" {
		t.Fatalf("another person's link confirmed by this browser: %d", cw.Code)
	}
	link, _ = p.Mint(other, h.target, label)
	w = do(p, "GET", link, nil)
	open := cookiePrefixed(t, w, "__Host-rh_svc_open_")
	cw = httptest.NewRecorder()
	p.Confirm(cw, httptest.NewRequest("GET", w.Header().Get("Location"), nil), &other)
	w = do(p, "GET", cw.Header().Get("Location"), map[string]string{"Cookie": ck + "; " + open.Name + "=" + open.Value,
		"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"})
	if w.Code != http.StatusConflict {
		t.Fatalf("someone else's sign-in replaced this one: %d", w.Code)
	}
	if w := do(p, "GET", "https://"+label+".rh-services.net/", map[string]string{"Cookie": ck}); w.Code != 200 {
		t.Fatalf("the person's own sign-in was ended: %d", w.Code)
	}
}

// ADR-0021 5a: a link, or the code the console sends back, forwarded to
// another browser signs nobody in there.
func TestForwardedLinksSignNobodyIn(t *testing.T) {
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "DEVICE-CONTENT") }))
	victim := Owner{UserID: "usr_victim", SID: "sid_v", Gen: 1, IssuedAt: time.Now()}
	// 1. The link itself, opened by someone signed in to the console as
	// themselves, or not signed in at all.
	for name, o := range map[string]*Owner{"another person": &victim, "not signed in": nil, "another session": {UserID: owner.UserID, SID: "other", Gen: owner.Gen}} {
		link, _ := p.Mint(owner, h.target, label)
		w := do(p, "GET", link, nil)
		cw := httptest.NewRecorder()
		p.Confirm(cw, httptest.NewRequest("GET", w.Header().Get("Location"), nil), o)
		want := "not yours"
		if o == nil {
			want = "Sign in to RemoteHound"
		}
		if cw.Code != http.StatusForbidden || cw.Header().Get("Location") != "" || !strings.Contains(cw.Body.String(), want) {
			t.Fatalf("%s: %d %s", name, cw.Code, cw.Body)
		}
	}
	// 2. The way back, confirmed in the owner's browser and then sent on:
	// the other browser lacks the cookie the first hop set.
	link, _ := p.Mint(owner, h.target, label)
	w := do(p, "GET", link, nil)
	cw := httptest.NewRecorder()
	p.Confirm(cw, httptest.NewRequest("GET", w.Header().Get("Location"), nil), &owner)
	back := cw.Header().Get("Location")
	if w := do(p, "GET", back, nil); w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
		t.Fatalf("a forwarded way back: %d %v", w.Code, w.Result().Cookies())
	}
	// Spent: not even the right browser can use it afterwards.
	open := cookiePrefixed(t, w, "__Host-rh_svc_open_")
	if w := do(p, "GET", back, map[string]string{"Cookie": open.Name + "=" + open.Value}); w.Code != http.StatusForbidden {
		t.Fatalf("a spent way back: %d", w.Code)
	}
	// 3. The console's code used twice, or late.
	link, _ = p.Mint(owner, h.target, label)
	loc := do(p, "GET", link, nil).Header().Get("Location")
	p.Confirm(httptest.NewRecorder(), httptest.NewRequest("GET", loc, nil), &owner)
	cw = httptest.NewRecorder()
	p.Confirm(cw, httptest.NewRequest("GET", loc, nil), &owner)
	if cw.Code != http.StatusForbidden {
		t.Fatalf("confirm twice: %d", cw.Code)
	}
	now := time.Now()
	p.Now = func() time.Time { return now }
	link, _ = p.Mint(owner, h.target, label)
	loc = do(p, "GET", link, nil).Header().Get("Location")
	p.Now = func() time.Time { return now.Add(BounceTTL + time.Second) }
	cw = httptest.NewRecorder()
	p.Confirm(cw, httptest.NewRequest("GET", loc, nil), &owner)
	if cw.Code != http.StatusForbidden {
		t.Fatalf("confirm late: %d", cw.Code)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if n := strings.Count(strings.Join(h.denied, ","), "wrong_browser"); n != 4 {
		t.Fatalf("wrong_browser audited %d times: %v", n, h.denied)
	}
}

// The device never sees the proxy's cookies and cannot set any of them.
func TestOwnCookiesStayOwn(t *testing.T) {
	hd := http.Header{}
	hd.Set("Cookie", "__Host-rh_svc=a; __Host-rh_svc_open=b; app=1")
	dropCookie(hd, "__Host-rh_svc")
	if hd.Get("Cookie") != "app=1" {
		t.Fatalf("sent to the device: %q", hd.Get("Cookie"))
	}
	rh := http.Header{}
	rh.Add("Set-Cookie", "__Host-rh_svc_open=x; Path=/")
	rh.Add("Set-Cookie", "__host-RH_SVC=y; Path=/")
	rh.Add("Set-Cookie", "app=2; Path=/")
	cleanResponse(rh, "__Host-rh_svc")
	if vs := rh.Values("Set-Cookie"); len(vs) != 1 || !strings.HasPrefix(vs[0], "app=2") {
		t.Fatalf("set by the device: %v", vs)
	}
}

// Two pages opened at once (a double click) both sign in: each link has its
// own open cookie.
func TestTwoOpensAtOnce(t *testing.T) {
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	var backs, opens []string
	for i := 0; i < 2; i++ {
		link, _ := p.Mint(owner, h.target, label)
		w := do(p, "GET", link, nil)
		open := cookiePrefixed(t, w, "__Host-rh_svc_open_")
		cw := httptest.NewRecorder()
		p.Confirm(cw, httptest.NewRequest("GET", w.Header().Get("Location"), nil), &owner)
		backs, opens = append(backs, cw.Header().Get("Location")), append(opens, open.Name+"="+open.Value)
	}
	if strings.Split(opens[0], "=")[0] == strings.Split(opens[1], "=")[0] {
		t.Fatal("two links share one open cookie")
	}
	jar := opens[0] + "; " + opens[1]
	for i, back := range backs {
		if w := do(p, "GET", back, map[string]string{"Cookie": jar}); w.Code != http.StatusSeeOther {
			t.Fatalf("open %d: %d %s", i, w.Code, w.Body)
		}
	}
}

// The way back works only for the service it was made for: a host that now
// serves another service refuses it.
func TestWayBackForAnotherService(t *testing.T) {
	p, h, _ := setup(t, http.NotFoundHandler())
	link, _ := p.Mint(owner, h.target, label)
	w := do(p, "GET", link, nil)
	open := cookiePrefixed(t, w, "__Host-rh_svc_open_")
	cw := httptest.NewRecorder()
	p.Confirm(cw, httptest.NewRequest("GET", w.Header().Get("Location"), nil), &owner)
	h.mu.Lock()
	h.target.ServiceID = "svc_2"
	h.denied = nil
	h.mu.Unlock()
	w = do(p, "GET", cw.Header().Get("Location"), map[string]string{"Cookie": open.Name + "=" + open.Value})
	if w.Code == http.StatusSeeOther {
		t.Fatalf("a way back used for another service: %d", w.Code)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == "__Host-rh_svc" && c.MaxAge > 0 {
			t.Fatal("signed in to another service")
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.denied) != 1 || h.denied[0] != "wrong_host" {
		t.Fatalf("audited: %v", h.denied)
	}
}

// A device page may not install a service worker on its host: one would
// keep answering for the page (from its cache, or by script) after the
// sign-in ended, where the proxy no longer sees the requests.
func TestServiceWorkerScriptsRefused(t *testing.T) {
	var reached atomic.Int32
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		io.WriteString(w, "self.addEventListener('fetch', e => {})")
	}))
	ck := signIn(t, p, h)
	sw := "https://" + label + ".rh-services.net/sw.js"
	for _, v := range []string{"script", "Script"} {
		w := do(p, "GET", sw, map[string]string{"Cookie": ck, "Service-Worker": v, "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Dest": "serviceworker"})
		if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "addEventListener") {
			t.Fatalf("Service-Worker: %s: %d %s", v, w.Code, w.Body)
		}
	}
	if reached.Load() != 0 {
		t.Fatal("a service worker script request reached the device")
	}
	// The same script fetched as a plain script still loads.
	if w := do(p, "GET", sw, map[string]string{"Cookie": ck, "Sec-Fetch-Site": "same-origin"}); w.Code != 200 || reached.Load() != 1 {
		t.Fatalf("plain script: %d", w.Code)
	}
	// Not a sign-in check: someone signed out is told so, as before.
	if w := do(p, "GET", sw, map[string]string{"Service-Worker": "script"}); w.Code != http.StatusForbidden || reached.Load() != 1 {
		t.Fatalf("signed out: %d", w.Code)
	}
}

// When a sign-in ends, the next answer on the page's host tells the browser
// to drop the host's storage, which unregisters any service worker there.
func TestClearSiteDataWhenAccessEnds(t *testing.T) {
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	page := "https://" + label + ".rh-services.net/"
	ck, mk := signInBoth(t, p, h)
	if w := do(p, "GET", page, map[string]string{"Cookie": ck + "; " + mk}); w.Code != 200 || w.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("live: %d %v", w.Code, w.Header())
	}
	// Revoked (sign out, access change): the grant is gone.
	p.RevokeUser(owner.UserID, "signed_out")
	if w := do(p, "GET", page, map[string]string{"Cookie": ck + "; " + mk}); w.Code != 403 || w.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("after revoke: %d %q", w.Code, w.Header().Get("Clear-Site-Data"))
	}
	// Ended by the per-request check.
	ck = signIn(t, p, h)
	h.set(func(h *fakeHooks) { h.live = "no_access" })
	if w := do(p, "GET", page, map[string]string{"Cookie": ck}); w.Code != 403 || w.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("after access ended: %d %q", w.Code, w.Header().Get("Clear-Site-Data"))
	}
	h.set(func(h *fakeHooks) { h.live = "" })
	// A spent link does not wipe a page someone may still be signed in to.
	link, _ := p.Mint(owner, h.target, label)
	do(p, "GET", link, nil)
	if w := do(p, "GET", link, nil); w.Code != 403 || w.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("spent link: %d %q", w.Code, w.Header().Get("Clear-Site-Data"))
	}
	// The device cannot send one itself (it would apply to the whole site).
	p2, h2, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Clear-Site-Data", `"cookies"`)
	}))
	ck = signIn(t, p2, h2)
	if w := do(p2, "GET", page, map[string]string{"Cookie": ck}); w.Code != 200 || w.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("device's own Clear-Site-Data passed: %v", w.Header())
	}
}

func TestLocationToTheDeviceItselfRewritten(t *testing.T) {
	const origin = "https://" + label + ".rh-services.net"
	for _, tc := range []struct {
		kind, host string
		port       int
		loc, want  string
	}{
		{"http", "localhost", 8123, "http://localhost:8123/a/b?c=1&d=%2F#frag", origin + "/a/b?c=1&d=%2F#frag"},
		{"http", "localhost", 8123, "http://127.0.0.1:8123/x", origin + "/x"},
		{"http", "localhost", 8123, "http://[::1]:8123/x?y", origin + "/x?y"},
		{"http", "localhost", 8123, "http://LocalHost:8123", origin},
		{"http", "localhost", 8123, "https://localhost:8123/tls", origin + "/tls"},
		{"http", "localhost", 8123, "//localhost:8123/net-path", origin + "/net-path"},
		{"http", "localhost", 8123, "http://user:pw@localhost:8123/u", origin + "/u"},
		{"http", "printer.lan", 8123, "http://printer.lan:8123/p", origin + "/p"},
		{"http", "printer.lan", 8123, "http://PRINTER.lan:8123/p", origin + "/p"},
		{"http", "192.168.1.20", 80, "http://192.168.1.20/p", origin + "/p"},
		{"http", "192.168.1.20", 80, "http://192.168.1.20:80/p", origin + "/p"},
		{"https", "nas.lan", 443, "https://nas.lan/login", origin + "/login"},
		{"https", "localhost", 5001, "https://localhost:5001/", origin + "/"},
		{"http", "::1", 8123, "http://[::1]:8123/v6", origin + "/v6"},
		// Untouched: another host, another port, relative, junk.
		{"http", "localhost", 8123, "https://example.com/x", "https://example.com/x"},
		{"http", "localhost", 8123, "https://localhost.example.com:8123/x", "https://localhost.example.com:8123/x"},
		{"http", "localhost", 8123, "http://localhost:9999/x", "http://localhost:9999/x"},
		{"http", "localhost", 8123, "http://localhost/x", "http://localhost/x"},
		{"http", "localhost", 8123, "https://localhost/x", "https://localhost/x"},
		{"http", "printer.lan", 8123, "http://other.lan:8123/x", "http://other.lan:8123/x"},
		{"http", "localhost", 8123, "/relative?q=1", "/relative?q=1"},
		{"http", "localhost", 8123, "relative", "relative"},
		{"http", "localhost", 8123, "ftp://localhost:8123/x", "ftp://localhost:8123/x"},
		{"http", "localhost", 8123, "http://localhost:8123x/", "http://localhost:8123x/"},
	} {
		tg := Target{Kind: tc.kind, TargetHost: tc.host, TargetPort: tc.port}
		if got := rewriteLocation(tc.loc, tg, origin); got != tc.want {
			t.Errorf("%s %s:%d %q -> %q, want %q", tc.kind, tc.host, tc.port, tc.loc, got, tc.want)
		}
	}
	// Through the proxy, signed in.
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			http.Redirect(w, r, "http://localhost:8123/home?x=1#top", http.StatusFound)
		default:
			http.Redirect(w, r, "https://idp.example.com/authorize?redirect_uri=http://localhost:8123/cb", http.StatusFound)
		}
	}))
	ck := signIn(t, p, h)
	if w := do(p, "GET", origin+"/login", map[string]string{"Cookie": ck}); w.Code != 302 || w.Header().Get("Location") != origin+"/home?x=1#top" {
		t.Fatalf("local redirect: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := do(p, "GET", origin+"/sso", map[string]string{"Cookie": ck}); w.Code != 302 ||
		w.Header().Get("Location") != "https://idp.example.com/authorize?redirect_uri=http://localhost:8123/cb" {
		t.Fatalf("external redirect: %d %q", w.Code, w.Header().Get("Location"))
	}
}

// Every proxied answer varies on Service-Worker, so a plain fetch of a
// script the browser cached cannot answer a later service worker request
// without asking the proxy; the device's own Vary is kept.
func TestVaryServiceWorker(t *testing.T) {
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Vary", "Accept-Encoding")
		w.Header().Set("Cache-Control", "max-age=3600")
		io.WriteString(w, "self.addEventListener('fetch', e => {})")
	}))
	ck := signIn(t, p, h)
	w := do(p, "GET", "https://"+label+".rh-services.net/sw.js", map[string]string{"Cookie": ck})
	if w.Code != 200 || !varies(w.Header(), "Service-Worker") || !varies(w.Header(), "Accept-Encoding") {
		t.Fatalf("%d Vary %q", w.Code, w.Header().Values("Vary"))
	}
}

func varies(h http.Header, name string) bool {
	for _, v := range h.Values("Vary") {
		for _, f := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(f), name) {
				return true
			}
		}
	}
	return false
}

// A request that merely lacks the cookie (a cross-site subresource in a
// browser without Sec-Fetch headers, where SameSite holds the cookie back)
// must not wipe the storage of a browser that is still signed in.
func TestClearSiteDataOnlyWithAnEndedCookie(t *testing.T) {
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	page := "https://" + label + ".rh-services.net/"
	ck, mk := signInBoth(t, p, h)
	if w := do(p, "GET", page, nil); w.Code != 403 || w.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("no cookie, signed in elsewhere in this browser: %d %q", w.Code, w.Header().Get("Clear-Site-Data"))
	}
	if w := do(p, "GET", page, map[string]string{"Cookie": ck}); w.Code != 200 {
		t.Fatalf("still signed in: %d", w.Code)
	}
	p.RevokeUser(owner.UserID, "signed_out")
	// An ended access cookie alone proves nothing (anyone can send one).
	if w := do(p, "GET", page, map[string]string{"Cookie": ck}); w.Code != 403 || w.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("ended cookie without the marker: %d %q", w.Code, w.Header().Get("Clear-Site-Data"))
	}
	if w := do(p, "GET", page, map[string]string{"Cookie": ck + "; " + mk}); w.Code != 403 || w.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("ended cookie: %d %q", w.Code, w.Header().Get("Clear-Site-Data"))
	}
}

// The access cookie lives as long as the sign-in, so after a natural expiry
// the browser has dropped it: the marker (30 days, no access) is what lets
// the proxy clear the host's storage, once.
func TestMarkerClearsOnceAfterSignInExpires(t *testing.T) {
	p, h, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cookie"), "rh_svc") {
			t.Error("the marker reached the device")
		}
		io.WriteString(w, "ok")
	}))
	page := "https://" + label + ".rh-services.net/"
	ck, mk := signInBoth(t, p, h)
	if w := do(p, "GET", page, map[string]string{"Cookie": ck + "; " + mk}); w.Code != 200 || w.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("live: %d %v", w.Code, w.Header())
	}
	// The marker alone grants nothing.
	if w := do(p, "GET", page, map[string]string{"Cookie": mk}); w.Code != 403 || strings.Contains(w.Body.String(), "ok") {
		t.Fatalf("marker as access: %d", w.Code)
	}
	ck, mk = signInBoth(t, p, h)
	now := time.Now()
	p.Now = func() time.Time { return now.Add(MaxSignIn + time.Minute) }
	// The browser honored the access cookie's MaxAge (MaxSignIn) and kept the marker.
	w := do(p, "GET", page, map[string]string{"Cookie": mk})
	if w.Code != 403 || w.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("after expiry: %d %q", w.Code, w.Header().Get("Clear-Site-Data"))
	}
	if m := cookieNamed(t, w, "__Host-rh_svc_m"); m.MaxAge >= 0 {
		t.Fatalf("marker not expired: %+v", m)
	}
	// The browser dropped the marker too: nothing more to clear.
	if w := do(p, "GET", page, nil); w.Code != 403 || w.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("cleared twice: %q", w.Header().Get("Clear-Site-Data"))
	}
	// A made-up marker wipes nothing.
	for _, v := range []string{"__Host-rh_svc_m=" + strings.Repeat("0", 64), "__Host-rh_svc_m=x"} {
		if w := do(p, "GET", page, map[string]string{"Cookie": v}); w.Header().Get("Clear-Site-Data") != "" || len(w.Result().Cookies()) != 0 {
			t.Fatalf("bogus marker %q: %v", v, w.Header())
		}
	}
	// A marker from another host does not verify here.
	other := "__Host-rh_svc_m=" + p.markerValue("zzzzz23456")
	if w := do(p, "GET", page, map[string]string{"Cookie": other}); w.Header().Get("Clear-Site-Data") != "" {
		t.Fatal("another host's marker cleared this one")
	}
}
