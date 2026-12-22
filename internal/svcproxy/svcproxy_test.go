package svcproxy

// @feature:devices

import (
	"context"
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
	p := &Proxy{Domain: "rh-services.net", ConsoleURL: "https://rh.example.com", Hooks: h, StripHeaders: []string{"X-Auth-Request-Email"}}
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
	w := do(p, "GET", link, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("redeem: %d %s", w.Code, w.Body)
	}
	c := w.Result().Cookies()
	if len(c) != 1 || c[0].Name != "__Host-rh_svc" || !c[0].Secure || !c[0].HttpOnly || c[0].SameSite != http.SameSiteLaxMode ||
		c[0].Domain != "" || c[0].Path != "/" {
		t.Fatalf("cookie %+v", c)
	}
	return c[0].Name + "=" + c[0].Value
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
		p := &Proxy{Domain: "rh-services.net", Hooks: h}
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
	other := Owner{UserID: "usr_attacker", Gen: 1, IssuedAt: time.Now()}
	link, _ = p.Mint(other, h.target, label)
	w := do(p, "GET", link, map[string]string{"Cookie": ck, "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"})
	if w.Code != http.StatusConflict || len(w.Result().Cookies()) != 0 {
		t.Fatalf("someone else's link replaced a sign-in: %d", w.Code)
	}
	if w := do(p, "GET", "https://"+label+".rh-services.net/", map[string]string{"Cookie": ck}); w.Code != 200 {
		t.Fatalf("the person's own sign-in was ended: %d", w.Code)
	}
}
