package svcproxy

// @feature:devices

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const pubLabel = "abcdefgh2345"

// pubHooks adds PublicHooks to fakeHooks.
type pubHooks struct {
	*fakeHooks
	pmu     sync.Mutex
	pt      PublicTarget
	plive   string
	pended  map[string]string
	visitIP string
}

func (h *pubHooks) PublicResolve(l string) (PublicTarget, bool) {
	h.pmu.Lock()
	defer h.pmu.Unlock()
	return h.pt, l == pubLabel && h.pt.LinkID != ""
}
func (h *pubHooks) PublicLive(string, time.Time) string {
	h.pmu.Lock()
	defer h.pmu.Unlock()
	return h.plive
}
func (h *pubHooks) PublicEnded(id, reason string, _, _ int64) {
	h.pmu.Lock()
	defer h.pmu.Unlock()
	if h.pended == nil {
		h.pended = map[string]string{}
	}
	h.pended[id] = reason
}
func (h *pubHooks) ClientIP(*http.Request) string {
	h.pmu.Lock()
	defer h.pmu.Unlock()
	if h.visitIP != "" {
		return h.visitIP
	}
	return "198.51.100.7"
}

// setupPublic: an upstream, a proxy and one live link; it returns the link's key.
func setupPublic(t *testing.T, upstream http.Handler) (*Proxy, *pubHooks, string) {
	t.Helper()
	p, fh, _ := setup(t, upstream)
	key, kh := NewPublicKey()
	h := &pubHooks{fakeHooks: fh, pt: PublicTarget{Target: fh.target, LinkID: "pub_1", KeyHash: kh, Expires: time.Now().Add(time.Hour), ServerName: "rh.example.com"}}
	p.Hooks = h
	return p, h, key
}

func pubURL(path string) string { return "https://" + pubLabel + ".rh-services.net" + path }

// visit passes the banner and returns the cookie header.
func visit(t *testing.T, p *Proxy, key string) string {
	t.Helper()
	ck, _ := visitBoth(t, p, key)
	return ck
}

// visitBoth is visit that also returns the link host's marker cookie header.
func visitBoth(t *testing.T, p *Proxy, key string) (string, string) {
	t.Helper()
	share := p.ShareURL(pubLabel, key)
	if !strings.HasPrefix(share, pubURL(SharePath+"?k=")) {
		t.Fatalf("share URL %s", share)
	}
	w := do(p, "GET", share, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "shared from rh.example.com") || strings.Contains(w.Body.String(), "dev_1") ||
		w.Header().Get("X-Robots-Tag") == "" || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("banner: %d %v %s", w.Code, w.Header(), w.Body)
	}
	if strings.Contains(w.Body.String(), "Go to RemoteHound") {
		t.Fatal("the banner links visitors to the console")
	}
	r := httptest.NewRequest("POST", pubURL(ContinuePath), strings.NewReader(url.Values{"k": {key}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://"+pubLabel+".rh-services.net")
	rw := httptest.NewRecorder()
	p.ServeHTTP(rw, r)
	if rw.Code != http.StatusSeeOther || rw.Header().Get("Location") != "/" {
		t.Fatalf("continue: %d %s", rw.Code, rw.Body)
	}
	c := cookieNamed(t, rw, "__Host-rh_pub")
	if !c.Secure || !c.HttpOnly || c.Domain != "" || c.MaxAge <= 0 || c.MaxAge > 3600 {
		t.Fatalf("cookie %+v", c)
	}
	m := cookieNamed(t, rw, "__Host-rh_pub_m")
	if len(rw.Result().Cookies()) != 2 || !m.Secure || !m.HttpOnly || m.SameSite != http.SameSiteLaxMode || m.Domain != "" || m.Path != "/" ||
		m.MaxAge != 30*24*3600 || m.Value == "" {
		t.Fatalf("marker %+v", m)
	}
	return c.Name + "=" + c.Value, m.Name + "=" + m.Value
}

func TestPublicLinkFlow(t *testing.T) {
	var gotCookie, gotXFF string
	p, _, key := setupPublic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie, gotXFF = r.Header.Get("Cookie"), r.Header.Get("X-Forwarded-For")
		http.SetCookie(w, &http.Cookie{Name: "__Host-rh_pub", Value: "forged"})
		io.WriteString(w, "device page")
	}))
	ck := visit(t, p, key)
	w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck + "; app=1", "Sec-Fetch-Site": "none"})
	if w.Code != 200 || w.Body.String() != "device page" {
		t.Fatalf("proxied: %d %s", w.Code, w.Body)
	}
	p.mu.Lock()
	reuse := !p.pub[pubLabel].transport.DisableKeepAlives
	p.mu.Unlock()
	if reuse {
		t.Fatal("visitors share connections to the device")
	}
	if gotCookie != "app=1" || gotXFF != "198.51.100.7" {
		t.Fatalf("the device got Cookie %q, X-Forwarded-For %q", gotCookie, gotXFF)
	}
	if w.Header().Get("X-Robots-Tag") != "noindex, nofollow" || len(w.Result().Cookies()) != 0 {
		t.Fatalf("response headers %v", w.Header())
	}
}

// Without the key the host looks like one that does not exist: the label is
// no secret (certificate transparency logs publish it).
func TestPublicLinkNeedsTheKey(t *testing.T) {
	p, _, key := setupPublic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("reached the device") }))
	unknown := do(p, "GET", "https://zzzzzzzzzzzz.rh-services.net/", nil)
	for name, w := range map[string]*httptest.ResponseRecorder{
		"no cookie":     do(p, "GET", pubURL("/"), nil),
		"bad cookie":    do(p, "GET", pubURL("/"), map[string]string{"Cookie": "__Host-rh_pub=" + strings.Repeat("0", 64)}),
		"bad key":       do(p, "GET", pubURL(SharePath+"?k="+strings.Repeat("a", 64)), nil),
		"no key":        do(p, "GET", pubURL(SharePath), nil),
		"wrong label":   do(p, "GET", "https://abcdefgh2346.rh-services.net"+SharePath+"?k="+key, nil),
		"continue, GET": do(p, "GET", pubURL(ContinuePath), nil),
	} {
		if w.Code != unknown.Code {
			t.Errorf("%s: %d, an unknown host gives %d", name, w.Code, unknown.Code)
		}
		if w.Code < 400 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	r := httptest.NewRequest("POST", pubURL(ContinuePath), strings.NewReader("k=wrong"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://"+pubLabel+".rh-services.net")
	rw := httptest.NewRecorder()
	p.ServeHTTP(rw, r)
	if rw.Code != http.StatusNotFound || len(rw.Result().Cookies()) != 0 {
		t.Fatalf("continue with a wrong key: %d %v", rw.Code, rw.Result().Cookies())
	}
}

func TestPublicLinkEndsAtOnce(t *testing.T) {
	p, h, key := setupPublic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	ck := visit(t, p, key)
	if w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck}); w.Code != 200 {
		t.Fatalf("live: %d", w.Code)
	}
	h.pmu.Lock()
	h.plive = "consent_withdrawn"
	h.pmu.Unlock()
	if w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck}); w.Code != http.StatusNotFound {
		t.Fatalf("after consent was withdrawn: %d", w.Code)
	}
	if w := do(p, "GET", p.ShareURL(pubLabel, key), nil); w.Code != http.StatusNotFound {
		t.Fatalf("banner after consent was withdrawn: %d", w.Code)
	}
}

func TestPublicSweepAndRevoke(t *testing.T) {
	release := make(chan struct{})
	p, h, key := setupPublic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer close(release)
	ck := visit(t, p, key)
	srv := httptest.NewServer(p)
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/stream", nil)
	req.Host = pubLabel + ".rh-services.net"
	req.Header.Set("Cookie", ck)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("stream: %d", res.StatusCode)
	}
	if ended := p.Sweep(); len(ended) != 0 {
		t.Fatalf("a live link ended: %+v", ended)
	}
	if !p.EndPublic("pub_1", "revoked") {
		t.Fatal("EndPublic found nothing to end")
	}
	done := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, res.Body); done <- err }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the open connection stayed up after the link was revoked")
	}
	h.pmu.Lock()
	defer h.pmu.Unlock()
	if h.pended["pub_1"] != "revoked" {
		t.Fatalf("PublicEnded: %v", h.pended)
	}
}

func TestPublicSweepEndsALinkThatMayNoLongerBeUsed(t *testing.T) {
	p, h, key := setupPublic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	ck := visit(t, p, key)
	do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck})
	h.pmu.Lock()
	h.plive = "public_links_off"
	h.pmu.Unlock()
	ended := p.Sweep()
	if len(ended) != 1 || ended[0].LinkID != "pub_1" || ended[0].Reason != "public_links_off" || ended[0].UserID != "" {
		t.Fatalf("Sweep: %+v", ended)
	}
}

func TestPublicRateLimitPerAddress(t *testing.T) {
	p, h, key := setupPublic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	now := time.Now()
	p.Now = func() time.Time { return now }
	ck := visit(t, p, key) // 2 requests
	limited := 0
	for range PublicPerMinute {
		if w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck}); w.Code == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited != 2 {
		t.Fatalf("%d of %d requests limited, want 2", limited, PublicPerMinute)
	}
	// Requests without the key never take a place in the table (and a
	// 256-bit key cannot be guessed): a flood of them cannot lock visitors out.
	if w := do(p, "GET", pubURL(SharePath+"?k=x"), nil); w.Code != http.StatusNotFound {
		t.Fatalf("a wrong key: %d", w.Code)
	}
	before := len(p.rate)
	h.pmu.Lock()
	h.visitIP = "203.0.113.50"
	h.pmu.Unlock()
	do(p, "GET", pubURL("/"), nil)
	if len(p.rate) != before {
		t.Fatal("a request without the key took a place in the rate table")
	}
	h.pmu.Lock()
	h.visitIP = "198.51.100.8"
	h.pmu.Unlock()
	if w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck}); w.Code != 200 {
		t.Fatalf("another address: %d", w.Code)
	}
	h.pmu.Lock()
	h.visitIP = ""
	h.pmu.Unlock()
	now = now.Add(time.Minute)
	if w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck}); w.Code != 200 {
		t.Fatalf("a minute later: %d", w.Code)
	}
}

func TestPublicBodyLimit(t *testing.T) {
	p, _, key := setupPublic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			http.Error(w, "too big", http.StatusRequestEntityTooLarge)
			return
		}
		io.WriteString(w, "ok")
	}))
	ck := visit(t, p, key)
	post := func(n int) int {
		r := httptest.NewRequest("POST", pubURL("/upload"), strings.NewReader(strings.Repeat("x", n)))
		r.Header.Set("Cookie", ck)
		r.Header.Set("Origin", "https://"+pubLabel+".rh-services.net")
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		return w.Code
	}
	if c := post(1 << 20); c != 200 {
		t.Fatalf("1 MiB: %d", c)
	}
	if c := post(PublicMaxBody + 1); c == 200 {
		t.Fatalf("over 10 MiB: %d", c)
	}
}

func TestPublicCrossOriginRefused(t *testing.T) {
	p, _, key := setupPublic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("reached the device") }))
	ck := visit(t, p, key)
	w := do(p, "POST", pubURL("/"), map[string]string{"Cookie": ck, "Origin": "https://abcde23456.rh-services.net"})
	if w.Code != http.StatusForbidden {
		t.Fatalf("a sibling page's POST: %d", w.Code)
	}
	r := httptest.NewRequest("POST", pubURL(ContinuePath), strings.NewReader(url.Values{"k": {key}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://evil.example")
	rw := httptest.NewRecorder()
	p.ServeHTTP(rw, r)
	if rw.Code != http.StatusNotFound || len(rw.Result().Cookies()) != 0 {
		t.Fatalf("continue from another site: %d", rw.Code)
	}
}

// A proxy whose hooks serve no public links treats public labels as unknown.
func TestPublicOffWithoutHooks(t *testing.T) {
	p, _, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("reached the device") }))
	if w := do(p, "GET", pubURL("/"), nil); w.Code != http.StatusNotFound {
		t.Fatalf("%d", w.Code)
	}
}

// A changed target (an admin pinned the certificate) gets a new proxy, and
// the old one's connections end with it instead of escaping revoke.
func TestPublicTargetChangeEndsTheOldProxy(t *testing.T) {
	release := make(chan struct{})
	p, h, key := setupPublic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer close(release)
	ck := visit(t, p, key)
	srv := httptest.NewServer(p)
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/stream", nil)
	req.Host = pubLabel + ".rh-services.net"
	req.Header.Set("Cookie", ck)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	h.pmu.Lock()
	h.pt.Target.CertFingerprint = "aa:bb"
	h.pmu.Unlock()
	go do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck}) // makes the new proxy
	done := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, res.Body); done <- err }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the old proxy's connection stayed up")
	}
}

func TestPublicRateTableBounds(t *testing.T) {
	p := &Proxy{Domain: "rh-services.net"}
	now := time.Now()
	if rateKey("2001:db8:1:2::5") != rateKey("2001:db8:1:2:ffff::9") || rateKey("2001:db8:1:3::5") == rateKey("2001:db8:1:2::5") {
		t.Fatal("IPv6 addresses are not counted by /64")
	}
	if rateKey("::ffff:198.51.100.7") != "198.51.100.7" {
		t.Fatal("an IPv4-mapped address")
	}
	for i := range maxRatePerLink {
		if !p.allow("aaaaaaaaaaaa", "10.0."+itoa(i/250)+"."+itoa(i%250), now) {
			t.Fatalf("address %d refused", i)
		}
	}
	if p.allow("aaaaaaaaaaaa", "192.0.2.1", now) {
		t.Fatal("one link took more than its share of the table")
	}
	if !p.allow("bbbbbbbbbbbb", "192.0.2.1", now) {
		t.Fatal("one link's flood locked out another link")
	}
	p.Hooks = &pubHooks{fakeHooks: &fakeHooks{}}
	p.Now = func() time.Time { return now.Add(rateIdle + time.Minute) }
	p.sweepPublic(now.Add(rateIdle + time.Minute))
	if len(p.rate) != 0 || len(p.ratePer) != 0 {
		t.Fatalf("idle buckets kept: %d %v", len(p.rate), p.ratePer)
	}
	if !p.allow("aaaaaaaaaaaa", "192.0.2.1", now.Add(rateIdle+time.Minute)) {
		t.Fatal("a new address after the sweep")
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestPublicServiceWorkerRefusedAndClearedOnEnd(t *testing.T) {
	var reached int
	var mu sync.Mutex
	p, h, key := setupPublic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reached++
		mu.Unlock()
		if r.URL.Path == "/go" {
			http.Redirect(w, r, "http://127.0.0.1:8123/there", http.StatusFound)
			return
		}
		io.WriteString(w, "ok")
	}))
	ck, mk := visitBoth(t, p, key)
	if w := do(p, "GET", pubURL("/sw.js"), map[string]string{"Cookie": ck, "Service-Worker": "script", "Sec-Fetch-Site": "same-origin"}); w.Code != http.StatusForbidden {
		t.Fatalf("service worker on a public link: %d", w.Code)
	}
	mu.Lock()
	n := reached
	mu.Unlock()
	if n != 0 {
		t.Fatal("a service worker script request reached the device")
	}
	if w := do(p, "GET", pubURL("/go"), map[string]string{"Cookie": ck}); w.Code != 302 || w.Header().Get("Location") != pubURL("/there") {
		t.Fatalf("local redirect on a public link: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck}); w.Code != 200 || w.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("live: %d %v", w.Code, w.Header())
	}
	// Revoked: the link's host tells the browser to drop its storage.
	p.EndPublic("pub_1", "revoked")
	h.pmu.Lock()
	h.plive = "revoked"
	h.pmu.Unlock()
	if w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck + "; " + mk}); w.Code != http.StatusNotFound || w.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("after revoke: %d %q", w.Code, w.Header().Get("Clear-Site-Data"))
	}
}

func TestPublicVaryServiceWorker(t *testing.T) {
	p, _, key := setupPublic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Vary", "Accept-Encoding")
		io.WriteString(w, "ok")
	}))
	ck := visit(t, p, key)
	w := do(p, "GET", pubURL("/sw.js"), map[string]string{"Cookie": ck})
	if w.Code != 200 || !varies(w.Header(), "Service-Worker") || !varies(w.Header(), "Accept-Encoding") {
		t.Fatalf("%d Vary %q", w.Code, w.Header().Values("Vary"))
	}
}

// A wrong key for a live link (any page can make a browser send one, with
// an image for example) must not wipe a visitor's storage, and nobody
// without the key may tell a live link from an ended one.
func TestPublicClearSiteDataOnlyWhenTheLinkEnded(t *testing.T) {
	p, h, key := setupPublic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	ck, mk := visitBoth(t, p, key)
	wrong := "__Host-rh_pub=" + strings.Repeat("0", 64)
	unknown := do(p, "GET", "https://zzzzzzzzzzzz.rh-services.net/", nil)
	for name, w := range map[string]*httptest.ResponseRecorder{
		"wrong cookie": do(p, "GET", pubURL("/"), map[string]string{"Cookie": wrong}),
		"wrong key":    do(p, "GET", pubURL(SharePath+"?k="+strings.Repeat("a", 64)), nil),
		"no key":       do(p, "GET", pubURL("/"), nil),
	} {
		if w.Header().Get("Clear-Site-Data") != "" {
			t.Errorf("%s on a live link: Clear-Site-Data %q", name, w.Header().Get("Clear-Site-Data"))
		}
		if w.Code != unknown.Code || w.Body.String() != unknown.Body.String() || w.Header().Get("Clear-Site-Data") != unknown.Header().Get("Clear-Site-Data") {
			t.Errorf("%s: distinguishable from an unknown host: %d %v", name, w.Code, w.Header())
		}
	}
	if w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck}); w.Code != 200 {
		t.Fatalf("live: %d", w.Code)
	}
	h.pmu.Lock()
	h.plive = "revoked"
	h.pmu.Unlock()
	if w := do(p, "GET", pubURL("/"), nil); w.Code != http.StatusNotFound || w.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("ended, no cookie: %d %q", w.Code, w.Header().Get("Clear-Site-Data"))
	}
	if w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck}); w.Code != http.StatusNotFound || w.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("ended, access cookie without the marker: %d %q", w.Code, w.Header().Get("Clear-Site-Data"))
	}
	if w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck + "; " + mk}); w.Code != http.StatusNotFound || w.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("ended, visitor's marker: %d %q", w.Code, w.Header().Get("Clear-Site-Data"))
	}
}

// The same made-up cookies get the same answer, header for header, from a
// live link, an ended one and a host that never had one.
func TestPublicBogusCookiesIndistinguishable(t *testing.T) {
	p, h, _ := setupPublic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("reached the device") }))
	bogus := map[string]string{"Cookie": "__Host-rh_pub=" + strings.Repeat("0", 64) + "; __Host-rh_pub_m=" + strings.Repeat("1", 64)}
	unknown := do(p, "GET", "https://zzzzzzzzzzzz.rh-services.net/", bogus)
	live := do(p, "GET", pubURL("/"), bogus)
	h.pmu.Lock()
	h.plive = "revoked"
	h.pmu.Unlock()
	ended := do(p, "GET", pubURL("/"), bogus)
	for name, w := range map[string]*httptest.ResponseRecorder{"live": live, "ended": ended} {
		if w.Code != unknown.Code || w.Body.String() != unknown.Body.String() || fmt.Sprint(w.Header()) != fmt.Sprint(unknown.Header()) {
			t.Errorf("%s: %d %v, unknown host: %d %v", name, w.Code, w.Header(), unknown.Code, unknown.Header())
		}
	}
}

func TestPublicMarkerClearsOnceAfterLinkExpires(t *testing.T) {
	p, h, key := setupPublic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cookie"), "rh_pub") {
			t.Error("a proxy cookie reached the device")
		}
		io.WriteString(w, "ok")
	}))
	ck, mk := visitBoth(t, p, key)
	if w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck + "; " + mk}); w.Code != 200 {
		t.Fatalf("live: %d", w.Code)
	}
	if w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": mk}); w.Code != http.StatusNotFound || w.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("marker on a live link: %d %q", w.Code, w.Header().Get("Clear-Site-Data"))
	}
	h.pmu.Lock()
	exp := h.pt.Expires
	h.pmu.Unlock()
	p.Now = func() time.Time { return exp.Add(time.Minute) }
	// The browser honored the access cookie's MaxAge (the link's end) and kept the marker.
	w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": mk})
	if w.Code != http.StatusNotFound || w.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("after expiry: %d %q", w.Code, w.Header().Get("Clear-Site-Data"))
	}
	if m := cookieNamed(t, w, "__Host-rh_pub_m"); m.MaxAge >= 0 {
		t.Fatalf("marker not expired: %+v", m)
	}
	if w := do(p, "GET", pubURL("/"), nil); w.Header().Get("Clear-Site-Data") != "" {
		t.Fatal("cleared twice")
	}
}
