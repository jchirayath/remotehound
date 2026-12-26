package integration

// @kind:integration
// @feature:sessions

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/guac"
	"github.com/jchirayath/remotehound/internal/model"
)

const guacHostName = "guac.test"

// guacBrowser is a browser on the Guacamole host (RH_GUAC_HOST): its own
// cookies, no redirects followed.
type guacBrowser struct {
	t       *testing.T
	h       *harness
	cookies map[string]string
	// clock, when set, makes the browser honor Max-Age by it (expires).
	clock   func() time.Time
	expires map[string]time.Time
}

// live drops the cookies past their Max-Age when b keeps a clock.
func (b *guacBrowser) live() map[string]string {
	if b.clock != nil {
		for k, at := range b.expires {
			if !b.clock().Before(at) {
				delete(b.cookies, k)
				delete(b.expires, k)
			}
		}
	}
	return b.cookies
}

func (b *guacBrowser) keep(ck *http.Cookie) {
	if ck.MaxAge < 0 {
		delete(b.cookies, ck.Name)
		return
	}
	b.cookies[ck.Name] = ck.Value
	if b.clock != nil && ck.MaxAge > 0 {
		if b.expires == nil {
			b.expires = map[string]time.Time{}
		}
		b.expires[ck.Name] = b.clock().Add(time.Duration(ck.MaxAge) * time.Second)
	}
}

func newGuacBrowser(t *testing.T, h *harness) *guacBrowser {
	return &guacBrowser{t: t, h: h, cookies: map[string]string{}}
}

func (b *guacBrowser) do(method, path string, body io.Reader, hdr ...string) (int, http.Header, string) {
	b.t.Helper()
	req, _ := http.NewRequest(method, b.h.srv.URL+path, body)
	req.Host = guacHostName
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	for k, v := range b.live() {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	for _, ck := range res.Cookies() {
		b.keep(ck)
	}
	return res.StatusCode, res.Header, string(out)
}

func (b *guacBrowser) get(path string, hdr ...string) (int, http.Header, string) {
	b.t.Helper()
	return b.do("GET", path, nil, hdr...)
}

// consoleGet is a request on the console as h, no redirects followed.
func consoleGet(t *testing.T, h *harness, path string) (int, http.Header) {
	t.Helper()
	req, _ := http.NewRequest("GET", h.srv.URL+path, nil)
	c := *h.client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode, res.Header
}

// onGuacHost is where a console redirect sends the browser, as a path on the
// Guacamole host.
func onGuacHost(t *testing.T, loc string) string {
	t.Helper()
	u, err := url.Parse(loc)
	if err != nil || u.Host != guacHostName {
		t.Fatalf("not sent to the Guacamole host: %q", loc)
	}
	return u.RequestURI()
}

// toConsoleHop follows the Guacamole host's redirect to the console and
// returns the console's path for it.
func toConsoleHop(t *testing.T, loc string) string {
	t.Helper()
	u, err := url.Parse(loc)
	if err != nil || u.Path != guac.ConsolePath || u.Query().Get("c") == "" {
		t.Fatalf("not sent to the console's handoff: %q", loc)
	}
	return u.RequestURI()
}

// guacHandoff opens path (a console URL of Guacamole's, as Connect returns)
// as h in browser b, all the way to the page on the Guacamole host, and
// returns the hops: the token URL on the Guacamole host and where it leads.
func guacHandoff(t *testing.T, h *harness, b *guacBrowser, path string) (tokenPath, next string) {
	t.Helper()
	st, hdr := consoleGet(t, h, path)
	if st != http.StatusFound {
		t.Fatalf("console %s: %d", path, st)
	}
	onHost := onGuacHost(t, hdr.Get("Location"))
	if !strings.Contains(onHost, guac.TagParam+"=") {
		t.Fatalf("console redirect carries no session tag: %q", onHost)
	}
	st, hdr, _ = b.get(onHost, "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document")
	if st != http.StatusSeeOther {
		t.Fatalf("guac host without sign-in: %d", st)
	}
	st, hdr = consoleGet(t, h, toConsoleHop(t, hdr.Get("Location")))
	if st != http.StatusSeeOther {
		t.Fatalf("console hop: %d", st)
	}
	tokenPath = onGuacHost(t, hdr.Get("Location"))
	if !strings.HasPrefix(tokenPath, guac.HandoffPath+"?token=") {
		t.Fatalf("console hop led to %q", tokenPath)
	}
	st, hdr, _ = b.get(tokenPath, "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document")
	if st != http.StatusSeeOther || b.cookies["rh_guac"] == "" {
		t.Fatalf("redeem: %d %v", st, b.cookies)
	}
	return tokenPath, hdr.Get("Location")
}

func startGuacHost(t *testing.T) (*harness, *fakeGuac) {
	fg := newFakeGuac(t)
	return startWith(t, map[string]string{"RH_GUAC_URL": fg.srv.URL + "/guacamole", "RH_GUAC_HOST": guacHostName}), fg
}

const guacAPI = "/guacamole/api/session/data/json/self/effectivePermissions"

// RH_GUAC_HOST: Guacamole is served on its own host only, after a one-time
// handoff from the console; the console serves none of it.
func TestGuacamoleOnItsOwnHost(t *testing.T) {
	h, fg := startGuacHost(t)
	blob := sealFor(t, h, "dev@localhost")
	link := guac.ConnectURL("/guacamole", "x", blob)
	link = link[:strings.Index(link, "#")] // the browser keeps the fragment; the server never sees it

	// The console: page loads go to the Guacamole host, everything else is
	// gone (404), and its strict CSP covers the path now.
	if st, hdr := consoleGet(t, h, link); st != http.StatusFound || !strings.Contains(hdr.Get("Location"), "data="+url.QueryEscape(blob)) ||
		!strings.Contains(hdr.Get("Content-Security-Policy"), "script-src 'self';") {
		t.Fatalf("console page load: %d %v", st, hdr)
	}
	if c, _ := guacDo(t, h, "POST", "/guacamole/api/tokens", url.Values{"data": {blob}}); c != http.StatusNotFound {
		t.Fatalf("console still proxies Guacamole's API: %d", c)
	}
	if c, _ := guacDo(t, h, "GET", "/guacamole/websocket-tunnel?token=x", nil); c != http.StatusNotFound {
		t.Fatalf("console still proxies the tunnel: %d", c)
	}
	if fg.seen() != "" || fg.count() != 0 {
		t.Fatal("Guacamole reached through the console")
	}

	before := auditCountOutcome(h, "session.guacamole_handoff", "success")
	b := newGuacBrowser(t, h)
	_, next := guacHandoff(t, h, b, link)
	if next != "/guacamole/?data="+url.QueryEscape(blob) {
		t.Fatalf("handoff leads to %q", next)
	}
	if n := auditCountOutcome(h, "session.guacamole_handoff", "success"); n != before+1 {
		t.Fatalf("handoff audited %d times", n-before)
	}
	// Signed in there: the page, the blob login and the token work as on the
	// console before; frames only by Guacamole itself.
	if st, hdr, _ := b.get(next); st != 200 || !strings.Contains(hdr.Get("Content-Security-Policy"), "frame-ancestors 'self'") ||
		hdr.Get("Cross-Origin-Resource-Policy") != "same-origin" {
		t.Fatalf("page on the Guacamole host: %d %v", st, hdr)
	}
	st, _, body := b.do("POST", "/guacamole/api/tokens", strings.NewReader(url.Values{"data": {blob}}.Encode()),
		"Content-Type", "application/x-www-form-urlencoded", "Origin", "http://"+guacHostName)
	if st != 200 || !strings.Contains(body, "GUACTOKEN1") {
		t.Fatalf("blob login on the Guacamole host: %d %s", st, body)
	}
	if st, _, _ := b.get(guacAPI, "Guacamole-Token", "GUACTOKEN1"); st != 200 {
		t.Fatalf("token on the Guacamole host: %d", st)
	}
	// Another page posting with the sign-in cookie (a sibling site) is refused.
	if st, _, _ := b.do("POST", "/guacamole/api/tokens", strings.NewReader("data=x"),
		"Content-Type", "application/x-www-form-urlencoded", "Origin", "https://evil.example"); st != http.StatusForbidden {
		t.Fatalf("cross-origin post: %d", st)
	}
	// A later Connect from the same console session goes straight through.
	st, hdr := consoleGet(t, h, "/guacamole/")
	if st != http.StatusFound {
		t.Fatalf("second page load: %d", st)
	}
	if st, _, _ := b.get(onGuacHost(t, hdr.Get("Location"))); st != 200 {
		t.Fatalf("signed-in page load: %d", st)
	}
}

// The handoff token is good once, briefly, only in the browser that started
// it and only for the console session that sent it.
func TestGuacamoleHandoffDeniedPaths(t *testing.T) {
	h, _ := startGuacHost(t)
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator"}, 201, &u)
	op := h.as(u.Data.ID)
	nav := []string{"Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"}

	// Single use: replayed in the same browser (hop cookie put back) or another.
	b := newGuacBrowser(t, h)
	st, hdr := consoleGet(t, h, "/guacamole/")
	_, hdr, _ = b.get(onGuacHost(t, hdr.Get("Location")), nav...)
	hop := map[string]string{}
	for k, v := range b.cookies {
		hop[k] = v
	}
	_, hdr = consoleGet(t, h, toConsoleHop(t, hdr.Get("Location")))
	tokenPath := onGuacHost(t, hdr.Get("Location"))
	if st, _, _ = b.get(tokenPath, nav...); st != http.StatusSeeOther {
		t.Fatalf("first redemption: %d", st)
	}
	for k, v := range hop {
		b.cookies[k] = v
	}
	delete(b.cookies, "rh_guac")
	if st, _, _ = b.get(tokenPath, nav...); st != http.StatusForbidden || b.cookies["rh_guac"] != "" {
		t.Fatalf("replayed token: %d", st)
	}

	// Wrong browser: a token sent to someone else signs nobody in (login CSRF).
	b = newGuacBrowser(t, h)
	_, hdr = consoleGet(t, h, "/guacamole/")
	_, hdr, _ = b.get(onGuacHost(t, hdr.Get("Location")), nav...)
	_, hdr = consoleGet(t, h, toConsoleHop(t, hdr.Get("Location")))
	thief := newGuacBrowser(t, h)
	if st, _, _ = thief.get(onGuacHost(t, hdr.Get("Location")), nav...); st != http.StatusForbidden || thief.cookies["rh_guac"] != "" {
		t.Fatalf("token in another browser: %d", st)
	}

	// Wrong session: a handoff the console sent for h, confirmed by op's
	// console session, is refused there.
	b = newGuacBrowser(t, h)
	_, hdr = consoleGet(t, h, "/guacamole/")
	_, hdr, _ = b.get(onGuacHost(t, hdr.Get("Location")), nav...)
	if st, _ = consoleGet(t, op, toConsoleHop(t, hdr.Get("Location"))); st != http.StatusForbidden {
		t.Fatalf("another console session confirmed the handoff: %d", st)
	}

	// Expired: the token after its 60 s.
	b = newGuacBrowser(t, h)
	_, hdr = consoleGet(t, h, "/guacamole/")
	_, hdr, _ = b.get(onGuacHost(t, hdr.Get("Location")), nav...)
	_, hdr = consoleGet(t, h, toConsoleHop(t, hdr.Get("Location")))
	gh := h.app.API.GuacHost
	gh.Now = func() time.Time { return time.Now().Add(guac.HandoffTTL + time.Second) }
	st, _, _ = b.get(onGuacHost(t, hdr.Get("Location")), nav...)
	gh.Now = nil
	if st != http.StatusForbidden || b.cookies["rh_guac"] != "" {
		t.Fatalf("expired token: %d", st)
	}

	// Revoked before redemption: the console session signed out in between.
	ob := newGuacBrowser(t, h)
	_, hdr = consoleGet(t, op, "/guacamole/")
	_, hdr, _ = ob.get(onGuacHost(t, hdr.Get("Location")), nav...)
	_, hdr = consoleGet(t, op, toConsoleHop(t, hdr.Get("Location")))
	tokenPath = onGuacHost(t, hdr.Get("Location"))
	signOut(t, op)
	if st, _, _ = ob.get(tokenPath, nav...); st != http.StatusForbidden || ob.cookies["rh_guac"] != "" {
		t.Fatalf("token of a signed-out session: %d", st)
	}
	// A refused arrival spends the token too: first as another page's image,
	// then as a navigation in the right browser, it signs nobody in.
	b = newGuacBrowser(t, h)
	_, hdr = consoleGet(t, h, "/guacamole/")
	_, hdr, _ = b.get(onGuacHost(t, hdr.Get("Location")), nav...)
	_, hdr = consoleGet(t, h, toConsoleHop(t, hdr.Get("Location")))
	tokenPath = onGuacHost(t, hdr.Get("Location"))
	hop = map[string]string{}
	for k, v := range b.cookies {
		hop[k] = v
	}
	if st, _, _ = b.get(tokenPath, "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "image"); st != http.StatusForbidden {
		t.Fatalf("token as an image: %d", st)
	}
	for k, v := range hop {
		b.cookies[k] = v
	}
	if st, _, _ = b.get(tokenPath, nav...); st != http.StatusForbidden || b.cookies["rh_guac"] != "" {
		t.Fatalf("token after a refused arrival: %d", st)
	}
	// Not a top-level navigation (an image or script on another page).
	if st, _, _ = newGuacBrowser(t, h).get(guac.HandoffPath+"?token=x", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "image"); st != http.StatusForbidden {
		t.Fatalf("subresource redemption: %d", st)
	}
	if n := auditCountOutcome(h, "session.guacamole_handoff", "denied"); n < 6 {
		t.Fatalf("refused handoffs audited %d times", n)
	}
}

func signOut(t *testing.T, h *harness) {
	t.Helper()
	h.do("POST", "/auth/logout", nil, http.StatusNoContent, nil)
}

// The Guacamole host never takes the console's cookie, serves nothing but
// Guacamole, and loses access the moment the console session ends.
func TestGuacamoleHostIsolation(t *testing.T) {
	h, fg := startGuacHost(t)
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator"}, 201, &u)
	op := h.as(u.Data.ID)

	// The console's cookie, presented on the Guacamole host, is no sign-in.
	srvURL, _ := url.Parse(h.srv.URL)
	consoleCookies := newGuacBrowser(t, h)
	for _, c := range h.client.Jar.Cookies(srvURL) {
		consoleCookies.cookies[c.Name] = c.Value
	}
	if len(consoleCookies.cookies) == 0 {
		t.Fatal("no console cookie to try")
	}
	if st, _, _ := consoleCookies.get(guacAPI, "Guacamole-Token", "x"); st != http.StatusUnauthorized {
		t.Fatalf("console cookie on the Guacamole host's API: %d", st)
	}
	if st, hdr, _ := consoleCookies.get("/guacamole/"); st != http.StatusSeeOther || !strings.Contains(hdr.Get("Location"), guac.ConsolePath) {
		t.Fatalf("console cookie on a Guacamole page: %d %v", st, hdr)
	}
	if fg.seen() != "" {
		t.Fatal("a request reached Guacamole on the console's cookie")
	}

	// Nothing but Guacamole (and the handoff) on that host.
	for _, p := range []string{"/", "/api/v1/me", "/auth/login", "/auth/guacamole?c=x", "/healthz", "/e/abcdef", "/ui/app.js", "/docs/devices", "/guacamolex"} {
		st, hdr, _ := consoleCookies.get(p)
		if st != http.StatusNotFound || hdr.Get("X-Frame-Options") != "DENY" || !strings.Contains(hdr.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Errorf("%s on the Guacamole host: %d %v", p, st, hdr)
		}
	}

	// Revocation: Sign out on the console ends the sign-in there at once.
	b := newGuacBrowser(t, h)
	_, next := guacHandoff(t, op, b, "/guacamole/")
	if st, _, _ := b.get(next); st != 200 {
		t.Fatalf("signed in: %d", st)
	}
	if st, _, _ := b.get(guacAPI, "Guacamole-Token", "x"); st == http.StatusUnauthorized {
		t.Fatal("API refused while signed in")
	}
	signOut(t, op)
	if st, _, _ := b.get(guacAPI, "Guacamole-Token", "x"); st != http.StatusUnauthorized {
		t.Fatalf("API after console sign-out: %d", st)
	}
	if st, hdr, _ := b.get("/guacamole/"); st != http.StatusSeeOther || !strings.Contains(hdr.Get("Location"), guac.ConsolePath) {
		t.Fatalf("page after console sign-out: %d", st)
	}

	// Ending the user's access (an IdP role-mapping change calls this) also
	// revokes the sign-in itself, not only through the generation.
	who := h.asGen(u.Data.ID, 1)
	b = newGuacBrowser(t, h)
	guacHandoff(t, who, b, "/guacamole/")
	h.app.API.EndUserAccess(t.Context(), u.Data.ID, "role_mapping")
	if b.cookies["rh_guac"] == "" {
		t.Fatal("no sign-in cookie")
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: "rh_guac", Value: b.cookies["rh_guac"]})
	if h.app.API.GuacHost.Grant(req) != nil {
		t.Fatal("EndUserAccess left the Guacamole host sign-in")
	}

	// An admin changing the user's access (a role change, then disabling)
	// does the same: checked on the request, nothing has to be revoked here.
	for i, change := range []map[string]any{{"role": "viewer"}, {"disabled": true}} {
		who := h.asGen(u.Data.ID, 1+i) // each change bumped the generation
		b = newGuacBrowser(t, h)
		guacHandoff(t, who, b, "/guacamole/")
		if st, _, _ := b.get(guacAPI, "Guacamole-Token", "x"); st == http.StatusUnauthorized {
			t.Fatal("API refused while signed in")
		}
		var cur struct{ Data struct{ ETag string } }
		h.do("GET", "/api/v1/users/"+u.Data.ID, nil, 200, &cur)
		h.do("PATCH", "/api/v1/users/"+u.Data.ID, change, 200, nil, "If-Match", cur.Data.ETag)
		if st, _, _ := b.get(guacAPI, "Guacamole-Token", "x"); st != http.StatusUnauthorized {
			t.Fatalf("API after %v: %d", change, st)
		}
	}
}

// Without RH_GUAC_HOST nothing changes: Guacamole stays on the console's
// host and no other host name is answered for it.
func TestGuacamoleWithoutOwnHostIsUnchanged(t *testing.T) {
	fg := newFakeGuac(t)
	h := startWith(t, map[string]string{"RH_GUAC_URL": fg.srv.URL + "/guacamole"})
	if h.app.API.GuacHost != nil {
		t.Fatal("a Guacamole host without RH_GUAC_HOST")
	}
	if c, tok := redeem(t, h, sealFor(t, h, "dev@localhost")); c != 200 || tok == "" {
		t.Fatalf("console proxy: %d", c)
	}
	if st, hdr := consoleGet(t, h, "/guacamole/"); st != 200 || !strings.Contains(hdr.Get("Content-Security-Policy"), "frame-ancestors 'self'") {
		t.Fatalf("console page: %d %v", st, hdr)
	}
	// Any Host header is the console, as before (the console cookie is not
	// sent to another name by a browser in any case).
	if st, _, _ := newGuacBrowser(t, h).get(guac.HandoffPath + "?token=x"); st == http.StatusSeeOther || st == http.StatusForbidden {
		t.Fatalf("handoff answered without RH_GUAC_HOST: %d", st)
	}
	if st, _ := consoleGet(t, h, guac.ConsolePath+"?c=x"); st != http.StatusNotFound {
		t.Fatalf("console hop without RH_GUAC_HOST: %d", st)
	}
}

// plantSignIn is a sign-in on the Guacamole host for o, as a handoff makes
// it (used for proxy sign-ins, which the dev harness cannot hand off).
func plantSignIn(t *testing.T, h *harness, o guac.Owner) *guacBrowser {
	t.Helper()
	rec := httptest.NewRecorder()
	if h.app.API.GuacHost.SignIn(rec, httptest.NewRequest("GET", "/", nil), o) == nil {
		t.Fatal("no sign-in")
	}
	b := newGuacBrowser(t, h)
	for _, c := range rec.Result().Cookies() {
		b.cookies[c.Name] = c.Value
	}
	return b
}

// plantSignInInto is plantSignIn in browser b, which sends the cookies it
// still keeps (a handoff that replaces its sign-in, if any).
func plantSignInInto(t *testing.T, b *guacBrowser, o guac.Owner) *http.Cookie {
	t.Helper()
	req := httptest.NewRequest("GET", "/", nil)
	for k, v := range b.live() {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	rec := httptest.NewRecorder()
	if b.h.app.API.GuacHost.SignIn(rec, req, o) == nil {
		t.Fatal("no sign-in")
	}
	var signIn *http.Cookie
	for _, c := range rec.Result().Cookies() {
		b.keep(c)
		if c.Name == b.h.app.API.GuacHost.CookieName() {
			signIn = c
		}
	}
	return signIn
}

func setSessionLimits(t *testing.T, h *harness, idleMinutes, absoluteHours int) {
	t.Helper()
	if err := h.app.Store.Update(func(st *model.State) error {
		st.Settings.SessionIdleMinutes, st.Settings.SessionAbsoluteHours = idleMinutes, absoluteHours
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// guacLogin redeems a fresh connect blob through b and returns the token.
func guacLogin(t *testing.T, h *harness, b *guacBrowser) string {
	t.Helper()
	st, _, body := b.do("POST", "/guacamole/api/tokens", strings.NewReader(url.Values{"data": {sealFor(t, h, "dev@localhost")}}.Encode()),
		"Content-Type", "application/x-www-form-urlencoded", "Origin", "http://"+guacHostName)
	var v struct {
		AuthToken string `json:"authToken"`
	}
	json.Unmarshal([]byte(body), &v) //nolint:errcheck
	if st != 200 || v.AuthToken == "" {
		t.Fatalf("Guacamole login on the host: %d %s", st, body)
	}
	return v.AuthToken
}

// expiredReasons lists the reasons of session.guacamole_expired records.
func expiredReasons(h *harness) []string {
	var aud struct {
		Data []struct {
			Event string
			Attrs map[string]any
		}
	}
	h.do("GET", "/api/v1/audit?page_size=500&event=session.guacamole_expired", nil, 200, &aud)
	var out []string
	for _, e := range aud.Data {
		if e.Event == "session.guacamole_expired" {
			out = append(out, fmt.Sprint(e.Attrs["reason"]))
		}
	}
	return out
}

func (f *fakeGuac) wasRevoked(tok string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.revoked, tok)
}

// Behind a sign-in proxy RemoteHound does not time the console session, so a
// sign-in on the Guacamole host gets Settings' idle and absolute limits from
// its own handoff and requests; a failed re-check ends the Guacamole sessions
// opened through it. Every sign-in there lasts at most MaxHostSignIn, after
// which it is only dropped (its desktops stay) and the next page load hands
// off again.
func TestGuacamoleHostSignInLimits(t *testing.T) {
	h, fg := startGuacHost(t)
	gh := h.app.API.GuacHost
	adminID := myID(h)
	proxyOwner := guac.Owner{UserID: adminID, SID: "proxy:" + adminID + ":0"} // as fromProxy makes it: no issue time
	base := time.Now()
	at := func(d time.Duration) { gh.Now = func() time.Time { return base.Add(d) } }
	t.Cleanup(func() { gh.Now = nil })

	// Idle, at the request.
	setSessionLimits(t, h, 30, 12)
	at(0)
	b := plantSignIn(t, h, proxyOwner)
	tok := guacLogin(t, h, b)
	at(20 * time.Minute)
	if st, _, _ := b.get(guacAPI, "Guacamole-Token", tok); st != 200 {
		t.Fatalf("in use: %d", st)
	}
	at(51 * time.Minute) // 31 min after the last request
	if st, _, _ := b.get(guacAPI, "Guacamole-Token", tok); st != http.StatusUnauthorized {
		t.Fatalf("proxy sign-in past the idle limit: %d", st)
	}
	if !fg.waitRevoked(tok) || !slices.Contains(expiredReasons(h), "idle_timeout") {
		t.Fatalf("idle sign-in's Guacamole session not ended: %v", expiredReasons(h))
	}

	// Absolute, from the handoff, although used all along.
	setSessionLimits(t, h, 1440, 1)
	at(0)
	b = plantSignIn(t, h, proxyOwner)
	tok = guacLogin(t, h, b)
	at(50 * time.Minute)
	if st, _, _ := b.get(guacAPI, "Guacamole-Token", tok); st != 200 {
		t.Fatalf("within the absolute limit: %d", st)
	}
	at(61 * time.Minute)
	if st, _, _ := b.get(guacAPI, "Guacamole-Token", tok); st != http.StatusUnauthorized {
		t.Fatalf("proxy sign-in past the absolute limit: %d", st)
	}
	if !fg.waitRevoked(tok) || !slices.Contains(expiredReasons(h), "absolute_timeout") {
		t.Fatalf("Guacamole session past the absolute limit not ended: %v", expiredReasons(h))
	}

	// The expiry job's sweep does the same for a sign-in nobody uses.
	setSessionLimits(t, h, 30, 12)
	at(0)
	b = plantSignIn(t, h, proxyOwner)
	tok = guacLogin(t, h, b)
	at(31 * time.Minute)
	if err := h.app.API.ExpireGuacSessions(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !fg.waitRevoked(tok) {
		t.Fatal("sweep left an idle sign-in's Guacamole session")
	}
	if st, _, _ := b.get(guacAPI, "Guacamole-Token", tok); st != http.StatusUnauthorized {
		t.Fatalf("swept sign-in: %d", st)
	}

	// The cap, in any mode: a sign-in whose console session still holds is
	// dropped after MaxHostSignIn, its Guacamole session kept, and a page
	// load hands off again.
	setSessionLimits(t, h, 1440, 12)
	at(0)
	b = plantSignIn(t, h, proxyOwner)
	tok = guacLogin(t, h, b)
	before := len(expiredReasons(h))
	at(guac.MaxHostSignIn - time.Minute)
	if st, _, _ := b.get(guacAPI, "Guacamole-Token", tok); st != 200 {
		t.Fatalf("before the cap: %d", st)
	}
	at(guac.MaxHostSignIn + time.Second)
	if st, _, _ := b.get(guacAPI, "Guacamole-Token", tok); st != http.StatusUnauthorized {
		t.Fatalf("past the cap: %d", st)
	}
	if st, hdr, _ := b.get("/guacamole/"); st != http.StatusSeeOther || !strings.Contains(hdr.Get("Location"), guac.ConsolePath) {
		t.Fatalf("page load past the cap: %d %v", st, hdr)
	}
	time.Sleep(100 * time.Millisecond)
	if fg.wasRevoked(tok) || len(expiredReasons(h)) != before {
		t.Fatal("the cap ended a Guacamole session")
	}
}

// openHostTunnel opens a remote desktop (a WebSocket tunnel with tok) through b
// on the Guacamole host; it stays open until the connection is closed.
func openHostTunnel(t *testing.T, b *guacBrowser, tok string) net.Conn {
	t.Helper()
	u, _ := url.Parse(b.h.srv.URL)
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	var ck []string
	for k, v := range b.cookies {
		ck = append(ck, k+"="+v)
	}
	fmt.Fprintf(c, "GET /guacamole/websocket-tunnel?token=%s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nOrigin: http://%s\r\nCookie: %s\r\n\r\n",
		tok, guacHostName, base64.StdEncoding.EncodeToString([]byte("the sample nonce")), guacHostName, strings.Join(ck, "; "))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || !strings.Contains(line, " 101 ") {
		t.Fatalf("tunnel: %q %v", line, err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// Behind a sign-in proxy, the Guacamole sessions opened through a sign-in on
// the Guacamole host stay under the idle and absolute limits in Settings
// after the 1 h cap drops that sign-in (and after it is forgotten): the
// expiry job times them on their binding, from its first handoff.
func TestGuacamoleHostBindingOutlivesTheCap(t *testing.T) {
	h, fg := startGuacHost(t)
	gh := h.app.API.GuacHost
	adminID := myID(h)
	o := guac.Owner{UserID: adminID, SID: "proxy:" + adminID + ":0"}
	base := time.Now()
	at := func(d time.Duration) {
		f := func() time.Time { return base.Add(d) }
		gh.Now, h.app.API.Now = f, f
	}
	t.Cleanup(func() { gh.Now, h.app.API.Now = nil, nil })
	expire := func() {
		t.Helper()
		if err := h.app.API.ExpireGuacSessions(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for i := 0; i < 300 && !ok(); i++ {
			expire()
			time.Sleep(10 * time.Millisecond)
		}
		if !ok() {
			t.Fatal(what)
		}
	}

	// Absolute, with the desktop open throughout.
	setSessionLimits(t, h, 30, 3)
	at(0)
	b := plantSignIn(t, h, o)
	tok := guacLogin(t, h, b)
	tunnel := openHostTunnel(t, b, tok)
	time.Sleep(50 * time.Millisecond)
	at(61 * time.Minute)
	if st, _, _ := b.get(guacAPI, "Guacamole-Token", tok); st != http.StatusUnauthorized {
		t.Fatalf("past the cap: %d", st)
	}
	expire()
	at(2*time.Hour + time.Minute) // the capped sign-in is forgotten now
	expire()
	time.Sleep(50 * time.Millisecond)
	if fg.wasRevoked(tok) {
		t.Fatal("an open desktop within the limits was ended")
	}
	at(3*time.Hour + time.Minute)
	waitFor("open desktop past the absolute limit not ended", func() bool { return fg.wasRevoked(tok) })
	if !slices.Contains(expiredReasons(h), "absolute_timeout") {
		t.Fatalf("reasons %v", expiredReasons(h))
	}
	tunnel.Close()

	// Idle: open past the cap and until the sign-in is forgotten, then
	// closed; unused since, it ends at the idle limit.
	setSessionLimits(t, h, 30, 12)
	at(0)
	b = plantSignIn(t, h, o)
	tok = guacLogin(t, h, b)
	tunnel = openHostTunnel(t, b, tok)
	time.Sleep(50 * time.Millisecond)
	at(61 * time.Minute)
	expire()
	at(2*time.Hour + time.Minute)
	expire()
	time.Sleep(50 * time.Millisecond)
	if fg.wasRevoked(tok) {
		t.Fatal("an open desktop was ended as idle")
	}
	tunnel.Close()
	waitFor("closed desktop past the idle limit not ended", func() bool { return fg.wasRevoked(tok) })
	if !slices.Contains(expiredReasons(h), "idle_timeout") {
		t.Fatalf("reasons %v", expiredReasons(h))
	}
}

// Behind a sign-in proxy the absolute and idle limits run from the first
// handoff of the console session, kept on the server: a browser that drops
// the sign-in cookie (by its Max-Age, or by clearing it) and hands off again
// does not restart them. Once they have run out, a handoff starts afresh.
func TestGuacamoleHostLimitsOutliveTheCookie(t *testing.T) {
	h, fg := startGuacHost(t)
	gh := h.app.API.GuacHost
	adminID := myID(h)
	o := guac.Owner{UserID: adminID, SID: "proxy:" + adminID + ":0"}
	base := time.Now()
	at := func(d time.Duration) {
		f := func() time.Time { return base.Add(d) }
		gh.Now, h.app.API.Now = f, f
	}
	t.Cleanup(func() { gh.Now, h.app.API.Now = nil, nil })
	expire := func() {
		t.Helper()
		if err := h.app.API.ExpireGuacSessions(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	setSessionLimits(t, h, 1440, 3)
	at(0)
	b := newGuacBrowser(t, h)
	b.clock = gh.Clock
	ck := plantSignInInto(t, b, o)
	if ck == nil || time.Duration(ck.MaxAge)*time.Second < 2*guac.MaxHostSignIn {
		t.Fatalf("sign-in cookie lives shorter than the server keeps it: %v", ck)
	}
	first := guacLogin(t, h, b)

	// Past the cap and past the cookie's Max-Age: the browser has no sign-in
	// cookie left, and the server has forgotten the sign-in.
	at(2*time.Hour + time.Minute)
	expire()
	if _, ok := b.live()[gh.CookieName()]; ok {
		t.Fatal("the browser kept the cookie past its Max-Age")
	}
	plantSignInInto(t, b, o)
	tok := guacLogin(t, h, b)
	at(2*time.Hour + 50*time.Minute)
	if st, _, _ := b.get(guacAPI, "Guacamole-Token", tok); st != 200 {
		t.Fatalf("within the absolute limit: %d", st)
	}
	at(3*time.Hour + time.Minute) // 3 h after the first handoff, 1 h after the second
	if st, _, _ := b.get(guacAPI, "Guacamole-Token", tok); st != http.StatusUnauthorized {
		t.Fatalf("the absolute limit restarted with the cookie: %d", st)
	}
	expire() // the first sign-in's desktop, on its own binding
	if !fg.waitRevoked(tok) || !fg.waitRevoked(first) {
		t.Fatal("Guacamole sessions past the absolute limit not ended")
	}

	// Run out, the limits start again with the next handoff (no lock-out).
	plantSignInInto(t, b, o)
	tok = guacLogin(t, h, b)
	if st, _, _ := b.get(guacAPI, "Guacamole-Token", tok); st != 200 {
		t.Fatalf("handoff after the limit ran out: %d", st)
	}
}

// With RH_GUAC_HOST, files moved in a remote session go through the
// Guacamole host's own route, which wraps the same gate: each upload and
// download is audited as session.file_transfer for the signed-in person, a
// stream path in any other spelling is refused before Guacamole, and a
// browser without the sign-in moves nothing.
func TestGuacamoleHostFileTransfersAreAudited(t *testing.T) {
	h, _ := startGuacHost(t)
	admin := myID(h)
	b := newGuacBrowser(t, h)
	guacHandoff(t, h, b, "/guacamole/")
	tok := guacLogin(t, h, b)
	origin := []string{"Origin", "http://" + guacHostName}
	stream := "/guacamole/api/session/tunnels/0f9c1d2e-aaaa-bbbb-cccc-1234567890ab/"
	if st, _, body := b.do("POST", stream+"streams/3/plan%20B.docx?token="+tok, strings.NewReader("first-chunk"), origin...); st != 204 {
		t.Fatalf("upload chunk on the Guacamole host: %d %s", st, body)
	}
	if st, _, _ := b.get(stream+"streams/4/report.pdf?token="+tok, origin...); st != 200 {
		t.Fatalf("download on the Guacamole host: %d", st)
	}
	evs := waitTransfers(h, 2)
	if len(evs) != 2 {
		t.Fatalf("transfer records: %d %+v", len(evs), evs)
	}
	down, up := evs[0], evs[1]
	if up.Attrs["direction"] != "upload" || up.Attrs["file_name"] != "plan B.docx" || up.UserID != admin || up.Outcome != audit.Success {
		t.Fatalf("upload record: %+v", up)
	}
	if down.Attrs["direction"] != "download" || down.Attrs["file_name"] != "report.pdf" || down.UserID != admin {
		t.Fatalf("download record: %+v", down)
	}
	// Near-miss spellings are refused on this host too.
	for _, p := range []string{stream + "streams/%33/f.bin", stream + "%73treams/3/f.bin", stream + "STREAMS/3/f.bin", stream + "streams/3/f.bin;x=1"} {
		if st, _, _ := b.do("POST", p+"?token="+tok, strings.NewReader("x"), origin...); st != 403 {
			t.Errorf("near-miss %s: %d, want 403", p, st)
		}
	}
	// No sign-in on the Guacamole host: nothing reaches Guacamole.
	stranger := newGuacBrowser(t, h)
	if st, _, _ := stranger.do("POST", stream+"streams/5/x.bin?token="+tok, strings.NewReader("x"), origin...); st != http.StatusUnauthorized {
		t.Fatalf("stream without a sign-in: %d", st)
	}
	if n := len(waitTransfers(h, 3)); n != 2 {
		t.Fatalf("refused transfers recorded: %d", n)
	}
}

// An upload open when its Guacamole host sign-in ends (here: past the idle
// limit, at the next request) gets its end record, reason session_ended.
func TestGuacamoleHostUploadClosedWhenTheSignInEnds(t *testing.T) {
	h, fg := startGuacHost(t)
	gh := h.app.API.GuacHost
	adminID := myID(h)
	o := guac.Owner{UserID: adminID, SID: "proxy:" + adminID + ":0"}
	base := time.Now()
	gh.Now = func() time.Time { return base }
	t.Cleanup(func() { gh.Now = nil })
	setSessionLimits(t, h, 30, 12)
	b := plantSignIn(t, h, o)
	tok := guacLogin(t, h, b)
	origin := []string{"Origin", "http://" + guacHostName}
	if st, _, body := b.do("POST", xferStream+"3/big.iso?token="+tok, strings.NewReader(fullChunk), origin...); st != 204 {
		t.Fatalf("upload chunk: %d %s", st, body)
	}
	gh.Now = func() time.Time { return base.Add(31 * time.Minute) }
	if st, _, _ := b.get(guacAPI, "Guacamole-Token", tok); st != http.StatusUnauthorized {
		t.Fatalf("sign-in past the idle limit: %d", st)
	}
	if !fg.waitRevoked(tok) {
		t.Fatal("Guacamole session not ended")
	}
	evs := waitTransfers(h, 2)
	if len(evs) != 2 || evs[0].Attrs["reason"] != "session_ended" || evs[0].Attrs["bytes"] != int64(guac.UploadChunkSize) || evs[0].UserID != adminID {
		t.Fatalf("records: %d %+v", len(evs), evs)
	}
}
