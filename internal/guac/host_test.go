package guac

// @feature:sessions

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/secrets"
)

func testHost(name string) *Host {
	return &Host{Name: name, Seal: secrets.ForTest(), ConsoleURL: func() string { return "https://rh.example.com" }}
}

// browserOf carries the cookies a response set into the next request.
func browserOf(rec *httptest.ResponseRecorder, r *http.Request) {
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge >= 0 {
			r.AddCookie(c)
		}
	}
}

func startHop(t *testing.T, h *Host, tag string) (code string, hop *httptest.ResponseRecorder) {
	t.Helper()
	rec := httptest.NewRecorder()
	code = h.Start(rec, "/guacamole/?data=X", tag, "203.0.113.1")
	if code == "" || len(rec.Result().Cookies()) != 1 {
		t.Fatalf("start: %q %v", code, rec.Result().Cookies())
	}
	c := rec.Result().Cookies()[0]
	if !strings.HasPrefix(c.Name, "__Host-rh_guac_hop_") || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
		t.Fatalf("hop cookie %+v", c)
	}
	return code, rec
}

func redeemReq(tok string, hop *httptest.ResponseRecorder) *http.Request {
	r := httptest.NewRequest("GET", "https://guac.example.net"+HandoffPath+"?"+url.Values{"token": {tok}}.Encode(), nil)
	if hop != nil {
		browserOf(hop, r)
	}
	return r
}

func TestHostHandoffIsSingleUseBoundAndShortLived(t *testing.T) {
	h := testHost("guac.example.net")
	o := Owner{UserID: "usr_a", SID: "sid-a", Gen: 1, IssuedAt: time.Unix(1000, 0)}

	// The whole way: start, confirm, redeem, sign in.
	code, hop := startHop(t, h, Tag(o.SID))
	tok, reason := h.Mint(code, o)
	if reason != "" || tok == "" {
		t.Fatalf("mint: %q", reason)
	}
	if _, r := h.Mint(code, o); r != ReasonBadLink {
		t.Fatalf("a code confirmed twice: %q", r)
	}
	rec := httptest.NewRecorder()
	got, next, reason := h.Redeem(rec, redeemReq(tok, hop))
	if reason != "" || got != o || next != "/guacamole/?data=X" {
		t.Fatalf("redeem: %+v %q %q", got, next, reason)
	}
	// Single use: the same token, even in the right browser, is refused.
	if _, _, r := h.Redeem(httptest.NewRecorder(), redeemReq(tok, hop)); r != ReasonBadLink {
		t.Fatalf("token used twice: %q", r)
	}
	signIn := httptest.NewRecorder()
	req := redeemReq(tok, nil)
	if g := h.SignIn(signIn, req, o); g == nil {
		t.Fatal("no sign-in")
	}
	c := signIn.Result().Cookies()[0]
	if c.Name != "__Host-rh_guac" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Domain != "" {
		t.Fatalf("sign-in cookie %+v", c)
	}
	use := httptest.NewRequest("GET", "https://guac.example.net/guacamole/", nil)
	use.AddCookie(c)
	if g := h.Grant(use); g == nil || g.Owner != o {
		t.Fatal("sign-in not found")
	}
	if h.RevokeUser("usr_a") != 1 || h.Grant(use) != nil {
		t.Fatal("revoked sign-in still live")
	}

	// Another browser (no hop cookie, or another one) cannot redeem it.
	code, _ = startHop(t, h, "")
	_, otherHop := startHop(t, h, "")
	tok, _ = h.Mint(code, o)
	if _, _, r := h.Redeem(httptest.NewRecorder(), redeemReq(tok, nil)); r != ReasonWrongBrowser {
		t.Fatalf("no hop cookie: %q", r)
	}
	code, _ = startHop(t, h, "")
	tok, _ = h.Mint(code, o)
	if _, _, r := h.Redeem(httptest.NewRecorder(), redeemReq(tok, otherHop)); r != ReasonWrongBrowser {
		t.Fatalf("another browser's hop cookie: %q", r)
	}

	// A handoff the console sent for one session is confirmed only by it.
	code, _ = startHop(t, h, Tag("sid-a"))
	if _, r := h.Mint(code, Owner{UserID: "usr_b", SID: "sid-b"}); r != ReasonWrongSession {
		t.Fatalf("confirmed by another console session: %q", r)
	}

	// Expiry: the code, and the token.
	now := time.Now()
	h.Now = func() time.Time { return now }
	code, _ = startHop(t, h, "")
	h.Now = func() time.Time { return now.Add(HandoffTTL + time.Second) }
	if _, r := h.Mint(code, o); r != ReasonLinkExpired {
		t.Fatalf("stale code: %q", r)
	}
	h.Now = func() time.Time { return now }
	code, hop = startHop(t, h, "")
	tok, _ = h.Mint(code, o)
	h.Now = func() time.Time { return now.Add(HandoffTTL + time.Second) }
	if _, _, r := h.Redeem(httptest.NewRecorder(), redeemReq(tok, hop)); r != ReasonLinkExpired {
		t.Fatalf("stale token: %q", r)
	}
	h.Now = nil

	// Audience: a token minted for another Guacamole host does not open here,
	// nor does one from before a restart (a new Host with the same key).
	other := testHost("guac2.example.net")
	code, hop = startHop(t, other, "")
	tok, _ = other.Mint(code, o)
	if _, _, r := h.Redeem(httptest.NewRecorder(), redeemReq(tok, hop)); r != ReasonBadLink {
		t.Fatalf("another host's token: %q", r)
	}
	code, hop = startHop(t, h, "")
	tok, _ = h.Mint(code, o)
	if _, _, r := testHost("guac.example.net").Redeem(httptest.NewRecorder(), redeemReq(tok, hop)); r != ReasonBadLink {
		t.Fatalf("token from before a restart: %q", r)
	}
	for _, bad := range []string{"", "garbage", strings.Repeat("x", 3000)} {
		if _, _, r := h.Redeem(httptest.NewRecorder(), redeemReq(bad, nil)); r != ReasonBadLink {
			t.Fatalf("token %q: %q", bad[:min(len(bad), 10)], r)
		}
	}
}

func TestHostNamesAndTags(t *testing.T) {
	h := testHost("guac.example.net")
	for host, want := range map[string]bool{"guac.example.net": true, "GUAC.example.net.": true, "guac.example.net:443": true,
		"guac.example.net:8443": false, "rh.example.com": false, "x.guac.example.net": false, "": false} {
		if h.Handles(host) != want {
			t.Errorf("Handles(%q) = %v", host, !want)
		}
	}
	if (&Host{}).Handles("guac.example.net") || (*Host)(nil).Handles("x") {
		t.Error("an unset host handles names")
	}
	if p := testHost("guac.test:8443"); !p.Handles("guac.test:8443") || p.Handles("guac.test") {
		t.Error("explicit port")
	}
	if !TagMatches(Tag("sid"), "sid") || TagMatches(Tag("sid"), "other") || TagMatches("", "sid") || strings.Contains(Tag("sid"), "sid") {
		t.Error("tags")
	}
	dev := &Host{Name: "guac.test", Insecure: true}
	if dev.CookieName() != "rh_guac" || dev.URL() != "http://guac.test" || h.URL() != "https://guac.example.net" {
		t.Error("names")
	}
}

func TestHostSignInsAreCappedPerUser(t *testing.T) {
	h := testHost("guac.example.net")
	o := Owner{UserID: "usr_a", SID: "s"}
	var first *http.Cookie
	for i := 0; i < maxHostPerUser+1; i++ {
		rec := httptest.NewRecorder()
		if h.SignIn(rec, httptest.NewRequest("GET", "/", nil), o) == nil {
			t.Fatal("refused")
		}
		if i == 0 {
			first = rec.Result().Cookies()[0]
		}
		time.Sleep(time.Millisecond)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(first)
	if h.Grant(r) != nil {
		t.Fatal("the oldest sign-in outlived the cap")
	}
	if n := h.Sweep(func(*HostGrant) string { return "sessions_ended" }); len(n) != maxHostPerUser {
		t.Fatalf("swept %d", len(n))
	}
	// The cap: a sign-in whose console session holds is dropped after
	// MaxHostSignIn, as max_lifetime.
	now := time.Now()
	h.Now = func() time.Time { return now }
	rec := httptest.NewRecorder()
	g := h.SignIn(rec, httptest.NewRequest("GET", "/", nil), o)
	h.Now = func() time.Time { return now.Add(MaxHostSignIn - time.Minute) }
	if h.Capped(g) || len(h.Sweep(func(*HostGrant) string { return "" })) != 0 {
		t.Fatal("capped early")
	}
	h.Now = func() time.Time { return now.Add(MaxHostSignIn + time.Second) }
	if !h.Capped(g) {
		t.Fatal("not capped")
	}
	// Kept (no longer signing in) so the next handoff inherits its binding,
	// forgotten after another MaxHostSignIn.
	if e := h.Sweep(func(*HostGrant) string { return "" }); len(e) != 0 {
		t.Fatalf("capped sign-in forgotten at once: %+v", e)
	}
	// The replacement in the same browser, same console session, inherits
	// the binding and its start; another console session does not.
	again := httptest.NewRequest("GET", "/", nil)
	again.AddCookie(rec.Result().Cookies()[0])
	rec2 := httptest.NewRecorder()
	g2 := h.SignIn(rec2, again, o)
	if g2.BindID() != g.BindID() || !g2.Start().Equal(g.Start()) || h.Capped(g2) {
		t.Fatalf("replacement: bind %q/%q start %v/%v", g2.BindID(), g.BindID(), g2.Start(), g.Start())
	}
	other := httptest.NewRequest("GET", "/", nil)
	other.AddCookie(rec2.Result().Cookies()[0])
	if g3 := h.SignIn(httptest.NewRecorder(), other, Owner{UserID: "usr_a", SID: "s2"}); g3.BindID() == g.BindID() {
		t.Fatal("another console session inherited the binding")
	}
	h.Now = func() time.Time { return now }
	g = h.SignIn(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), Owner{UserID: "usr_c", SID: "c"})
	h.Now = func() time.Time { return now.Add(2*MaxHostSignIn + time.Second) }
	if e := h.Sweep(func(x *HostGrant) string { return "" }); len(e) == 0 || e[len(e)-1].Reason != ReasonCapped {
		t.Fatalf("cap sweep: %+v", e)
	}
	if MaxHostSignIn > time.Hour {
		t.Fatalf("MaxHostSignIn %v", MaxHostSignIn)
	}
}

// One client cannot fill the handoff table for others: past
// maxHopsPerClient its own oldest is dropped, and a full table drops its
// oldest instead of refusing.
func TestHostHandoffTableIsFairAndNeverRefuses(t *testing.T) {
	h := testHost("guac.example.net")
	o := Owner{UserID: "usr_a", SID: "s"}
	now := time.Now()
	var codes []string
	for i := 0; i < maxHopsPerClient+1; i++ {
		h.Now = func() time.Time { return now.Add(time.Duration(i) * time.Millisecond) }
		code := h.Start(httptest.NewRecorder(), "/guacamole/", "", "203.0.113.7")
		if code == "" {
			t.Fatal("refused")
		}
		codes = append(codes, code)
	}
	if _, r := h.Mint(codes[0], o); r != ReasonBadLink {
		t.Fatalf("the client's oldest handoff was kept: %q", r)
	}
	for _, c := range codes[1:] {
		if _, r := h.Mint(c, o); r != "" {
			t.Fatalf("a newer handoff was dropped: %q", r)
		}
	}
	// Full of other clients' handoffs: a new one is still taken.
	h.Now = func() time.Time { return now }
	first := h.Start(httptest.NewRecorder(), "/guacamole/", "", "client-0")
	for i := 1; i < maxHops; i++ {
		h.Start(httptest.NewRecorder(), "/guacamole/", "", "client-"+strconv.Itoa(i))
	}
	h.Now = func() time.Time { return now.Add(time.Second) }
	code := h.Start(httptest.NewRecorder(), "/guacamole/", "", "late")
	if code == "" || len(h.hops) != maxHops {
		t.Fatalf("full table: %q, %d waiting", code, len(h.hops))
	}
	if _, r := h.Mint(code, o); r != "" {
		t.Fatalf("the new handoff: %q", r)
	}
	if _, r := h.Mint(first, o); r != ReasonBadLink && r != "" {
		t.Fatalf("first: %q", r)
	}
}

// Many arrivals at once with the same code or token: exactly one wins
// (run with -race).
func TestHostHandoffConcurrentUseIsSingle(t *testing.T) {
	h := testHost("guac.example.net")
	o := Owner{UserID: "usr_a", SID: "sid-a"}
	const n = 32
	for round := 0; round < 5; round++ {
		code, hop := startHop(t, h, "")
		var wg sync.WaitGroup
		var minted atomic.Int32
		toks := make(chan string, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if tok, r := h.Mint(code, o); r == "" {
					minted.Add(1)
					toks <- tok
				}
			}()
		}
		wg.Wait()
		close(toks)
		if minted.Load() != 1 {
			t.Fatalf("one code minted %d tokens", minted.Load())
		}
		tok := <-toks
		var won atomic.Int32
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, _, r := h.Redeem(httptest.NewRecorder(), redeemReq(tok, hop)); r == "" {
					won.Add(1)
				}
			}()
		}
		wg.Wait()
		if won.Load() != 1 {
			t.Fatalf("one token signed in %d times", won.Load())
		}
	}
}

// The start of a console session's sign-ins is kept on the server: a browser
// with no cookie left gets the lineage's start, until LineHeld says it ran
// out; other sessions, generations and users start their own, and the cookie
// lives as long as the server keeps the sign-in.
func TestHostLineageKeepsTheStart(t *testing.T) {
	h := testHost("guac.example.net")
	now := time.Now()
	h.Now = func() time.Time { return now }
	held := true
	h.LineHeld = func(Owner, time.Time, time.Time, bool) bool { return held }
	o := Owner{UserID: "usr_a", SID: "proxy:usr_a:0"}
	rec := httptest.NewRecorder()
	g := h.SignIn(rec, httptest.NewRequest("GET", "/", nil), o)
	if ck := rec.Result().Cookies()[0]; time.Duration(ck.MaxAge)*time.Second != signInKept {
		t.Fatalf("cookie Max-Age %d", ck.MaxAge)
	}
	h.Now = func() time.Time { return now.Add(3 * time.Hour) }
	h.Sweep(func(*HostGrant) string { return "" }) // forgets g; the lineage is held
	fresh := func(o Owner) *HostGrant {
		return h.SignIn(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), o)
	}
	if g2 := fresh(o); !g2.Start().Equal(g.Start()) || g2.BindID() == g.BindID() {
		t.Fatalf("a browser without its cookie: start %v, want %v", g2.Start(), g.Start())
	}
	for _, other := range []Owner{{UserID: "usr_a", SID: "proxy:usr_a:1", Gen: 1}, {UserID: "usr_b", SID: "proxy:usr_b:0"}} {
		if x := fresh(other); x.Start().Equal(g.Start()) {
			t.Fatalf("%+v inherited the start", other)
		}
	}
	held = false
	if g3 := fresh(o); g3.Start().Equal(g.Start()) {
		t.Fatal("a lineage past the limits kept its start")
	}
	held = true
	h.RevokeUser("usr_a")
	if g4 := fresh(o); !g4.Start().Equal(h.Clock()) {
		t.Fatal("RevokeUser kept the lineage")
	}
	// Lineages still used by a sign-in stay; unused ones past the limits are
	// swept.
	held = false
	h.Sweep(func(*HostGrant) string { return "" })
	if len(h.lines) == 0 {
		t.Fatal("swept lineages still in use")
	}
	h.Sweep(func(*HostGrant) string { return "sessions_ended" })
	if len(h.lines) != 0 {
		t.Fatalf("%d lineages left", len(h.lines))
	}
}
