package guac

// @feature:sessions

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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
	code = h.Start(rec, "/guacamole/?data=X", tag)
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
	if e := h.Sweep(func(*HostGrant) string { return "" }); len(e) != 1 || e[0].Reason != ReasonCapped {
		t.Fatalf("cap sweep: %+v", e)
	}
	if MaxHostSignIn > time.Hour {
		t.Fatalf("MaxHostSignIn %v", MaxHostSignIn)
	}
}
