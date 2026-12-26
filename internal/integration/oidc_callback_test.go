package integration

// @kind:integration
// @feature:users

// End-to-end tests of the OIDC sign-in callback (THREAT_MODEL S2c): a real
// RemoteHound handler on https, two fake identity providers (discovery, JWKS,
// authorize, token; RS256 and ES256), and a browser that follows the
// redirects. The fake IdPs honor what RemoteHound sends: the nonce goes into
// the ID token, the PKCE verifier must match the S256 challenge, and a code is
// single-use and bound to its client and redirect URI.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/app"
	"github.com/jchirayath/remotehound/internal/auth"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/config"
	"github.com/jchirayath/remotehound/internal/core/httpx"
	"github.com/jchirayath/remotehound/internal/model"
)

// idpUser is who the fake IdP says signed in.
type idpUser struct {
	Sub, Email, Name string
	Verified         bool
	Groups           []string
}

type idpGrant struct {
	user                                 idpUser
	nonce, challenge, redirect, clientID string
	used                                 bool
}

// fakeIdP is a minimal OpenID provider on TLS.
type fakeIdP struct {
	t        *testing.T
	srv      *httptest.Server
	iss      string
	kid      string
	clientID string
	secret   string
	rsaKey   *rsa.PrivateKey   // RS256 when set
	ecKey    *ecdsa.PrivateKey // ES256 otherwise

	mu     sync.Mutex
	user   idpUser
	codes  map[string]*idpGrant
	n      int
	tamper func(cl map[string]any)  // changes the ID token's claims before signing
	relay  func(g *idpGrant) string // serves this ID token instead (a mix-up)
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newFakeIdP(t *testing.T, name, alg string) *fakeIdP {
	t.Helper()
	f := &fakeIdP{t: t, kid: "kid-" + name, clientID: "client-" + name, secret: "secret-" + name, codes: map[string]*idpGrant{}}
	if alg == "RS256" {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		f.rsaKey = k
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f.ecKey = k
	}
	mux := http.NewServeMux()
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	f.iss = f.srv.URL
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": f.iss, "authorization_endpoint": f.iss + "/authorize", //nolint:errcheck
			"token_endpoint": f.iss + "/token", "jwks_uri": f.iss + "/jwks"})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		var k map[string]string
		if f.rsaKey != nil {
			k = map[string]string{"kty": "RSA", "kid": f.kid, "use": "sig", "n": b64url(f.rsaKey.N.Bytes()), "e": b64url(big.NewInt(int64(f.rsaKey.E)).Bytes())}
		} else {
			k = map[string]string{"kty": "EC", "kid": f.kid, "use": "sig", "crv": "P-256",
				"x": b64url(f.ecKey.X.FillBytes(make([]byte, 32))), "y": b64url(f.ecKey.Y.FillBytes(make([]byte, 32)))}
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{k}}) //nolint:errcheck
	})
	mux.HandleFunc("GET /authorize", f.authorize)
	mux.HandleFunc("POST /token", f.token)
	return f
}

func (f *fakeIdP) setUser(u idpUser) { f.mu.Lock(); f.user = u; f.mu.Unlock() }

// authorize checks the request RemoteHound built and "signs the user in":
// it redirects back with a fresh code bound to this request.
func (f *fakeIdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != f.clientID || q.Get("code_challenge_method") != "S256" ||
		q.Get("code_challenge") == "" || q.Get("state") == "" || q.Get("nonce") == "" || q.Get("redirect_uri") == "" ||
		!strings.Contains(" "+q.Get("scope")+" ", " openid ") {
		http.Error(w, "bad authorization request", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.n++
	code := f.kid + "-code-" + strconv.Itoa(f.n)
	f.codes[code] = &idpGrant{user: f.user, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), clientID: q.Get("client_id")}
	f.mu.Unlock()
	back := url.Values{"code": {code}, "state": {q.Get("state")}}
	http.Redirect(w, r, q.Get("redirect_uri")+"?"+back.Encode(), http.StatusFound)
}

// token is the code exchange: client auth, single-use code, redirect URI and
// PKCE S256 are all checked as a real IdP would.
func (f *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	p := r.PostForm
	f.mu.Lock()
	g, ok := f.codes[p.Get("code")]
	valid := ok && !g.used && p.Get("grant_type") == "authorization_code" && p.Get("client_id") == f.clientID &&
		p.Get("client_secret") == f.secret && p.Get("redirect_uri") == g.redirect
	if valid {
		sum := sha256.Sum256([]byte(p.Get("code_verifier")))
		valid = b64url(sum[:]) == g.challenge
	}
	if ok {
		g.used = true // a code is burned by any attempt
	}
	relay := f.relay
	f.mu.Unlock()
	if !valid {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error":"invalid_grant"}`) //nolint:errcheck
		return
	}
	var tok string
	if relay != nil {
		tok = relay(g)
	} else {
		tok = f.mint(g)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"access_token": "at", "token_type": "Bearer", "id_token": tok}) //nolint:errcheck
}

// mint signs an ID token for g with this IdP's issuer, audience and key.
func (f *fakeIdP) mint(g *idpGrant) string {
	now := time.Now()
	cl := map[string]any{"iss": f.iss, "aud": f.clientID, "sub": g.user.Sub, "email": g.user.Email, "email_verified": g.user.Verified,
		"name": g.user.Name, "nonce": g.nonce, "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "groups": g.user.Groups}
	f.mu.Lock()
	tamper := f.tamper
	f.mu.Unlock()
	if tamper != nil {
		tamper(cl)
	}
	alg := "ES256"
	if f.rsaKey != nil {
		alg = "RS256"
	}
	h, _ := json.Marshal(map[string]string{"alg": alg, "kid": f.kid, "typ": "JWT"})
	b, _ := json.Marshal(cl)
	in := b64url(h) + "." + b64url(b)
	d := sha256.Sum256([]byte(in))
	var sig []byte
	if f.rsaKey != nil {
		s, err := rsa.SignPKCS1v15(rand.Reader, f.rsaKey, 5 /* crypto.SHA256 */, d[:])
		if err != nil {
			f.t.Error(err)
		}
		sig = s
	} else {
		r, s, err := ecdsa.Sign(rand.Reader, f.ecKey, d[:])
		if err != nil {
			f.t.Error(err)
		}
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}
	return in + "." + b64url(sig)
}

// oidcEnv is RemoteHound in oauth mode on https with the fake IdPs as its
// "oidc" (RS256) and "google" (ES256) providers.
type oidcEnv struct {
	t      *testing.T
	app    *app.App
	srv    *httptest.Server
	a, b   *fakeIdP
	offset atomic.Int64 // added to the sign-in flow clock (expired-flow test)
}

func startOIDC(t *testing.T) *oidcEnv {
	t.Helper()
	dir := t.TempDir()
	env := map[string]string{
		"RH_ENV": "development", "RH_AUTH_MODE": "oauth", "RH_AUTH_PROVIDERS": "oidc,google",
		"RH_AUTH_OIDC_CLIENT_ID": "placeholder", "RH_AUTH_OIDC_CLIENT_SECRET": "placeholder", "RH_AUTH_OIDC_ISSUER": "https://idp.invalid",
		"RH_AUTH_GOOGLE_CLIENT_ID": "placeholder", "RH_AUTH_GOOGLE_CLIENT_SECRET": "placeholder",
		"RH_BOOTSTRAP_ADMIN": "ada@example.com",
		"RH_HTTP_ADDR":       "127.0.0.1:0", "RH_SSH_ADDR": "127.0.0.1:0", "RH_METRICS_ADDR": "127.0.0.1:0",
		"RH_PUBLIC_URL": "https://127.0.0.1", "RH_DATA_DIR": dir, "RH_RECORDINGS_DIR": filepath.Join(dir, "rec"),
		"RH_TUNNEL_BIND": "127.0.0.1", "RH_TUNNEL_ADVERTISE_HOST": "127.0.0.1",
		"RH_GUAC_URL": "http://127.0.0.1:1/guacamole", "RH_GUACD_ADDR": "127.0.0.1:1", "RH_LOG_LEVEL": "WARN",
	}
	cfg, err := config.Load(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if err != nil {
		t.Fatal(err)
	}
	a, err := app.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Audit.Close() })
	e := &oidcEnv{t: t, app: a, a: newFakeIdP(t, "a", "RS256"), b: newFakeIdP(t, "b", "ES256")}
	if !a.API.Auth.Sessions.Secure {
		t.Fatal("an https public URL must make the cookies Secure")
	}
	a.API.Auth.Sessions.Now = func() time.Time { return time.Now().Add(time.Duration(e.offset.Load())) }
	// Many sign-ins from one address: raise the per-address sign-in limit.
	// Routes reads the limits from Settings when it builds the handler.
	if err := a.Store.Update(func(st *model.State) error { st.Settings.RateLimitLoginPerMinute = 1000; return nil }); err != nil {
		t.Fatal(err)
	}
	e.srv = httptest.NewTLSServer(a.API.Routes())
	t.Cleanup(e.srv.Close)
	// The same providers app.New built from the config, pointed at the fake
	// IdPs with a client that trusts their test certificate.
	pool := x509.NewCertPool()
	pool.AddCert(e.a.srv.Certificate())
	pool.AddCert(e.b.srv.Certificate())
	hc := httpx.New(httpx.Options{AllowPrivate: []string{"127.0.0.1"}, RootCAs: pool})
	mk := func(id, kind string, f *fakeIdP) *auth.OIDC {
		return &auth.OIDC{ProviderID: id, Name: id, Kind: kind, Issuer: f.iss, ClientID: f.clientID, ClientSecret: f.secret,
			RedirectURL: e.srv.URL + "/auth/callback/" + id, Scopes: []string{"openid", "profile", "email"}, HTTP: hc}
	}
	reg, err := auth.NewRegistry(mk("oidc", "oidc", e.a), mk("google", "google", e.b))
	if err != nil {
		t.Fatal(err)
	}
	a.API.Auth.Providers = reg
	return e
}

// newBrowser is a cookie-keeping client that trusts the test certificates
// and does not follow redirects (each hop is checked).
func (e *oidcEnv) newBrowser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, Transport: e.srv.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func get(t *testing.T, c *http.Client, u string) *http.Response {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body) //nolint:errcheck
	resp.Body.Close()
	return resp
}

func setCookie(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// begin opens a RemoteHound sign-in (or link) path and returns the IdP
// authorization URL it redirected to, checking the flow cookie it set.
func (e *oidcEnv) begin(c *http.Client, path string, idp *fakeIdP) (*url.URL, *http.Cookie) {
	e.t.Helper()
	resp := get(e.t, c, e.srv.URL+path)
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("%s: %d", path, resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || !strings.HasPrefix(loc.String(), idp.iss+"/authorize?") {
		e.t.Fatalf("%s redirected to %q, want %s/authorize", path, resp.Header.Get("Location"), idp.iss)
	}
	fc := setCookie(resp, "__Host-rh_oidc")
	if fc == nil || !fc.Secure || !fc.HttpOnly || fc.Path != "/" || fc.Domain != "" || fc.MaxAge != 600 {
		e.t.Fatalf("flow cookie on https must be __Host-rh_oidc (Secure, HttpOnly, Path=/, no Domain, 10 min): %+v", resp.Header.Values("Set-Cookie"))
	}
	if setCookie(resp, "rh_oidc_dev") != nil {
		e.t.Fatal("dev flow cookie set on https")
	}
	return loc, fc
}

// authorize lets the IdP sign the user in and returns the callback query it
// sends the browser back with.
func (e *oidcEnv) authorize(c *http.Client, authURL *url.URL) url.Values {
	e.t.Helper()
	resp := get(e.t, c, authURL.String())
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("IdP authorize: %d", resp.StatusCode)
	}
	back, _ := url.Parse(resp.Header.Get("Location"))
	return back.Query()
}

// callback delivers q to RemoteHound's callback for provider.
func (e *oidcEnv) callback(c *http.Client, provider string, q url.Values) *http.Response {
	e.t.Helper()
	return get(e.t, c, e.srv.URL+"/auth/callback/"+provider+"?"+q.Encode())
}

// signIn runs the whole flow with provider and returns the callback answer.
func (e *oidcEnv) signIn(c *http.Client, provider string, idp *fakeIdP) *http.Response {
	e.t.Helper()
	authURL, _ := e.begin(c, "/auth/login/"+provider+"?rd=/devices", idp)
	return e.callback(c, provider, e.authorize(c, authURL))
}

type meData struct {
	ID         string `json:"id"`
	Email      string `json:"email"`
	Role       string `json:"role"`
	Identities []struct {
		Provider string `json:"provider"`
	} `json:"identities"`
}

// me is /api/v1/me for c (ok=false when not signed in).
func (e *oidcEnv) me(c *http.Client) (meData, bool) {
	e.t.Helper()
	resp, err := c.Get(e.srv.URL + "/api/v1/me")
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct{ Data meData }
	if resp.StatusCode != http.StatusOK {
		return out.Data, false
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		e.t.Fatal(err)
	}
	return out.Data, true
}

// lastAuth is the newest audit record named event.
func (e *oidcEnv) lastAuth(event string) audit.Event {
	e.t.Helper()
	evs, _ := e.app.Audit.List(audit.Query{Event: event, Limit: 500})
	for _, ev := range evs {
		if ev.Event == event {
			return ev
		}
	}
	e.t.Fatalf("no %s audit record", event)
	return audit.Event{}
}

func (e *oidcEnv) countAuth(event, outcome string) int {
	evs, _ := e.app.Audit.List(audit.Query{Event: event, Outcome: outcome, Limit: 500})
	n := 0
	for _, ev := range evs {
		if ev.Event == event {
			n++
		}
	}
	return n
}

// refused checks a callback refusal: the status, no session cookie, the
// browser still signed out, and exactly one new audit record of event with
// outcome whose reason contains reason.
func (e *oidcEnv) refused(c *http.Client, resp *http.Response, status int, event, outcome, provider, reason string, before int) {
	e.t.Helper()
	if resp.StatusCode != status {
		e.t.Fatalf("status %d, want %d", resp.StatusCode, status)
	}
	if setCookie(resp, auth.SessionCookie) != nil && setCookie(resp, auth.SessionCookie).MaxAge >= 0 {
		e.t.Fatal("a refused sign-in issued a session cookie")
	}
	if n := e.countAuth(event, outcome); n != before+1 {
		e.t.Fatalf("%s/%s audit records: %d, want %d", event, outcome, n, before+1)
	}
	ev := e.lastAuth(event)
	r, _ := ev.Attrs["reason"].(string)
	if ev.Outcome != outcome || ev.Attrs["provider"] != provider || !strings.Contains(r, reason) {
		e.t.Fatalf("audit %s: outcome %q provider %v reason %q, want %s/%s/%q", event, ev.Outcome, ev.Attrs["provider"], r, outcome, provider, reason)
	}
}

func (e *oidcEnv) userCount() int {
	n := 0
	e.app.Store.View(func(st *model.State) { n = len(st.Users) })
	return n
}

var ada = idpUser{Sub: "ada-a", Email: "ada@example.com", Name: "Ada Lovelace", Verified: true}

// (1) A successful sign-in through the real login and callback handlers.
func TestOIDCSignInEndToEnd(t *testing.T) {
	e := startOIDC(t)
	e.a.setUser(ada)
	c := e.newBrowser()
	authURL, _ := e.begin(c, "/auth/login/oidc?rd=/devices", e.a)
	if q := authURL.Query(); q.Get("redirect_uri") != e.srv.URL+"/auth/callback/oidc" || q.Get("client_id") != "client-a" {
		t.Fatalf("authorize request: %s", authURL)
	}
	resp := e.callback(c, "oidc", e.authorize(c, authURL))
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/devices" {
		t.Fatalf("callback: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	sc := setCookie(resp, auth.SessionCookie)
	if sc == nil || !sc.Secure || !sc.HttpOnly {
		t.Fatalf("session cookie: %+v", resp.Header.Values("Set-Cookie"))
	}
	if fc := setCookie(resp, "__Host-rh_oidc"); fc == nil || fc.MaxAge >= 0 {
		t.Fatal("the callback must consume the flow cookie")
	}
	me, ok := e.me(c)
	if !ok || me.Email != "ada@example.com" || me.Role != model.RoleAdmin || len(me.Identities) != 1 || me.Identities[0].Provider != "oidc" {
		t.Fatalf("me after sign-in: %+v %v", me, ok)
	}
	ev := e.lastAuth("auth.login")
	if ev.Outcome != audit.Success || ev.Resource != "user:"+me.ID || ev.Attrs["provider"] != "oidc" {
		t.Fatalf("login audit: %+v", ev)
	}
	// The same callback again (the browser's Back button, or a replay of a
	// captured URL): the flow is gone, so it is refused and audited.
	before := e.countAuth("auth.login", audit.Failure)
	e.refused(c, e.callback(c, "oidc", url.Values{"code": {"x"}, "state": {"y"}}), http.StatusUnauthorized, "auth.login", audit.Failure, "oidc", "login flow expired", before)

	// ES256 provider too: a pre-authorized user signs in with Google.
	if err := e.app.Store.Update(func(st *model.State) error {
		now := time.Now().UTC()
		st.Users["usr_grace"] = &model.User{Meta: model.Meta{ID: "usr_grace", CreatedAt: now, UpdatedAt: now, Version: 1}, Email: "grace@example.com",
			Role: model.RoleOperator, GroupIDs: []string{}, Theme: "system"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.b.setUser(idpUser{Sub: "grace-b", Email: "Grace@Example.com", Name: "Grace Hopper", Verified: true})
	g := e.newBrowser()
	if resp := e.signIn(g, "google", e.b); resp.StatusCode != http.StatusFound {
		t.Fatalf("google sign-in: %d", resp.StatusCode)
	}
	if me, ok := e.me(g); !ok || me.ID != "usr_grace" || me.Role != model.RoleOperator {
		t.Fatalf("pre-authorized user not bound: %+v", me)
	}
}

// (2) Provider mix-up: with two providers configured, nothing from provider
// B completes a flow started for provider A.
func TestOIDCProviderMixUpRefused(t *testing.T) {
	e := startOIDC(t)
	e.a.setUser(ada)
	e.b.setUser(idpUser{Sub: "mallory-b", Email: "ada@example.com", Name: "Mallory", Verified: true})

	// B's callback URL with A's flow: refused before any token exchange.
	c := e.newBrowser()
	authURL, _ := e.begin(c, "/auth/login/oidc", e.a)
	q := e.authorize(c, authURL)
	before := e.countAuth("auth.login", audit.Failure)
	e.refused(c, e.callback(c, "google", q), http.StatusUnauthorized, "auth.login", audit.Failure, "google", "different provider", before)
	// ... and the flow is spent: A's own callback no longer completes it.
	e.refused(c, e.callback(c, "oidc", q), http.StatusUnauthorized, "auth.login", audit.Failure, "oidc", "login flow expired", before+1)

	// A code issued by B, with A's state, at A's callback: A's token endpoint
	// does not know the code.
	c = e.newBrowser()
	authA, _ := e.begin(c, "/auth/login/oidc", e.a)
	authB, _ := e.begin(e.newBrowser(), "/auth/login/google", e.b)
	qa, qb := e.authorize(c, authA), e.authorize(c, authB)
	before = e.countAuth("auth.login", audit.Failure)
	e.refused(c, e.callback(c, "oidc", url.Values{"code": {qb.Get("code")}, "state": {qa.Get("state")}}), http.StatusUnauthorized,
		"auth.login", audit.Failure, "oidc", "token exchange failed", before)

	// A's token endpoint hands back an ID token B minted (B's issuer, audience
	// and key, even carrying A's nonce): refused by the ID token checks.
	e.a.mu.Lock()
	e.a.relay = func(g *idpGrant) string { return e.b.mint(&idpGrant{user: e.b.user, nonce: g.nonce}) }
	e.a.mu.Unlock()
	c = e.newBrowser()
	before = e.countAuth("auth.login", audit.Failure)
	e.refused(c, e.signIn(c, "oidc", e.a), http.StatusUnauthorized, "auth.login", audit.Failure, "oidc", "id_token", before)
	if _, ok := e.me(c); ok || e.userCount() != 0 {
		t.Fatalf("a mixed-up sign-in created a user or a session (users: %d)", e.userCount())
	}
}

// (3) Same-user linking: a second provider identity with the same e-mail
// never attaches itself to an existing user by e-mail. The rules
// (auth.Authenticator.Resolve): an e-mail binds a first sign-in only to a
// pre-authorized user who has never signed in, and only when the provider
// says the address is verified; anything else needs an explicit link
// started by the signed-in user.
func TestOIDCSameEmailDoesNotLinkSilently(t *testing.T) {
	e := startOIDC(t)
	e.a.setUser(ada)
	c := e.newBrowser()
	if resp := e.signIn(c, "oidc", e.a); resp.StatusCode != http.StatusFound {
		t.Fatalf("ada via A: %d", resp.StatusCode)
	}
	adaMe, _ := e.me(c)

	// B with ada's verified e-mail, no role mapping: denied, nothing linked.
	e.b.setUser(idpUser{Sub: "ada-b", Email: "ada@example.com", Name: "Ada?", Verified: true, Groups: []string{"staff"}})
	x := e.newBrowser()
	before := e.countAuth("auth.login", audit.Denied)
	resp := e.signIn(x, "google", e.b)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("same e-mail via B: %d", resp.StatusCode)
	}
	if e.countAuth("auth.login", audit.Denied) != before+1 || e.lastAuth("auth.login").Attrs["email"] != "ada@example.com" {
		t.Fatalf("denied sign-in not audited: %+v", e.lastAuth("auth.login"))
	}
	// With role mapping granting B's groups a role: still no second user and
	// no link (EMAIL_IN_USE).
	if err := e.app.Store.Update(func(st *model.State) error {
		st.Settings.RolesMap = map[string]string{"staff": model.RoleViewer}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before = e.countAuth("auth.login", audit.Denied)
	e.refused(x, e.signIn(x, "google", e.b), http.StatusForbidden, "auth.login", audit.Denied, "google", "email_in_use", before)
	if _, ok := e.me(x); ok || e.userCount() != 1 {
		t.Fatalf("same e-mail via B signed in or created a user (users %d)", e.userCount())
	}
	if me, _ := e.me(c); len(me.Identities) != 1 {
		t.Fatalf("B was attached to ada: %+v", me.Identities)
	}

	// A pre-authorized user (never signed in) is bound only by a VERIFIED e-mail.
	if err := e.app.Store.Update(func(st *model.State) error {
		now := time.Now().UTC()
		st.Settings.RolesMap = map[string]string{}
		st.Users["usr_bob"] = &model.User{Meta: model.Meta{ID: "usr_bob", CreatedAt: now, UpdatedAt: now, Version: 1}, Email: "bob@example.com",
			Role: model.RoleOperator, GroupIDs: []string{}, Theme: "system"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.b.setUser(idpUser{Sub: "bob-b", Email: "bob@example.com", Name: "Bob", Verified: false})
	before = e.countAuth("auth.login", audit.Denied)
	if resp := e.signIn(x, "google", e.b); resp.StatusCode != http.StatusForbidden || e.countAuth("auth.login", audit.Denied) != before+1 {
		t.Fatalf("unverified e-mail bound a pre-authorized user: %d", resp.StatusCode)
	}
	e.b.setUser(idpUser{Sub: "bob-b", Email: "bob@example.com", Name: "Bob", Verified: true})
	bob := e.newBrowser()
	if resp := e.signIn(bob, "google", e.b); resp.StatusCode != http.StatusFound {
		t.Fatalf("verified e-mail did not bind the pre-authorized user: %d", resp.StatusCode)
	}
	if me, ok := e.me(bob); !ok || me.ID != "usr_bob" {
		t.Fatalf("bob: %+v", me)
	}
	// Bob has signed in now: another provider with his verified e-mail does
	// not bind any more (it would be a silent link).
	e.a.setUser(idpUser{Sub: "bob-a", Email: "bob@example.com", Name: "Bob", Verified: true})
	before = e.countAuth("auth.login", audit.Denied)
	if resp := e.signIn(x, "oidc", e.a); resp.StatusCode != http.StatusForbidden || e.countAuth("auth.login", audit.Denied) != before+1 {
		t.Fatalf("second provider bound to a user who already signed in: %d", resp.StatusCode)
	}

	// The explicit link: ada, signed in, links her B identity.
	e.b.setUser(idpUser{Sub: "ada-b", Email: "ada@example.com", Name: "Ada", Verified: true})
	authURL, _ := e.begin(c, "/auth/link/google", e.b)
	resp = e.callback(c, "google", e.authorize(c, authURL))
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/profile" {
		t.Fatalf("link: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if ev := e.lastAuth("auth.identity_link"); ev.Outcome != audit.Success || ev.Resource != "user:"+adaMe.ID || ev.Attrs["provider"] != "google" {
		t.Fatalf("link audit: %+v", ev)
	}
	if me, _ := e.me(c); len(me.Identities) != 2 {
		t.Fatalf("link not recorded: %+v", me.Identities)
	}

	// A link flow finished in a browser that is not ada's (a planted or
	// stolen flow cookie, here an anonymous browser): refused and audited.
	e.b.setUser(idpUser{Sub: "eve-b", Email: "eve@example.com", Name: "Eve", Verified: true})
	authURL, flow := e.begin(c, "/auth/link/google", e.b)
	q := e.authorize(c, authURL)
	anon := e.newBrowser()
	u, _ := url.Parse(e.srv.URL)
	anon.Jar.SetCookies(u, []*http.Cookie{{Name: flow.Name, Value: flow.Value, Path: "/", Secure: true, HttpOnly: true}})
	before = e.countAuth("auth.identity_link", audit.Denied)
	resp = e.callback(anon, "google", q)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("link finished by another browser: %d", resp.StatusCode)
	}
	if e.countAuth("auth.identity_link", audit.Denied) != before+1 {
		t.Fatal("refused link not audited")
	}
	if ev := e.lastAuth("auth.identity_link"); ev.Resource != "user:"+adaMe.ID || ev.Attrs["provider"] != "google" || ev.Attrs["reason"] != "not_link_owner" {
		t.Fatalf("refused link audit: %+v", ev)
	}
	if me, _ := e.me(c); len(me.Identities) != 2 {
		t.Fatalf("eve was linked to ada: %+v", me.Identities)
	}

	// Bob, signed in, tries to link the B identity that is ada's: conflict.
	e.b.setUser(idpUser{Sub: "ada-b", Email: "ada@example.com", Name: "Ada", Verified: true})
	authURL, _ = e.begin(bob, "/auth/link/google", e.b)
	before = e.countAuth("auth.login", audit.Denied)
	resp = e.callback(bob, "google", e.authorize(bob, authURL))
	if resp.StatusCode != http.StatusConflict || e.countAuth("auth.login", audit.Denied) != before+1 {
		t.Fatalf("linking another user's identity: %d", resp.StatusCode)
	}
	if me, _ := e.me(bob); len(me.Identities) != 1 {
		t.Fatalf("bob got ada's identity: %+v", me.Identities)
	}
}

// (4) A wrong nonce, a wrong state, an expired flow and a missing flow are
// refused, each audited, and none signs anyone in.
func TestOIDCCallbackRefusals(t *testing.T) {
	e := startOIDC(t)
	e.a.setUser(ada)

	// Wrong nonce in the ID token.
	e.a.mu.Lock()
	e.a.tamper = func(cl map[string]any) { cl["nonce"] = "not-the-flows-nonce" }
	e.a.mu.Unlock()
	c := e.newBrowser()
	before := e.countAuth("auth.login", audit.Failure)
	e.refused(c, e.signIn(c, "oidc", e.a), http.StatusUnauthorized, "auth.login", audit.Failure, "oidc", "nonce mismatch", before)
	// No nonce at all.
	e.a.mu.Lock()
	e.a.tamper = func(cl map[string]any) { delete(cl, "nonce") }
	e.a.mu.Unlock()
	e.refused(c, e.signIn(c, "oidc", e.a), http.StatusUnauthorized, "auth.login", audit.Failure, "oidc", "nonce mismatch", before+1)
	e.a.mu.Lock()
	e.a.tamper = nil
	e.a.mu.Unlock()

	// Wrong state (login CSRF: an attacker's code in the victim's flow).
	authURL, _ := e.begin(c, "/auth/login/oidc", e.a)
	q := e.authorize(c, authURL)
	q.Set("state", "attacker-state")
	before = e.countAuth("auth.login", audit.Failure)
	e.refused(c, e.callback(c, "oidc", q), http.StatusUnauthorized, "auth.login", audit.Failure, "oidc", "state mismatch", before)

	// Expired flow: the callback comes 11 minutes after the start.
	authURL, _ = e.begin(c, "/auth/login/oidc", e.a)
	q = e.authorize(c, authURL)
	e.offset.Store(int64(11 * time.Minute))
	before = e.countAuth("auth.login", audit.Failure)
	e.refused(c, e.callback(c, "oidc", q), http.StatusUnauthorized, "auth.login", audit.Failure, "oidc", "login flow expired", before)
	e.offset.Store(0)

	// No flow cookie at all (a callback URL sent to someone else).
	authURL, _ = e.begin(c, "/auth/login/oidc", e.a)
	q = e.authorize(c, authURL)
	before = e.countAuth("auth.login", audit.Failure)
	e.refused(e.newBrowser(), e.callback(e.newBrowser(), "oidc", q), http.StatusUnauthorized, "auth.login", audit.Failure, "oidc", "login flow expired", before)

	// A tampered flow cookie.
	authURL, flow := e.begin(c, "/auth/login/oidc", e.a)
	q = e.authorize(c, authURL)
	t2 := e.newBrowser()
	u, _ := url.Parse(e.srv.URL)
	t2.Jar.SetCookies(u, []*http.Cookie{{Name: flow.Name, Value: "x" + flow.Value, Path: "/", Secure: true}})
	before = e.countAuth("auth.login", audit.Failure)
	e.refused(t2, e.callback(t2, "oidc", q), http.StatusUnauthorized, "auth.login", audit.Failure, "oidc", "tampered", before)

	if _, ok := e.me(c); ok || e.userCount() != 0 {
		t.Fatalf("a refused callback signed someone in (users %d)", e.userCount())
	}
	// And the same flow, untouched, still works: the refusals above were the
	// checks, not a broken setup.
	if resp := e.signIn(c, "oidc", e.a); resp.StatusCode != http.StatusFound {
		t.Fatalf("clean sign-in after refusals: %d", resp.StatusCode)
	}
	if me, ok := e.me(c); !ok || me.Email != "ada@example.com" {
		t.Fatalf("me: %+v", me)
	}
}
