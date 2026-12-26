package integration

// @kind:integration
// @feature:sessions

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/guac"
)

// fakeGuac stands in for the Guacamole web app behind the proxy: it issues a
// new token per data= login, echoes a token refresh, and records revocations.
type fakeGuac struct {
	mu        sync.Mutex
	srv       *httptest.Server
	redeemed  int
	revoked   []string
	lastToken string
	loginSeen string // token / content type the last data= login reached Guacamole with
	otherSeen string // tokens the last other request reached Guacamole with
	upload    string // the last file-stream upload: content type and body as Guacamole read them
	slowUp    int    // slowup.bin chunks whose first bytes Guacamole read
}

func newFakeGuac(t *testing.T) *fakeGuac {
	f := &fakeGuac{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/guacamole/websocket-tunnel" && r.Header.Get("Upgrade") == "websocket" {
			// A remote desktop: switch protocols and hold the connection until
			// the client goes away (no f.mu held meanwhile).
			c, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = buf.Flush()
			_, _ = io.Copy(io.Discard, c)
			return
		}
		if r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/slow.bin") {
			// A download that stalls after its first bytes until the client
			// goes away (no f.mu held meanwhile).
			w.Header().Set("Content-Type", "application/octet-stream")
			io.WriteString(w, "PARTIAL")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/slowup.bin") {
			// An upload chunk whose client goes away after its first bytes.
			buf := make([]byte, 4)
			if _, err := io.ReadFull(r.Body, buf); err == nil {
				f.mu.Lock()
				f.slowUp++
				f.mu.Unlock()
			}
			_, _ = io.Copy(io.Discard, r.Body) // until the proxy gives up on the chunk
			w.WriteHeader(500)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.Method == "POST" && r.URL.Path == "/guacamole/api/tokens":
			b, _ := io.ReadAll(r.Body)
			form, _ := url.ParseQuery(string(b))
			tok := form.Get("token")
			if form.Get("data") != "" {
				f.loginSeen = "header=" + r.Header.Get("Guacamole-Token") + " query=" + r.URL.Query().Get("token") +
					" form=" + form.Get("token") + " ct=" + r.Header.Get("Content-Type")
				f.redeemed++
				tok = fmt.Sprintf("GUACTOKEN%d", f.redeemed)
			} else if tok == "" {
				tok = "PASSWORD-LOGIN-TOKEN" // another auth provider answering
			}
			f.lastToken = tok
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"authToken":%q,"username":"u","dataSource":"json","availableDataSources":["json"]}`, tok)
		case r.Method == "DELETE" && r.URL.Path == "/guacamole/api/session":
			f.revoked = append(f.revoked, r.Header.Get("Guacamole-Token"))
			w.WriteHeader(204)
		case r.Method == "POST" && strings.Contains(r.URL.Path, "/streams/"):
			b, _ := io.ReadAll(r.Body)
			f.upload = "ct=" + r.Header.Get("Content-Type") + " token=" + r.URL.Query().Get("token") + " body=" + string(b)
			if string(b) == "FAIL" { // Guacamole refusing a chunk (stream closed, disk full on the remote side)
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/missing.bin"):
			w.WriteHeader(404) // Guacamole's error page: a body, but no file
			io.WriteString(w, "<html>stream not found</html>")
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/early.bin"):
			w.Header().Set("Link", "</guacamole/app.css>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints) // informational, then the real answer
			w.WriteHeader(500)
			io.WriteString(w, "<html>internal error</html>")
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/broken.bin"):
			w.WriteHeader(500)
			io.WriteString(w, "<html>internal error</html>")
		case r.Method == "GET" && strings.Contains(r.URL.Path, "/streams/"):
			// A download: the stream's bytes (Guacamole sends no length).
			w.Header().Set("Content-Type", "application/octet-stream")
			io.WriteString(w, "DOWNLOADED-BYTES")
		default:
			b, _ := io.ReadAll(r.Body)
			form, _ := url.ParseQuery(string(b))
			f.otherSeen = "header=" + r.Header.Get("Guacamole-Token") + " query=" + r.URL.Query().Get("token") + " form=" + form.Get("token")
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, "{}")
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeGuac) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.redeemed }

// seen returns (and clears) the tokens the last other request reached
// Guacamole with: "" means no request was forwarded since the last call.
func (f *fakeGuac) seen() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.otherSeen
	f.otherSeen = ""
	return s
}

// waitRevoked waits up to 3 s for Guacamole to be asked to end token's session.
func (f *fakeGuac) waitRevoked(tok string) bool {
	for i := 0; i < 300; i++ {
		f.mu.Lock()
		for _, r := range f.revoked {
			if r == tok {
				f.mu.Unlock()
				return true
			}
		}
		f.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// guacDo sends a request through RemoteHound's /guacamole proxy as h.
func guacDo(t *testing.T, h *harness, method, path string, form url.Values, hdr ...string) (int, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func redeem(t *testing.T, h *harness, blob string) (int, string) {
	t.Helper()
	code, body := guacDo(t, h, "POST", "/guacamole/api/tokens", url.Values{"data": {blob}})
	var v struct {
		AuthToken string `json:"authToken"`
	}
	json.Unmarshal([]byte(body), &v) //nolint:errcheck
	return code, v.AuthToken
}

func sealFor(t *testing.T, h *harness, email string) string {
	t.Helper()
	s, err := guac.Seal(guacKey(t, h), guac.AuthData{Username: email, Expires: guac.Expiry(time.Now(), time.Minute),
		Connections: map[string]guac.Connection{"x": {Protocol: "ssh"}}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func myID(h *harness) string {
	var me struct{ Data struct{ ID string } }
	h.do("GET", "/api/v1/me", nil, 200, &me)
	return me.Data.ID
}

// S2: a connect blob is redeemed once, by its own user; Guacamole tokens work
// only for the user they were issued to; Sign out revokes them.
func TestGuacamoleTokensAreBoundToTheUser(t *testing.T) {
	fg := newFakeGuac(t)
	h := startWith(t, map[string]string{"RH_GUAC_URL": fg.srv.URL + "/guacamole"})
	adminID := myID(h)
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator"}, 201, &u)
	op := h.as(u.Data.ID)

	blob := sealFor(t, h, "dev@localhost")
	code, tok := redeem(t, h, blob)
	if code != 200 || tok == "" {
		t.Fatalf("first redemption: %d %q", code, tok)
	}
	// The same user again (a reload): the same Guacamole session, no new one.
	if code, again := redeem(t, h, blob); code != 200 || again != tok || fg.count() != 1 {
		t.Fatalf("repeat redemption: %d %q (guacamole saw %d logins)", code, again, fg.count())
	}
	// Someone else with the URL: refused, Guacamole never sees it.
	if code, _ := redeem(t, op, blob); code != 403 {
		t.Fatalf("other user replayed the blob: %d", code)
	}
	if code, _ := redeem(t, op, sealFor(t, h, "dev@localhost")); code != 403 || fg.count() != 1 {
		t.Fatalf("other user redeemed a fresh blob minted for someone else: %d", code)
	}

	// data= is honored only once, in the body: in the query (where Guacamole
	// would also read it) or twice, the request is refused before Guacamole.
	other := sealFor(t, h, "dev@localhost")
	if c, _ := guacDo(t, h, "POST", "/guacamole/api/tokens?data="+url.QueryEscape(other), url.Values{"token": {tok}}); c != 403 {
		t.Fatalf("data= in the query passed: %d", c)
	}
	if c, _ := guacDo(t, h, "POST", "/guacamole/api/tokens", url.Values{"data": {other, blob}}); c != 403 {
		t.Fatalf("two data= values passed: %d", c)
	}
	// The connect link itself is GET /guacamole/?data=… (guac.ConnectURL): the
	// page load must reach Guacamole, whose web client then posts the blob to
	// /api/tokens in a form body. Found by the live test against Guacamole 1.6.0.
	if c, _ := guacDo(t, h, "GET", "/guacamole/?data="+url.QueryEscape(other), nil); c == 403 || c == 415 {
		t.Fatalf("the connect link page was refused: %d", c)
	}
	if fg.count() != 1 {
		t.Fatalf("guacamole saw %d logins", fg.count())
	}

	// Token use: only by its owner, in any of Guacamole's three carriers.
	api := "/guacamole/api/session/data/json/self/effectivePermissions"
	if c, _ := guacDo(t, h, "GET", api, nil, "Guacamole-Token", tok); c != 200 {
		t.Fatalf("owner's token refused: %d", c)
	}
	if c, _ := guacDo(t, op, "GET", api, nil, "Guacamole-Token", tok); c != 403 {
		t.Fatalf("cross-user token (header): %d", c)
	}
	if c, _ := guacDo(t, op, "GET", api+"?token="+tok, nil); c != 403 {
		t.Fatalf("cross-user token (query): %d", c)
	}
	if c, _ := guacDo(t, op, "POST", "/guacamole/tunnel?connect", url.Values{"token": {tok}}); c != 403 {
		t.Fatalf("cross-user token (form): %d", c)
	}
	// However the body type is spelled, a token= field is found; bodies the
	// proxy cannot read for one are refused, not forwarded (fail closed).
	for _, ct := range []string{"Application/X-WWW-Form-Urlencoded", "application/x-www-form-urlencoded;charset=US-ASCII"} {
		if c, _ := guacDo(t, op, "PUT", "/guacamole/tunnel?connect", url.Values{"token": {tok}}, "Content-Type", ct); c != 403 {
			t.Fatalf("cross-user token in %q body: %d", ct, c)
		}
	}
	// A charset Tomcat might decode differently is refused outright (stricter than 403).
	if c, _ := guacDo(t, op, "PUT", "/guacamole/tunnel?connect", url.Values{"token": {tok}}, "Content-Type", "application/x-www-form-urlencoded;charset=ISO-8859-1"); c != 415 {
		t.Fatalf("cross-user token in an ISO-8859-1 body: %d", c)
	}
	for _, ct := range []string{"multipart/form-data; boundary=x", "text/plain", ""} {
		req, _ := http.NewRequest("POST", h.srv.URL+"/guacamole/tunnel?connect", strings.NewReader("token="+tok))
		req.Header.Set("Content-Type", ct)
		resp, err := op.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 415 {
			t.Fatalf("unparsed body type %q forwarded: %d", ct, resp.StatusCode)
		}
	}
	if c, _ := guacDo(t, h, "POST", "/guacamole/tunnel?write:abc", nil, "Content-Type", "application/octet-stream"); c != 200 {
		t.Fatalf("tunnel write (octet-stream) refused: %d", c)
	}
	// A login without data or token (e.g. username/password) yields a token
	// nobody may use: it is not handed out.
	if c, _ := guacDo(t, h, "POST", "/guacamole/api/tokens", url.Values{"username": {"guacadmin"}, "password": {"x"}}); c != 403 {
		t.Fatalf("unbound login answer handed out: %d", c)
	}
	fg.seen()
	if c, _ := guacDo(t, h, "GET", api, nil, "Guacamole-Token", "NOT-ISSUED-HERE"); c != 200 {
		t.Fatalf("unknown token: %d", c)
	}
	if got := fg.seen(); got != "header= query= form=" {
		t.Fatalf("unknown token reached guacamole: %q", got)
	}
	if !auditHas(t, h, "session.guacamole_denied", "denied") {
		t.Error("audit lacks session.guacamole_denied denied")
	}

	// Sign out revokes the Guacamole session and the token stops working.
	h.do("POST", "/auth/logout", nil, 204, nil)
	if !fg.waitRevoked(tok) {
		t.Fatal("logout did not revoke the Guacamole session")
	}
	h2 := h.asGen(adminID, 1)
	// The revoked token is now stale: the gate removes it, so Guacamole sees an
	// unauthenticated request and the token authenticates nothing.
	fg.seen()
	if c, _ := guacDo(t, h2, "GET", api, nil, "Guacamole-Token", tok); c != 200 {
		t.Fatalf("revoked token: %d", c)
	}
	if got := fg.seen(); got != "header= query= form=" {
		t.Fatalf("token survived sign out: guacamole saw %q", got)
	}
	if code, _ := redeem(t, h2, blob); code != 403 {
		t.Fatalf("blob redeemable again after sign out: %d", code)
	}
	// A fresh Connect after signing in again works: the stale token Guacamole's
	// app sends along (header, query and body) is removed by the gate itself,
	// and the body reaches Guacamole as canonical UTF-8 form data.
	if c, _ := guacDo(t, h2, "POST", "/guacamole/api/tokens?token="+tok, url.Values{"data": {sealFor(t, h, "dev@localhost")}, "token": {tok}},
		"Guacamole-Token", tok, "Content-Type", "application/x-www-form-urlencoded;charset=utf-8"); c != 200 {
		t.Fatalf("fresh connect after sign out: %d", c)
	}
	fg.mu.Lock()
	seen := fg.loginSeen
	fg.mu.Unlock()
	if seen != "header= query= form= ct=application/x-www-form-urlencoded; charset=UTF-8" {
		t.Fatalf("data= login reached Guacamole as %q", seen)
	}
	// A form charset Tomcat could decode differently, and the login path with a
	// trailing slash, are refused before Guacamole.
	if c, _ := guacDo(t, h2, "POST", "/guacamole/tunnel?connect", url.Values{"token": {"x"}}, "Content-Type", "application/x-www-form-urlencoded; charset=UTF-16"); c != 415 {
		t.Fatalf("UTF-16 form body: %d", c)
	}
	if c, _ := guacDo(t, h2, "POST", "/guacamole/api/tokens/", url.Values{"data": {sealFor(t, h, "dev@localhost")}}); c != 403 {
		t.Fatalf("/api/tokens/ (trailing slash): %d", c)
	}
}

// Guacamole 1.6.0's web app uploads a file in 4 MiB chunks, each a POST of a
// bare Blob slice (no Content-Type) to <ctx>/api/session/tunnels/<tunnel>/
// streams/<index>/<filename>?token=…. The gate lets exactly that request
// through, typed as octet-stream, still checked for the token's owner; any
// other untyped body stays refused. Found testing browser file transfer on
// betty, 2026-12-23.
func TestGuacamoleFileUploadChunk(t *testing.T) {
	fg := newFakeGuac(t)
	h := startWith(t, map[string]string{"RH_GUAC_URL": fg.srv.URL + "/guacamole"})
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator"}, 201, &u)
	op := h.as(u.Data.ID)
	_, tok := redeem(t, h, sealFor(t, h, "dev@localhost"))

	post := func(as *harness, path, ct, body string) int {
		t.Helper()
		req, _ := http.NewRequest("POST", h.srv.URL+path, strings.NewReader(body))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		resp, err := as.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	up := "/guacamole/api/session/tunnels/0f9c1d2e-aaaa-bbbb-cccc-1234567890ab/streams/3/rh-test.bin?token=" + tok
	if c := post(h, up, "", "token=FILE-BYTES"); c != 204 {
		t.Fatalf("upload chunk refused: %d", c)
	}
	fg.mu.Lock()
	got := fg.upload
	fg.upload = ""
	fg.mu.Unlock()
	if got != "ct=application/octet-stream token="+tok+" body=token=FILE-BYTES" {
		t.Fatalf("guacamole read the chunk as %q", got)
	}
	// The token is still checked: another user's upload with it is refused,
	// in the query or in the header.
	if c := post(op, up, "", "x"); c != 403 {
		t.Fatalf("cross-user upload chunk: %d", c)
	}
	bare := strings.Split(up, "?")[0]
	hdrPost := func(as *harness, tokHdr string, chunked bool) int {
		t.Helper()
		var body io.Reader = strings.NewReader("chunk")
		if chunked {
			body = io.MultiReader(strings.NewReader("chu"), strings.NewReader("nk")) // no length: sent chunked
		}
		req, _ := http.NewRequest("POST", h.srv.URL+bare, body)
		req.Header.Set("Guacamole-Token", tokHdr)
		resp, err := as.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := hdrPost(op, tok, false); c != 403 {
		t.Fatalf("cross-user upload chunk (header token): %d", c)
	}
	if c := hdrPost(h, tok, true); c != 204 {
		t.Fatalf("own chunked upload (header token): %d", c)
	}
	fg.mu.Lock()
	got, fg.upload = fg.upload, ""
	fg.mu.Unlock()
	if got != "ct=application/octet-stream token= body=chunk" {
		t.Fatalf("guacamole read the chunked upload as %q", got)
	}
	// A stale token on an upload is stripped like any other: the chunk goes on
	// unauthenticated (Guacamole then refuses it) and nothing is audited.
	denials := countAudit(t, h, "session.guacamole_denied")
	if c := post(h, bare+"?token=STALE", "", "x"); c != 204 {
		t.Fatalf("stale-token upload chunk: %d", c)
	}
	fg.mu.Lock()
	got, fg.upload = fg.upload, ""
	fg.mu.Unlock()
	if got != "ct=application/octet-stream token= body=x" {
		t.Fatalf("stale token reached guacamole: %q", got)
	}
	if n := countAudit(t, h, "session.guacamole_denied"); n != denials {
		t.Fatalf("stale-token upload audited as a denial (%d → %d)", denials, n)
	}
	// Near misses stay refused: not POST, extra or missing
	// segments, a non-numeric index, a path parameter, another prefix.
	for _, p := range []string{
		"/guacamole/api/session/tunnels/T/streams/3/f/extra?token=" + tok,
		"/guacamole/api/session/tunnels/T/streams/3?token=" + tok,
		"/guacamole/api/session/tunnels/T/streams/x/f?token=" + tok,
		"/guacamole/api/session/tunnels/T/streams/3/f;a=b?token=" + tok,
		"/guacamole/api/session/tunnels/T;a=b/streams/3/f?token=" + tok,
		"/guacamole/api/session/tunnels//streams/3/f?token=" + tok,
		"/guacamole/tunnel/api/session/tunnels/T/streams/3/f?token=" + tok,
	} {
		// 415 from the gate, 403 for a near-miss stream path (refused
		// before its body is read), or the router's redirect of an unclean
		// path: either way the body never reaches Guacamole.
		if c := post(h, p, "", "token="+tok); c != 415 && c != 403 && c != 307 {
			t.Errorf("untyped body to %s: %d, want 415 or 403", p, c)
		}
		fg.mu.Lock()
		leaked := fg.upload + fg.otherSeen
		fg.upload, fg.otherSeen = "", ""
		fg.mu.Unlock()
		if leaked != "" {
			t.Errorf("untyped body to %s reached guacamole: %q", p, leaked)
		}
	}
	// A typed body on the upload path is classified as before: a form body is
	// read for token= (and the owner checked), multipart stays refused.
	if c := post(h, up, "multipart/form-data; boundary=x", "x"); c != 415 {
		t.Fatalf("multipart upload: %d", c)
	}
	if c := post(op, strings.Split(up, "?")[0], "application/x-www-form-urlencoded", "token="+tok); c != 403 {
		t.Fatalf("cross-user token in a form-typed upload: %d", c)
	}
}

// A browser tab still holding a Guacamole token RemoteHound no longer knows
// (issued before a restart, or revoked) keeps polling /api/session and
// re-authenticating. The gate removes such tokens and forwards the request
// unauthenticated, so Guacamole answers as for an expired session and its app
// stops; that is not a denial and adds nothing to the audit trail. Another
// user's token is still refused and audited (TestGuacamoleTokensAreBoundToTheUser).
func TestStaleGuacamoleTokenIsDroppedNotAudited(t *testing.T) {
	fg := newFakeGuac(t)
	h := startWith(t, map[string]string{"RH_GUAC_URL": fg.srv.URL + "/guacamole"})
	_, own := redeem(t, h, sealFor(t, h, "dev@localhost"))
	fg.seen()

	if c, _ := guacDo(t, h, "HEAD", "/guacamole/api/session?token=STALE", nil, "Guacamole-Token", "STALE"); c != 200 {
		t.Fatalf("stale-token keepalive: %d", c)
	}
	if got := fg.seen(); got != "header= query= form=" {
		t.Fatalf("stale token reached guacamole: %q", got)
	}
	if c, _ := guacDo(t, h, "POST", "/guacamole/tunnel?connect", url.Values{"token": {"STALE"}}); c != 200 {
		t.Fatalf("stale form token: %d", c)
	}
	if got := fg.seen(); got != "header= query= form=" {
		t.Fatalf("stale form token reached guacamole: %q", got)
	}
	// Only the stale token goes: the user's own live token alongside it stays.
	if c, _ := guacDo(t, h, "GET", "/guacamole/api/session/data/json/self?token=STALE", nil, "Guacamole-Token", own); c != 200 {
		t.Fatalf("own token with a stale one: %d", c)
	}
	if got := fg.seen(); got != "header="+own+" query= form=" {
		t.Fatalf("guacamole saw %q", got)
	}
	if auditHas(t, h, "session.guacamole_denied", "denied") {
		t.Error("a stale token was audited as a denial")
	}

	// Denied paths. Every Guacamole-Token value is checked (the proxy forwards
	// them all): a stale one first must not hide another user's token behind
	// it, nor may an empty one. A stale token in the path cannot be stripped.
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator"}, 201, &u)
	op := h.as(u.Data.ID)
	for _, first := range []string{"STALE", ""} {
		req, _ := http.NewRequest("GET", h.srv.URL+"/guacamole/api/session/data/json/self", nil)
		req.Header.Add("Guacamole-Token", first)
		req.Header.Add("Guacamole-Token", own)
		resp, err := op.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Fatalf("other user's token behind %q: %d", first, resp.StatusCode)
		}
	}
	if c, _ := guacDo(t, h, "DELETE", "/guacamole/api/tokens/STALE", nil); c != 403 {
		t.Fatalf("stale token in the path: %d", c)
	}
	if got := fg.seen(); got != "" {
		t.Fatalf("a denied request reached guacamole: %q", got)
	}
	if !auditHas(t, h, "session.guacamole_denied", "denied") {
		t.Error("the foreign token was not audited")
	}
}

// S1 (grantee side): B joined A's session through a share; disabling B
// revokes B's Guacamole session and B's share, while A's session keeps running.
func TestDisabledGranteeLosesJoinedSession(t *testing.T) {
	fg := newFakeGuac(t)
	h := startWith(t, map[string]string{"RH_GUAC_URL": fg.srv.URL + "/guacamole"})
	var grp struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Shared"}, 201, &grp)
	devID := enrollOnline(t, h, grp.Data.ID)
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "b@example.com", "role": "operator", "group_ids": []string{grp.Data.ID}}, 201, &u)
	b := h.as(u.Data.ID)

	sid, g := liveSessionAs(t, h, devID)
	h.do("POST", "/api/v1/sessions/"+sid+"/shares", map[string]any{"user_id": u.Data.ID, "mode": "control"}, 200, nil)
	var join struct{ Data struct{ URL string } }
	b.do("POST", "/api/v1/sessions/"+sid+"/join", nil, 200, &join)
	jurl, _ := url.Parse("http://x" + join.Data.URL)
	code, btok := redeem(t, b, jurl.Query().Get("data"))
	if code != 200 || btok == "" {
		t.Fatalf("grantee redemption: %d", code)
	}

	var cur struct {
		Data struct {
			ETag string `json:"etag"`
		}
	}
	h.do("GET", "/api/v1/users/"+u.Data.ID, nil, 200, &cur)
	h.do("PATCH", "/api/v1/users/"+u.Data.ID, map[string]any{"disabled": true}, 200, nil, "If-Match", cur.Data.ETag)
	if !fg.waitRevoked(btok) {
		t.Fatal("disabled grantee's Guacamole session was not revoked")
	}
	// A's own session is untouched.
	g.SetReadDeadline(time.Now().Add(300 * time.Millisecond)) //nolint:errcheck
	if _, err := io.ReadAll(g); err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("owner's session was closed: %v", err) // nil = EOF
	}
	// The share is gone: even re-enabled, B cannot rejoin.
	h.do("GET", "/api/v1/users/"+u.Data.ID, nil, 200, &cur)
	h.do("PATCH", "/api/v1/users/"+u.Data.ID, map[string]any{"disabled": false}, 200, nil, "If-Match", cur.Data.ETag)
	h.asGen(u.Data.ID, 2).do("POST", "/api/v1/sessions/"+sid+"/join", nil, 404, nil)
}

// Two sessions in one browser. After a new sign-in Guacamole's web app ends the
// one it had before (DELETE /api/session with the older token). That used to close
// the first terminal as soon as a second one opened.
func TestSecondSessionKeepsTheFirst(t *testing.T) {
	fg := newFakeGuac(t)
	h := startWith(t, map[string]string{"RH_GUAC_URL": fg.srv.URL + "/guacamole"})
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator"}, 201, &u)
	op := h.as(u.Data.ID)
	ended := func(tok string) bool {
		fg.mu.Lock()
		defer fg.mu.Unlock()
		for _, r := range fg.revoked {
			if r == tok {
				return true
			}
		}
		return false
	}
	n := 0
	link := func() string { // each Connect has its own connection, as in real links
		n++
		s, err := guac.Seal(guacKey(t, h), guac.AuthData{Username: "dev@localhost", Expires: guac.Expiry(time.Now(), time.Minute),
			Connections: map[string]guac.Connection{fmt.Sprintf("c%d", n): {Protocol: "ssh"}}})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	del := func(who *harness, tok string) int {
		c, _ := guacDo(t, who, "DELETE", "/guacamole/api/session", nil, "Guacamole-Token", tok)
		return c
	}

	_, first := redeem(t, h, link())
	code, body := guacDo(t, h, "POST", "/guacamole/api/tokens", url.Values{"data": {link()}, "token": {first}})
	if code != 200 || !strings.Contains(body, "GUACTOKEN2") {
		t.Fatalf("second sign-in: %d %s", code, body)
	}
	if c := del(op, first); c != 403 || ended(first) {
		t.Fatalf("another user ended it: %d", c)
	}
	// More than one token is never the app's own request: it goes to Guacamole.
	if c, _ := guacDo(t, h, "DELETE", "/guacamole/api/session?token=GUACTOKEN2", nil, "Guacamole-Token", "GUACTOKEN2"); c != 204 || !ended("GUACTOKEN2") {
		t.Fatalf("two tokens: %d", c)
	}
	if c := del(h, first); c != 204 || ended(first) {
		t.Fatalf("the second sign-in ended the first session (%d, forwarded %v)", c, ended(first))
	}
	if c, _ := guacDo(t, h, "GET", "/guacamole/api/session/data/json/self", nil, "Guacamole-Token", first); c != 200 || fg.seen() != "header="+first+" query= form=" {
		t.Fatalf("the first session does not work any more: %d", c)
	}

	// Logging out in either tab still ends that session, and Sign out ends what was kept.
	if c := del(h, first); c != 204 || !ended(first) {
		t.Fatalf("log out of the first session: %d, forwarded %v", c, ended(first))
	}
	_, third := redeem(t, h, link())
	if c := del(h, third); c != 204 || !ended(third) {
		t.Fatalf("log out of the newest session: %d", c)
	}
	_, third = redeem(t, h, link())
	_, fourth := redeem(t, h, link())
	if c := del(h, third); c != 204 || ended(third) {
		t.Fatalf("third session: %d", c)
	}
	h.do("POST", "/auth/logout", nil, 204, nil)
	if !fg.waitRevoked(third) || !fg.waitRevoked(fourth) {
		t.Fatal("Sign out left a kept session running")
	}
}
