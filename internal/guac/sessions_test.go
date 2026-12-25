package guac

// @feature:sessions

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/httpx"
)

type revokeRecorder struct {
	mu   sync.Mutex
	toks []string
}

func (r *revokeRecorder) has(tok string) bool {
	for i := 0; i < 300; i++ {
		r.mu.Lock()
		for _, t := range r.toks {
			if t == tok {
				r.mu.Unlock()
				return true
			}
		}
		r.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// hasNow: whether tok was revoked already (has waits up to 3 s for one).
func (r *revokeRecorder) hasNow(tok string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.toks, tok)
}

func newRegistry(t *testing.T) (*Sessions, *revokeRecorder, []byte) {
	rec := &revokeRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.URL.Path == "/guacamole/api/session" {
			rec.mu.Lock()
			rec.toks = append(rec.toks, r.Header.Get("Guacamole-Token"))
			rec.mu.Unlock()
		}
		w.WriteHeader(204)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL + "/guacamole")
	key := []byte("0123456789abcdef")
	return &Sessions{GuacURL: u, Key: key, HTTP: httpx.New(httpx.Options{AllowPrivate: []string{u.Hostname()}})}, rec, key
}

// A revocation (sign out, access change) while a redemption is in flight
// wins: the token Guacamole issued is not bound, the blob stays used, and
// Guacamole is told to end that session.
func TestRevokeDuringRedemptionFailsClosed(t *testing.T) {
	s, rec, key := newRegistry(t)
	now := time.Now()
	blob, _ := Seal(key, AuthData{Username: "a@example.com", Expires: Expiry(now, time.Minute)})
	if cached, err := s.Redeem("usr_a", "a@example.com", blob, now); err != nil || cached != nil {
		t.Fatalf("first redemption: %v %v", cached, err)
	}
	s.Revoke(context.Background(), "usr_a") // e.g. logout lands here
	if s.Redeemed(context.Background(), Owner{UserID: "usr_a"}, blob, "LATE", []byte(`{"authToken":"LATE"}`), now) {
		t.Fatal("token issued across a revocation was bound")
	}
	if _, err := s.Allow("usr_a", []string{"LATE"}, now); err == nil {
		t.Fatal("late token usable")
	}
	if !rec.has("LATE") {
		t.Fatal("Guacamole was not told to end the late session")
	}
	if _, err := s.Redeem("usr_a", "a@example.com", blob, now); err != ErrBlobUsed {
		t.Fatalf("blob redeemable again after the race: %v", err)
	}

	// Same for a re-authentication answer forwarded before a revocation.
	if !s.Redeemed(context.Background(), Owner{UserID: "usr_b"}, "", "", nil, now) && s.Bind(context.Background(), "TOK_B", Owner{UserID: "usr_b"}, s.Gen("usr_b"), nil, now) {
		gen := s.Gen("usr_b")
		s.Revoke(context.Background(), "usr_b")
		if s.Bind(context.Background(), "TOK_B2", Owner{UserID: "usr_b"}, gen, nil, now) {
			t.Fatal("re-auth token bound across a revocation")
		}
		if !rec.has("TOK_B2") {
			t.Fatal("Guacamole was not told to end the re-auth session")
		}
	} else {
		t.Fatal("setup: bind failed")
	}
}

// Tokens are per user; blobs only for the user named in them.
func TestTokenAndBlobBinding(t *testing.T) {
	s, _, key := newRegistry(t)
	now := time.Now()
	blob, _ := Seal(key, AuthData{Username: "a@example.com", Expires: Expiry(now, time.Minute)})
	if _, err := s.Redeem("usr_b", "b@example.com", blob, now); err != ErrForeignBlob {
		t.Fatalf("foreign blob: %v", err)
	}
	expired, _ := Seal(key, AuthData{Username: "a@example.com", Expires: Expiry(now, -time.Second)})
	if _, err := s.Redeem("usr_a", "a@example.com", expired, now); err != ErrBadBlob {
		t.Fatalf("expired blob: %v", err)
	}
	s.Redeem("usr_a", "a@example.com", blob, now) //nolint:errcheck
	s.Redeemed(context.Background(), Owner{UserID: "usr_a"}, blob, "TA", []byte(`{"authToken":"TA"}`), now)
	if _, err := s.Allow("usr_b", []string{"TA"}, now); err != ErrForeignToken {
		t.Fatalf("cross-user token: %v", err)
	}
	if cached, err := s.Redeem("usr_a", "a@example.com", blob, now); err != nil || string(cached) != `{"authToken":"TA"}` {
		t.Fatalf("same-user repeat: %s %v", cached, err)
	}
	// Stale: only tokens not tracked; another user's token is not stale (Allow refuses it).
	if st := s.Stale([]string{"TA", "OLD"}); len(st) != 1 || !st["OLD"] {
		t.Fatalf("stale: %v", st)
	}
	s.Revoke(context.Background(), "usr_a")
	if st := s.Stale([]string{"TA"}); !st["TA"] {
		t.Fatalf("revoked token not stale: %v", st)
	}
}

// TOCTOU: a re-auth answer is bound only if the presented token is still the
// user's at the generation Allow returned; a revocation in between (even one
// that only dropped that token) ends the new session instead.
func TestBindRechecksPresentedTokens(t *testing.T) {
	s, rec, _ := newRegistry(t)
	now := time.Now()
	s.Bind(context.Background(), "OLD", Owner{UserID: "usr_c"}, s.Gen("usr_c"), nil, now)
	gen, err := s.Allow("usr_c", []string{"OLD"}, now)
	if err != nil {
		t.Fatal(err)
	}
	s.Revoke(context.Background(), "usr_c") // lands between Allow and the answer
	if s.Bind(context.Background(), "NEW", Owner{UserID: "usr_c"}, gen, []string{"OLD"}, now) {
		t.Fatal("re-auth answer bound after the presented token was revoked")
	}
	if !rec.has("NEW") {
		t.Fatal("Guacamole was not told to end the new session")
	}
	// Still current: binds.
	s.Bind(context.Background(), "T1", Owner{UserID: "usr_d"}, s.Gen("usr_d"), nil, now)
	gen, _ = s.Allow("usr_d", []string{"T1"}, now)
	if !s.Bind(context.Background(), "T1", Owner{UserID: "usr_d"}, gen, []string{"T1"}, now) {
		t.Fatal("current re-auth refused")
	}
}

// The gate and the proxy classify bodies the same way.
func TestBodyKind(t *testing.T) {
	mk := func(method, ct, body string) *http.Request {
		r := httptest.NewRequest(method, "/guacamole/api/tokens", strings.NewReader(body))
		if ct != "" {
			r.Header.Set("Content-Type", ct)
		}
		return r
	}
	for _, c := range []struct {
		r    *http.Request
		want int
	}{
		{mk("POST", "Application/X-WWW-Form-Urlencoded; Charset=UTF-8", "a=1"), BodyForm},
		{mk("PUT", "application/x-www-form-urlencoded", "a=1"), BodyForm},
		{mk("POST", "application/json", "{}"), BodyOpaque},
		{mk("POST", "application/octet-stream", "x"), BodyOpaque},
		{mk("POST", "multipart/form-data; boundary=z", "x"), BodyRefused},
		{mk("POST", "", "token=x"), BodyRefused},
		{mk("POST", "form;;", "x"), BodyRefused},
		{mk("GET", "", ""), BodyNone},
	} {
		if got := BodyKind(c.r); got != c.want {
			t.Errorf("%s %q: %d, want %d", c.r.Method, c.r.Header.Get("Content-Type"), got, c.want)
		}
	}
}

// Only Guacamole's file-upload path, spelled exactly, is a stream upload.
func TestIsStreamUpload(t *testing.T) {
	for p, want := range map[string]bool{
		"/guacamole/api/session/tunnels/abc-123/streams/0/f.bin":         true,
		"/guacamole/api/session/tunnels/abc-123/streams/17/a%20b%25c":    true,
		"/guacamole/api/session/tunnels/abc/streams/1/f/g":               false,
		"/guacamole/api/session/tunnels/abc/streams/1/":                  false,
		"/guacamole/api/session/tunnels/abc/streams/-1/f":                false,
		"/guacamole/api/session/tunnels/abc/streams/1/f;x":               false,
		"/guacamole/api/session/tunnels/abc/streams/1/f%3Bx":             false,
		"/guacamole/api/session/tunnels/abc/stream/1/f":                  false,
		"/other/api/session/tunnels/abc/streams/1/f":                     false,
		"/guacamole/x/api/session/tunnels/abc/streams/1/f":               false,
		"/guacamole/api/session/tunnels/abc/streams/99999999999999999/f": false,
		"/guacamole/api/session/tunnels/abc/Streams/1/f":                 false,
		"/guacamole/api/session/tunnels/abc/STREAMS/1/f":                 false,
		"/guacamole/api/session/tunnels/a%2Fb/streams/1/f":               true, // one segment; Tomcat refuses %2F itself
		"/guacamole/api/session/tunnels/abc/streams/1/a%2Fb":             true,
		"/guacamole/api/session/tunnels/abc/streams/1/f/":                false,
		"/guacamole/api/session/tunnels/abc/streams/+1/f":                false,
		"/guacamole/api/session/tunnels/abc/streams/%201/f":              false,
	} {
		r := httptest.NewRequest("POST", p, nil)
		if got := IsStreamUpload(r, "/guacamole"); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
	if IsStreamUpload(httptest.NewRequest("PUT", "/guacamole/api/session/tunnels/a/streams/1/f", nil), "/guacamole") {
		t.Error("PUT counted as an upload")
	}
	r := httptest.NewRequest("POST", "/rh/guac/api/session/tunnels/a/streams/1/f", nil)
	if !IsStreamUpload(r, "/rh/guac") || IsStreamUpload(r, "/guacamole") {
		t.Error("the base path is not honored")
	}
}

// Form bodies only in a charset both sides decode identically, and the
// login path spelled exactly.
func TestBodyKindCharsetAndTokensPath(t *testing.T) {
	for ct, want := range map[string]int{
		"application/x-www-form-urlencoded; charset=utf-8":    BodyForm,
		"application/x-www-form-urlencoded; charset=US-ASCII": BodyForm,
		"application/x-www-form-urlencoded; charset=UTF-16":   BodyRefused,
		"application/x-www-form-urlencoded; charset=utf-7":    BodyRefused,
		"application/x-www-form-urlencoded; boundary=x":       BodyRefused,
	} {
		r := httptest.NewRequest("POST", "/guacamole/api/tokens", strings.NewReader("a=1"))
		r.Header.Set("Content-Type", ct)
		if got := BodyKind(r); got != want {
			t.Errorf("%q: %d, want %d", ct, got, want)
		}
	}
	for p, ambiguous := range map[string]bool{
		"/guacamole/api/tokens": false, "/guacamole/api/tokens/": true, "/guacamole/api/Tokens": true,
		"/guacamole/api/tokens;x=1": true, "/guacamole/api/tokens/TOK": false,
	} {
		r := httptest.NewRequest("POST", p, nil)
		if AmbiguousTokensPath(r) != ambiguous {
			t.Errorf("%s: ambiguous=%v", p, !ambiguous)
		}
		if IsTokensLogin(r) != (p == "/guacamole/api/tokens") {
			t.Errorf("%s: IsTokensLogin wrong", p)
		}
	}
}

// Expire ends the tokens of the sessions check names; an open tunnel is
// reported until it closes, and a re-bind while it is open does not leave
// the count stuck (security review finding: that made a token look open for
// ever, so never idle-expired).
func TestExpireAndTunnelCount(t *testing.T) {
	s, rec, _ := newRegistry(t)
	now := time.Now()
	o := Owner{UserID: "usr_e", SID: "sid1", IssuedAt: now}
	s.Bind(context.Background(), "TE", o, s.Gen("usr_e"), nil, now)
	s.Bind(context.Background(), "TK", Owner{UserID: "usr_k", SID: "sid2"}, s.Gen("usr_k"), nil, now)
	idle := func(o Owner, _ time.Time, open bool) string {
		if o.SID == "sid1" && !open {
			return "idle_timeout"
		}
		return ""
	}
	closed := s.TunnelOpened([]string{"TE"})
	gen, _ := s.Allow("usr_e", []string{"TE"}, now)
	if !s.Bind(context.Background(), "TE", o, gen, []string{"TE"}, now) { // a re-authentication while the tunnel is open
		t.Fatal("rebind failed")
	}
	if got := s.Expire(context.Background(), idle); len(got) != 0 {
		t.Fatalf("expired while its tunnel is open: %+v", got)
	}
	closed()
	closed() // idempotent
	got := s.Expire(context.Background(), idle)
	if len(got) != 1 || got[0].SID != "sid1" || got[0].Reason != "idle_timeout" || got[0].Tokens != 1 {
		t.Fatalf("expire after close: %+v", got)
	}
	if !rec.has("TE") {
		t.Fatal("Guacamole was not told to end the session")
	}
	if st := s.Stale([]string{"TE", "TK"}); !st["TE"] || st["TK"] {
		t.Fatalf("stale after expiry: %v", st)
	}
	s.Seen("sid2", now.Add(time.Minute))
	var seen time.Time
	s.Expire(context.Background(), func(o Owner, last time.Time, _ bool) string { seen = last; return "" })
	if !seen.Equal(now.Add(time.Minute)) {
		t.Fatalf("Seen not recorded: %v", seen)
	}
}

// When the registry is full, the eviction never drops an open desktop's token
// (Expire and Revoke must keep reaching it), and the token it drops is ended
// in Guacamole rather than left running unreachable.
func TestEvictionSparesOpenTunnelsAndFailsClosed(t *testing.T) {
	s, rec, _ := newRegistry(t)
	defer func(n int) { maxTrackedTokens = n }(maxTrackedTokens)
	maxTrackedTokens = 2
	now := time.Now()
	s.Bind(context.Background(), "OPEN", Owner{UserID: "usr_o", SID: "s1"}, s.Gen("usr_o"), nil, now.Add(-time.Hour))
	defer s.TunnelOpened([]string{"OPEN"})()
	s.Bind(context.Background(), "IDLE", Owner{UserID: "usr_i", SID: "s2"}, s.Gen("usr_i"), nil, now.Add(-time.Minute))
	s.Bind(context.Background(), "NEW", Owner{UserID: "usr_n", SID: "s3"}, s.Gen("usr_n"), nil, now)
	if st := s.Stale([]string{"OPEN", "IDLE", "NEW"}); st["OPEN"] || !st["IDLE"] || st["NEW"] {
		t.Fatalf("evicted the wrong token: stale %v", st)
	}
	if !rec.has("IDLE") {
		t.Fatal("evicted token was not ended in Guacamole")
	}
}

// At the cap, re-binding a tracked token (a re-authentication) makes no room:
// the oldest token, which may be that very one, is not revoked.
func TestRebindAtCapRevokesNothing(t *testing.T) {
	s, rec, _ := newRegistry(t)
	defer func(n int) { maxTrackedTokens = n }(maxTrackedTokens)
	maxTrackedTokens = 2
	now := time.Now()
	s.Bind(context.Background(), "OLD", Owner{UserID: "usr_a", SID: "s1"}, s.Gen("usr_a"), nil, now.Add(-time.Hour))
	s.Bind(context.Background(), "NEWER", Owner{UserID: "usr_b", SID: "s2"}, s.Gen("usr_b"), nil, now.Add(-time.Minute))
	s.Bind(context.Background(), "OLD", Owner{UserID: "usr_a", SID: "s1"}, s.Gen("usr_a"), nil, now)
	if rec.hasNow("OLD") || rec.hasNow("NEWER") { // revokes are asynchronous: the Stale check below is the guard
		t.Fatal("re-binding a tracked token at the cap revoked a token")
	}
	if st := s.Stale([]string{"OLD", "NEWER"}); st["OLD"] || st["NEWER"] {
		t.Fatalf("a token was forgotten: stale %v", st)
	}
}

// Guacamole's web app ends the previous sign-in right after a new one. That one
// request is answered for a session that is in use; every other end goes through.
func TestKeepOlder(t *testing.T) {
	s, rec, key := newRegistry(t)
	now := time.Now()
	o := Owner{UserID: "usr_a", SID: "sid1"}
	login := func(o Owner, tok string, at time.Time) string {
		t.Helper()
		blob, err := Seal(key, AuthData{Username: o.UserID + "@example.com", Expires: Expiry(at, 10*time.Minute), Connections: map[string]Connection{tok: {Protocol: "ssh"}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Redeem(o.UserID, o.UserID+"@example.com", blob, at); err != nil {
			t.Fatal(err)
		}
		if !s.Redeemed(context.Background(), o, blob, tok, []byte(`{}`), at) {
			t.Fatal("not bound: " + tok)
		}
		return blob
	}
	blobA := login(o, "A", now)
	defer s.TunnelOpened([]string{"A"})()
	if s.KeepOlder("usr_a", "sid1", "A", now) {
		t.Fatal("kept although nothing newer signed in")
	}
	later := now.Add(5 * time.Minute)
	login(o, "B", later)
	if s.KeepOlder("usr_b", "sid1", "A", later) || s.KeepOlder("usr_a", "sid2", "A", later) || s.KeepOlder("usr_a", "sid1", "B", later) || s.KeepOlder("usr_a", "sid1", "NONE", later) {
		t.Fatal("kept for another user, another browser, the new session itself or an unknown token")
	}
	if !s.KeepOlder("usr_a", "sid1", "A", later) {
		t.Fatal("an open session was not kept")
	}
	if s.KeepOlder("usr_a", "sid1", "A", later) {
		t.Fatal("kept twice: a real log out must end the session")
	}

	// A reload of the first tab signs in again with its own link: B is the older one now.
	defer s.TunnelOpened([]string{"B"})()
	if cached, err := s.Redeem("usr_a", "usr_a@example.com", blobA, later.Add(time.Minute)); err != nil || cached == nil {
		t.Fatalf("reload: %v %v", cached, err)
	}
	if !s.KeepOlder("usr_a", "sid1", "B", later.Add(time.Minute)) {
		t.Fatal("a reload of one tab ended the other")
	}

	// Too late, or not in use any more: it ends as before.
	login(o, "C", later.Add(2*time.Minute))
	if s.KeepOlder("usr_a", "sid1", "A", later.Add(2*time.Minute+keepOlderFor)) {
		t.Fatal("kept long after the newer sign-in")
	}
	p := Owner{UserID: "usr_p", SID: "sid3"}
	login(p, "P1", now)
	login(p, "P2", later)
	if s.KeepOlder("usr_p", "sid3", "P1", later) {
		t.Fatal("kept a session nobody uses")
	}
	defer s.TunnelOpened([]string{"P1"})()
	if s.KeepOlder("usr_p", "sid3", "P1", later) {
		t.Fatal("the same sign-in was used twice")
	}

	// A newer sign-in of somebody else, or of this user in another browser, excuses nothing.
	q := Owner{UserID: "usr_q", SID: "sid4"}
	login(q, "Q1", later)
	defer s.TunnelOpened([]string{"Q1"})()
	login(Owner{UserID: "usr_q", SID: "sid5"}, "Q2", later)
	login(Owner{UserID: "usr_r", SID: "sid4"}, "R1", later)
	if s.KeepOlder("usr_q", "sid4", "Q1", later) {
		t.Fatal("kept because of another browser's or another user's sign-in")
	}

	// Two sessions opened almost together: both requests come after both sign-ins, in either order.
	for i := range 40 {
		o := Owner{UserID: "usr_m", SID: fmt.Sprintf("m%d", i)}
		a, b, c := fmt.Sprintf("MA%d", i), fmt.Sprintf("MB%d", i), fmt.Sprintf("MC%d", i)
		login(o, a, later)
		login(o, b, later)
		login(o, c, later)
		if i%2 == 1 {
			a, b = b, a
		}
		if !s.KeepOlder(o.UserID, o.SID, a, later) || !s.KeepOlder(o.UserID, o.SID, b, later) {
			t.Fatalf("round %d: one of two older sessions was not kept", i)
		}
	}

	// A kept session is still ended by its time limit.
	login(q, "Q3", later)
	if !s.KeepOlder("usr_q", "sid4", "Q1", later) {
		t.Fatal("not kept")
	}
	s.Expire(context.Background(), func(o Owner, _ time.Time, _ bool) string {
		if o.SID == "sid4" {
			return "absolute_timeout"
		}
		return ""
	})
	if !rec.has("Q1") || !s.Stale([]string{"Q1"})["Q1"] {
		t.Fatal("a kept session outlived its time limit")
	}
}
