package guac

// @feature:sessions

import (
	"context"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

// Guacamole's web app moves every file through its REST stream resource:
// an upload POSTs the file (in chunks) to it, a download GETs it.
func TestStreamTransfer(t *testing.T) {
	for _, c := range []struct {
		method, path string
		ok           bool
		dir, name    string
		index        int
	}{
		{"POST", "/guacamole/api/session/tunnels/abc-1/streams/3/report%20Q4.pdf", true, Upload, "report Q4.pdf", 3},
		{"GET", "/guacamole/api/session/tunnels/abc-1/streams/0/notes.txt?token=x", true, Download, "notes.txt", 0},
		{"GET", "/guacamole/api/session/tunnels/abc-1/streams/0/", false, "", "", 0},
		{"GET", "/guacamole/api/session/tunnels/abc-1/streams/x/notes.txt", false, "", "", 0},
		{"PUT", "/guacamole/api/session/tunnels/abc-1/streams/1/f", false, "", "", 0},
		{"GET", "/guacamole/api/session/tunnels/abc-1/streams/1/f;jsessionid=1", false, "", "", 0},
		{"GET", "/guacamole/api/session/tunnels/abc-1", false, "", "", 0},
		{"GET", "/other/api/session/tunnels/abc-1/streams/1/f", false, "", "", 0},
	} {
		r := httptest.NewRequest(c.method, c.path, nil)
		tr, ok := StreamTransfer(r, "/guacamole")
		if ok != c.ok || ok && (tr.Direction != c.dir || tr.Name != c.name || tr.Index != c.index || tr.Tunnel != "abc-1") {
			t.Errorf("%s %s: %+v %v", c.method, c.path, tr, ok)
		}
	}
}

// A token remembers the connections of the blob it was redeemed for, so a
// transfer through it can be tied to the device's session.
func TestTokenRemembersItsConnections(t *testing.T) {
	s, _, key := newRegistry(t)
	now := time.Now()
	blob, _ := Seal(key, AuthData{Username: "a@example.com", Expires: Expiry(now, time.Minute),
		Connections: map[string]Connection{"Ada laptop": {Protocol: "rdp", ID: "gcn_1"}, "Shared": {Join: "gcn_2"}}})
	if _, err := s.Redeem("usr_a", "a@example.com", blob, now); err != nil {
		t.Fatal(err)
	}
	if !s.Redeemed(context.Background(), Owner{UserID: "usr_a", SID: "s1"}, blob, "tok_1", []byte(`{"authToken":"tok_1"}`), now) {
		t.Fatal("not bound")
	}
	got := s.Connections("tok_1")
	slices.Sort(got)
	if !slices.Equal(got, []string{"gcn_1", "gcn_2"}) {
		t.Fatalf("connections %v", got)
	}
	// A re-authentication that yields another token keeps them.
	if !s.Bind(context.Background(), "tok_2", Owner{UserID: "usr_a", SID: "s1"}, 0, []string{"tok_1"}, now) {
		t.Fatal("re-auth not bound")
	}
	if got := s.Connections("tok_2"); len(got) != 2 {
		t.Fatalf("re-auth connections %v", got)
	}
	if s.Connections("tok_unknown") != nil {
		t.Fatal("unknown token has connections")
	}
}

func uploadRegistry(t *testing.T) (*Sessions, time.Time) {
	t.Helper()
	s, _, key := newRegistry(t)
	now := time.Now()
	blob, _ := Seal(key, AuthData{Username: "a@example.com", Expires: Expiry(now, time.Minute)})
	_, _ = s.Redeem("usr_a", "a@example.com", blob, now)
	s.Redeemed(context.Background(), Owner{UserID: "usr_a", SID: "s1"}, blob, "tok", nil, now)
	return s, now
}

// The full chunks of one upload count once; a short chunk ends the file, so
// the next POST on that index (Guacamole reuses stream indexes) is a new
// upload, and the totals of each are reported.
func TestUploadChunkEndsAtAShortChunk(t *testing.T) {
	s, now := uploadRegistry(t)
	f := Transfer{Direction: Upload, Tunnel: "t", Index: 3, Name: "a.bin"}
	if u := s.UploadChunk("tok", f, UploadChunkSize, now, true); !u.Start || u.End != nil || len(u.Closed) != 0 {
		t.Fatalf("first chunk: %+v", u)
	}
	if u := s.UploadChunk("tok", f, UploadChunkSize, now.Add(time.Second), true); u.Start || u.End != nil {
		t.Fatalf("second full chunk: %+v", u)
	}
	u := s.UploadChunk("tok", f, 10, now.Add(2*time.Second), true)
	if u.Start || u.End == nil || u.End.Chunks != 3 || u.End.Bytes != 2*UploadChunkSize+10 || !u.End.Complete || u.End.Reason != EndComplete {
		t.Fatalf("short chunk: %+v %+v", u, u.End)
	}
	// The same label right after: a new file, one record with its totals.
	u = s.UploadChunk("tok", f, 5, now.Add(3*time.Second), true)
	if !u.Start || u.End == nil || u.End.Chunks != 1 || u.End.Bytes != 5 {
		t.Fatalf("next file on the index: %+v", u)
	}
	if u := s.UploadChunk("tok", f, 0, now.Add(4*time.Second), true); !u.Start || u.End == nil { // an empty file
		t.Fatalf("empty file: %+v", u)
	}
}

// One record covers at most uploadSpan from its FIRST chunk, however the
// chunks keep coming; then it is closed with its totals and a new one opens.
func TestUploadChunkWindowIsCappedFromTheFirstChunk(t *testing.T) {
	s, now := uploadRegistry(t)
	f := Transfer{Direction: Upload, Tunnel: "t", Index: 3, Name: "a.bin"}
	var closed []UploadTotals
	starts := 0
	for at := now; at.Sub(now) < uploadSpan+time.Minute; at = at.Add(30 * time.Second) { // never idle
		u := s.UploadChunk("tok", f, UploadChunkSize, at, true)
		if u.Start {
			starts++
		}
		closed = append(closed, u.Closed...)
	}
	if starts != 2 || len(closed) != 1 || closed[0].Reason != EndWindow || closed[0].Complete || closed[0].Chunks != int(uploadSpan/(30*time.Second)) {
		t.Fatalf("starts %d closed %+v", starts, closed)
	}
}

// Failed chunks are reported (the caller throttles them), never renew the
// window, and end the upload they belong to, with its totals.
func TestUploadChunkFailures(t *testing.T) {
	s, now := uploadRegistry(t)
	f := Transfer{Direction: Upload, Tunnel: "t", Index: 3, Name: "a.bin"}
	if u := s.UploadChunk("tok", f, UploadChunkSize, now, false); !u.Start || u.End != nil {
		t.Fatalf("failed first chunk: %+v", u)
	}
	if u := s.UploadChunk("tok", f, UploadChunkSize, now.Add(time.Second), true); !u.Start {
		t.Fatal("the upload that worked after a failure was not reported")
	}
	u := s.UploadChunk("tok", f, UploadChunkSize, now.Add(2*time.Second), false)
	if !u.Start || u.End == nil || u.End.Reason != EndFailed || u.End.Chunks != 1 || u.End.Complete {
		t.Fatalf("failure during an upload: %+v %+v", u, u.End)
	}
	// Idle: a stream unused for uploadIdle is closed when the token is next used.
	s.UploadChunk("tok", f, UploadChunkSize, now.Add(3*time.Second), true)
	g := Transfer{Direction: Upload, Tunnel: "t", Index: 4, Name: "b.bin"}
	u = s.UploadChunk("tok", g, UploadChunkSize, now.Add(3*time.Second+uploadIdle), true)
	if !u.Start || len(u.Closed) != 1 || u.Closed[0].Reason != EndIdle || u.Closed[0].Name != "a.bin" {
		t.Fatalf("idle stream: %+v", u)
	}
	evicted := 0
	for i := range 200 { // bounded; the streams forgotten are reported closed
		evicted += len(s.UploadChunk("tok", Transfer{Tunnel: "t", Index: 100 + i, Name: "x"}, UploadChunkSize, now.Add(4*time.Minute), true).Closed)
	}
	s.mu.Lock()
	n := len(s.tokens["tok"].uploads)
	s.mu.Unlock()
	if n > maxUploadStreams || evicted == 0 {
		t.Fatalf("%d upload streams remembered, %d reported closed", n, evicted)
	}
	if u := s.UploadChunk("tok_unknown", f, 1, now, true); !u.Start {
		t.Fatal("unknown token not reported")
	}
}

func TestAmbiguousStreamPath(t *testing.T) {
	b := "/guacamole/api/session/tunnels/abc/"
	for p, want := range map[string]bool{
		b + "streams/3/f.bin":   false,
		b + "streams/%33/f.bin": true,
		b + "streams/+3/f.bin":  true,
		b + "%73treams/3/f.bin": true,
		b + "STREAMS/3/f.bin":   true,
		b + "streams//3/f.bin":  true,
		b + "/streams/3/f.bin":  true,
		b + "streams/3/f.bin/":  true,
		b + "streams/3/f;x/":    true,
		b + "streams;x/3/f.bin": true,
		// A path parameter on any segment before the stream's, the base included.
		"/guacamole/api;x/session/tunnels/abc/streams/3/f.bin": true,
		"/guacamole/api/session;x/tunnels/abc/streams/3/f.bin": true,
		"/guacamole/api/session/tunnels;x/abc/streams/3/f.bin": true,
		"/guacamole;x/api/session/tunnels/abc/streams/3/f.bin": true,
		"/guacamole/API/session/tunnels/abc/streams/3/f.bin":   true,
		"/guacamole/api/session/tunnels/abc;x/streams/3/f.bin": true,
		"/guacamole/api%3bx/session/tunnels/abc/streams/3/f":   true,
		b + "protocol":                               false,
		"/guacamole/api/tokens":                      false,
		"/other/api/session/tunnels/abc/streams/x/f": false,
	} {
		r := httptest.NewRequest("GET", "http://h"+p, nil)
		if got := AmbiguousStreamPath(r, "/guacamole"); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
	if !AmbiguousStreamPath(httptest.NewRequest("PUT", b+"streams/3/f.bin", nil), "/guacamole") {
		t.Error("PUT on a stream not refused")
	}
}

// A chunk that failed after bytes were forwarded adds them to the upload it
// closes.
func TestUploadChunkFailedChunkCountsItsBytes(t *testing.T) {
	s, now := uploadRegistry(t)
	f := Transfer{Direction: Upload, Tunnel: "t", Index: 3, Name: "a.bin"}
	s.UploadChunk("tok", f, UploadChunkSize, now, true)
	u := s.UploadChunk("tok", f, 100, now.Add(time.Second), false)
	if u.End == nil || u.End.Bytes != UploadChunkSize+100 || u.End.Chunks != 1 {
		t.Fatalf("closed: %+v", u.End)
	}
}

// Uploads still open when their token is forgotten (revoked, expired,
// pruned, evicted) are handed back as ended; idle and over-span ones are
// closed by the sweep without any further use of the token.
func TestUploadEndsWithoutFurtherUse(t *testing.T) {
	s, now := uploadRegistry(t)
	f := Transfer{Direction: Upload, Tunnel: "t", Index: 3, Name: "a.bin"}
	s.UploadChunk("tok", f, UploadChunkSize, now, true)
	if got := s.TakeUploadEnds(now.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("an upload still going was closed: %+v", got)
	}
	got := s.TakeUploadEnds(now.Add(uploadIdle))
	if len(got) != 1 || got[0].Reason != EndIdle || got[0].UserID != "usr_a" || got[0].Bytes != UploadChunkSize {
		t.Fatalf("idle: %+v", got)
	}
	s.UploadChunk("tok", f, UploadChunkSize, now.Add(3*time.Minute), true)
	if n := s.Revoke(context.Background(), "usr_a"); n != 1 {
		t.Fatalf("revoked %d", n)
	}
	got = s.TakeUploadEnds(now.Add(3 * time.Minute))
	if len(got) != 1 || got[0].Reason != EndSessionEnded || got[0].Chunks != 1 || got[0].Name != "a.bin" {
		t.Fatalf("revoked: %+v", got)
	}
	if got := s.TakeUploadEnds(now.Add(4 * time.Minute)); len(got) != 0 {
		t.Fatalf("handed back twice: %+v", got)
	}

	// Expire and the idle prune hand back theirs too.
	s2, now2 := uploadRegistry(t)
	s2.UploadChunk("tok", f, UploadChunkSize, now2, true)
	s2.Expire(context.Background(), func(Owner, time.Time, bool) string { return "idle_timeout" })
	if got := s2.TakeUploadEnds(now2); len(got) != 1 || got[0].Reason != EndSessionEnded {
		t.Fatalf("expired: %+v", got)
	}
	s3, now3 := uploadRegistry(t)
	s3.UploadChunk("tok", f, UploadChunkSize, now3, true)
	s3.mu.Lock()
	s3.pruneLocked(now3.Add(maxTokenIdle + time.Minute))
	s3.mu.Unlock()
	if got := s3.TakeUploadEnds(now3); len(got) != 1 || got[0].Reason != EndSessionEnded {
		t.Fatalf("pruned: %+v", got)
	}
}

// A revocation takes only the revoked user's ended uploads: another user's
// idle upload is left to the expiry job's sweep.
func TestUserUploadEndsAreOnlyThatUsers(t *testing.T) {
	s, _, key := newRegistry(t)
	now := time.Now()
	for _, u := range []string{"a", "b"} {
		blob, _ := Seal(key, AuthData{Username: u + "@example.com", Expires: Expiry(now, time.Minute)})
		_, _ = s.Redeem("usr_"+u, u+"@example.com", blob, now)
		s.Redeemed(context.Background(), Owner{UserID: "usr_" + u, SID: "s_" + u}, blob, "tok_"+u, nil, now)
		s.UploadChunk("tok_"+u, Transfer{Direction: Upload, Tunnel: "t", Index: 1, Name: u + ".bin"}, UploadChunkSize, now, true)
	}
	s.Revoke(context.Background(), "usr_a")
	got := s.TakeUserUploadEnds("usr_a")
	if len(got) != 1 || got[0].UserID != "usr_a" {
		t.Fatalf("revoked user's ends: %+v", got)
	}
	if got := s.TakeUploadEnds(now.Add(uploadIdle)); len(got) != 1 || got[0].UserID != "usr_b" || got[0].Reason != EndIdle {
		t.Fatalf("the sweep: %+v", got)
	}
}
