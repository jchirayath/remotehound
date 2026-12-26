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

// The chunks of one upload count once; the same stream index reused for
// another file, or after a pause, is a new upload.
func TestFirstChunk(t *testing.T) {
	s, _, key := newRegistry(t)
	now := time.Now()
	blob, _ := Seal(key, AuthData{Username: "a@example.com", Expires: Expiry(now, time.Minute)})
	_, _ = s.Redeem("usr_a", "a@example.com", blob, now)
	s.Redeemed(context.Background(), Owner{UserID: "usr_a", SID: "s1"}, blob, "tok", nil, now)
	f := Transfer{Direction: Upload, Tunnel: "t", Index: 3, Name: "a.bin"}
	if !s.FirstChunk("tok", f, now, true) || s.FirstChunk("tok", f, now.Add(time.Second), true) || s.FirstChunk("tok", f, now.Add(time.Minute), true) {
		t.Fatal("one upload counted more than once")
	}
	g := f
	g.Name = "b.bin"
	if !s.FirstChunk("tok", g, now.Add(time.Minute), true) {
		t.Fatal("another file on the same index not counted")
	}
	if !s.FirstChunk("tok", f, now.Add(4*time.Minute), true) {
		t.Fatal("an upload after a pause not counted")
	}
	for i := range 200 { // bounded
		s.FirstChunk("tok", Transfer{Tunnel: "t", Index: i, Name: "x"}, now, true)
	}
	s.mu.Lock()
	n := len(s.tokens["tok"].uploads)
	s.mu.Unlock()
	if n > maxUploadStreams {
		t.Fatalf("%d upload streams remembered", n)
	}
}

// A failed chunk is audited but does not count as the upload: the next chunk
// that works is audited too, and after it the rest are not.
func TestFirstChunkAfterAFailure(t *testing.T) {
	s, _, key := newRegistry(t)
	now := time.Now()
	blob, _ := Seal(key, AuthData{Username: "a@example.com", Expires: Expiry(now, time.Minute)})
	_, _ = s.Redeem("usr_a", "a@example.com", blob, now)
	s.Redeemed(context.Background(), Owner{UserID: "usr_a", SID: "s1"}, blob, "tok", nil, now)
	f := Transfer{Direction: Upload, Tunnel: "t", Index: 3, Name: "a.bin"}
	if !s.FirstChunk("tok", f, now, false) || !s.FirstChunk("tok", f, now, false) {
		t.Fatal("failed chunks not reported")
	}
	if !s.FirstChunk("tok", f, now.Add(time.Second), true) {
		t.Fatal("the upload that worked after a failure was not reported")
	}
	if s.FirstChunk("tok", f, now.Add(2*time.Second), true) || s.FirstChunk("tok", f, now.Add(3*time.Second), false) {
		t.Fatal("later chunks of a recorded upload reported")
	}
}

func TestAmbiguousStreamPath(t *testing.T) {
	b := "/guacamole/api/session/tunnels/abc/"
	for p, want := range map[string]bool{
		b + "streams/3/f.bin":                        false,
		b + "streams/%33/f.bin":                      true,
		b + "streams/+3/f.bin":                       true,
		b + "%73treams/3/f.bin":                      true,
		b + "STREAMS/3/f.bin":                        true,
		b + "streams//3/f.bin":                       true,
		b + "/streams/3/f.bin":                       true,
		b + "streams/3/f.bin/":                       true,
		b + "streams/3/f;x/":                         true,
		b + "streams;x/3/f.bin":                      true,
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
