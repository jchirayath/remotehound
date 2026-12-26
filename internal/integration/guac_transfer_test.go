package integration

// @kind:integration
// @feature:sessions @feature:audit

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/guac"
	"github.com/jchirayath/remotehound/internal/model"
)

func transfers(h *harness) []audit.Event {
	evs, _ := h.app.Audit.List(audit.Query{Event: "session.file_transfer", Limit: 500})
	return evs
}

// waitTransfers waits up to 3 s for n records: a download's is written once
// the proxy has returned, which can be just after the client read the end.
func waitTransfers(h *harness, n int) []audit.Event {
	evs := transfers(h)
	for i := 0; i < 300 && len(evs) < n; i++ {
		time.Sleep(10 * time.Millisecond)
		evs = transfers(h)
	}
	return evs
}

// Files moved inside a remote session go through Guacamole's stream resource,
// which the /guacamole proxy sees: each upload (once, however many chunks)
// and each download is audited with its direction, file name (a keyed hash
// after 90 days), size when known, the person and the device.
func TestGuacamoleFileTransfersAreAudited(t *testing.T) {
	fg := newFakeGuac(t)
	h := startWith(t, map[string]string{"RH_GUAC_URL": fg.srv.URL + "/guacamole"})
	admin := myID(h)
	now := time.Now().UTC()
	if err := h.app.Store.Update(func(st *model.State) error {
		st.Devices["dev_xfer"] = &model.Device{Meta: model.Meta{ID: "dev_xfer", Version: 1, CreatedAt: now}, Name: "Ada laptop"}
		st.Sessions["ses_xfer"] = &model.Session{Meta: model.Meta{ID: "ses_xfer", Version: 1, CreatedAt: now}, DeviceID: "dev_xfer", Service: "rdp",
			UserID: admin, GuacConnID: "gcn_xfer", StartedAt: now, Shares: []model.Share{}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	blob, err := guac.Seal(guacKey(t, h), guac.AuthData{Username: "dev@localhost", Expires: guac.Expiry(time.Now(), time.Minute),
		Connections: map[string]guac.Connection{"Ada laptop": {Join: "gcn_xfer"}}})
	if err != nil {
		t.Fatal(err)
	}
	code, tok := redeem(t, h, blob)
	if code != 200 || tok == "" {
		t.Fatalf("redeem: %d", code)
	}
	send := func(as *harness, method, path, body string) int {
		t.Helper()
		req, _ := http.NewRequest(method, h.srv.URL+path, strings.NewReader(body))
		resp, err := as.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	stream := "/guacamole/api/session/tunnels/0f9c1d2e-aaaa-bbbb-cccc-1234567890ab/streams/"
	// A file that fits in one chunk: one record, with its size.
	if c := send(h, "POST", stream+"3/plan%20B.docx?token="+tok, "first-chunk"); c != 204 {
		t.Fatalf("upload chunk: %d", c)
	}
	if c := send(h, "GET", stream+"4/report.pdf?token="+tok, ""); c != 200 {
		t.Fatalf("download: %d", c)
	}
	evs := waitTransfers(h, 2)
	if len(evs) != 2 {
		t.Fatalf("transfer records: %d %+v", len(evs), evs)
	}
	down, up := evs[0], evs[1]
	if up.Attrs["direction"] != "upload" || up.Attrs["file_name"] != "plan B.docx" || up.Resource != "device:dev_xfer" ||
		up.Attrs["session_id"] != "ses_xfer" || up.UserID != admin || up.Outcome != audit.Success || up.Attrs["bytes"] != int64(len("first-chunk")) {
		t.Fatalf("upload record: %+v", up)
	}
	if down.Attrs["direction"] != "download" || down.Attrs["file_name"] != "report.pdf" || down.Attrs["bytes"] != int64(len("DOWNLOADED-BYTES")) || down.Resource != "device:dev_xfer" {
		t.Fatalf("download record: %+v", down)
	}
	for _, e := range evs {
		if len(e.Redact) != 1 || e.Redact[0].Attr != "file_name" || e.Redact[0].At.Sub(e.Timestamp) < 89*24*time.Hour || e.Redact[0].At.Sub(e.Timestamp) > 91*24*time.Hour {
			t.Fatalf("file name not scheduled for redaction after 90 days: %+v", e.Redact)
		}
	}
	// After 90 days the names are keyed hashes; the chain still verifies.
	if n, err := h.app.Audit.RedactDue(time.Now().Add(91 * 24 * time.Hour)); err != nil || n < 2 {
		t.Fatalf("RedactDue: %d %v", n, err)
	}
	if s, _ := transfers(h)[0].Attrs["file_name"].(string); !strings.HasPrefix(s, audit.RedactedPrefix) {
		t.Fatalf("file name kept: %v", s)
	}
	if _, err := h.app.Audit.Verify(); err != nil {
		t.Fatal(err)
	}

	// Denied path: someone else using the token is refused before Guacamole
	// and no transfer is recorded.
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator"}, 201, &u)
	op := h.as(u.Data.ID)
	if c := send(op, "GET", stream+"5/other.pdf?token="+tok, ""); c != 403 {
		t.Fatalf("cross-user download: %d", c)
	}
	if c := send(op, "POST", stream+"6/other.bin?token="+tok, "x"); c != 403 {
		t.Fatalf("cross-user upload: %d", c)
	}
	if n := len(waitTransfers(h, 3)); n != 2 {
		t.Fatalf("refused transfers recorded: %d", n)
	}

	// A token whose blob names no known session: recorded without a device.
	_, tok2 := redeem(t, h, sealFor(t, h, "dev@localhost"))
	if c := send(h, "POST", stream+"1/x.bin?token="+tok2, "x"); c != 204 {
		t.Fatalf("upload: %d", c)
	}
	if e := waitTransfers(h, 3)[0]; e.Resource != "" || e.Attrs["file_name"] != "x.bin" {
		t.Fatalf("record without a device: %+v", e)
	}
}

// transferEnv: a signed-in admin with a Guacamole token, and a sender.
func transferEnv(t *testing.T) (*harness, string, func(method, path, body string) int) {
	t.Helper()
	h, tok, send, _ := transferEnvWith(t)
	return h, tok, send
}

func transferEnvWith(t *testing.T) (*harness, string, func(method, path, body string) int, *fakeGuac) {
	t.Helper()
	fg := newFakeGuac(t)
	h := startWith(t, map[string]string{"RH_GUAC_URL": fg.srv.URL + "/guacamole"})
	_, tok := redeem(t, h, sealFor(t, h, "dev@localhost"))
	if tok == "" {
		t.Fatal("no token")
	}
	send := func(method, path, body string) int {
		t.Helper()
		req, _ := http.NewRequest(method, h.srv.URL+path, strings.NewReader(body))
		req.URL.Opaque = "" // keep the path exactly as written below
		resp, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	return h, tok, send, fg
}

const xferStream = "/guacamole/api/session/tunnels/0f9c1d2e-aaaa-bbbb-cccc-1234567890ab/streams/"

// A download the client abandons midway is still recorded, as aborted,
// with the bytes sent so far.
func TestGuacamoleAbortedDownloadIsAudited(t *testing.T) {
	h, tok, _ := transferEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", h.srv.URL+xferStream+"2/slow.bin?token="+tok, nil)
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(resp.Body, buf); err != nil || string(buf) != "PARTIAL" {
		t.Fatalf("first bytes: %q %v", buf, err)
	}
	cancel()
	resp.Body.Close()
	var evs []audit.Event
	for i := 0; i < 300 && len(evs) == 0; i++ {
		time.Sleep(10 * time.Millisecond)
		evs = transfers(h)
	}
	if len(evs) != 1 {
		t.Fatalf("aborted download not recorded: %d", len(evs))
	}
	if e := evs[0]; e.Attrs["aborted"] != true || e.Attrs["bytes"] != int64(7) || e.Attrs["file_name"] != "slow.bin" || e.Outcome != audit.Failure {
		t.Fatalf("record: %+v", e)
	}
}

// A refused first chunk does not hide the upload that then works: the
// failure and the success are each recorded, later chunks are not, and
// repeated failures on one stream are throttled.
func TestGuacamoleFailedChunkDoesNotHideTheUpload(t *testing.T) {
	h, tok, send := transferEnv(t)
	up := xferStream + "3/a.bin?token=" + tok
	if c := send("POST", up, "FAIL"); c != 500 {
		t.Fatalf("failing chunk: %d", c)
	}
	for range 2 { // full chunks: the file goes on
		if c := send("POST", up, fullChunk); c != 204 {
			t.Fatalf("chunk: %d", c)
		}
	}
	evs := waitTransfers(h, 2)
	if len(evs) != 2 || evs[1].Outcome != audit.Failure || evs[0].Outcome != audit.Success || evs[0].Attrs["part"] != "start" {
		t.Fatalf("records: %+v", evs)
	}
	for range 10 {
		send("POST", xferStream+"4/b.bin?token="+tok, "FAIL")
	}
	fails := 0
	for _, e := range transfers(h) {
		if e.Outcome == audit.Failure {
			fails++
		}
	}
	if fails != 2 {
		t.Fatalf("failure records not throttled: %d", fails)
	}
}

// Spellings of a stream path that Guacamole's container may still route to
// the stream resource, but that are not its exact form, are refused before
// anything is forwarded (fail closed: a transfer is never served unaudited).
func TestGuacamoleNearMissStreamPathsAreRefused(t *testing.T) {
	h, tok, send := transferEnv(t)
	base := "/guacamole/api/session/tunnels/0f9c1d2e-aaaa-bbbb-cccc-1234567890ab/"
	for _, p := range []string{
		base + "streams/%33/f.bin",
		base + "streams/+3/f.bin",
		base + "%73treams/3/f.bin",
		base + "streams//3/f.bin",
		base + "/streams/3/f.bin",
		"/guacamole/api/session/tunnels//0f9c1d2e/streams/3/f.bin",
		base + "streams/3/f.bin;x=1",
		base + "streams/3/f.bin/",
		base + "STREAMS/3/f.bin",
		// A path parameter on a segment before the tunnel's.
		"/guacamole/api;x/session/tunnels/0f9c1d2e/streams/3/f.bin",
		"/guacamole/api/session;x/tunnels/0f9c1d2e/streams/3/f.bin",
		"/guacamole/api/session/tunnels;x/0f9c1d2e/streams/3/f.bin",
	} {
		for _, m := range []string{"GET", "POST"} {
			c := send(m, p+"?token="+tok, "x")
			// An empty segment: the router itself redirects to the cleaned
			// path (the exact form, which is audited) before the gate.
			if c != 403 && !(c == 307 && strings.Contains(p, "//")) {
				t.Errorf("%s %s: %d, want 403", m, p, c)
			}
		}
	}
	if n := len(transfers(h)); n != 0 {
		t.Fatalf("near-miss paths recorded as transfers: %d", n)
	}
	// The exact form still works.
	if c := send("GET", base+"streams/3/f.bin?token="+tok, ""); c != 200 {
		t.Fatalf("exact form: %d", c)
	}
}

// Aborted downloads that moved data are never throttled away: each one on
// the same stream is recorded.
func TestGuacamoleRepeatedAbortedDownloadsAreAllAudited(t *testing.T) {
	h, tok, _ := transferEnv(t)
	for i := range 3 {
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, "GET", h.srv.URL+xferStream+"2/slow.bin?token="+tok, nil)
		resp, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 7)
		if _, err := io.ReadFull(resp.Body, buf); err != nil {
			t.Fatal(err)
		}
		cancel()
		resp.Body.Close()
		if evs := waitTransfers(h, i+1); len(evs) != i+1 {
			t.Fatalf("aborted download %d not recorded (%d records)", i+1, len(evs))
		}
	}
	for _, e := range transfers(h) {
		if e.Attrs["aborted"] != true || e.Attrs["bytes"] != int64(7) {
			t.Fatalf("record: %+v", e.Attrs)
		}
	}
}

// Failing downloads answered with an error page (a body, but no file) are
// throttled like any failure: one record per stream a minute.
func TestGuacamoleFailingDownloadsWithABodyAreThrottled(t *testing.T) {
	h, tok, send := transferEnv(t)
	for range 10 {
		if c := send("GET", xferStream+"5/missing.bin?token="+tok, ""); c != 404 {
			t.Fatalf("missing: %d", c)
		}
		if c := send("GET", xferStream+"6/broken.bin?token="+tok, ""); c != 500 {
			t.Fatalf("broken: %d", c)
		}
	}
	evs := waitTransfers(h, 3)
	if len(evs) != 2 {
		t.Fatalf("records: %d, want one per stream", len(evs))
	}
	for _, e := range evs {
		if e.Outcome != audit.Failure || e.Attrs["bytes"] != nil {
			t.Fatalf("record: %+v", e.Attrs)
		}
	}
}

// A transfer just after its session ended (the session is in the history
// then) is still put on the session's device: the state is read first, then
// the history, newest first.
func TestTransferAfterTheSessionEndedKeepsItsDevice(t *testing.T) {
	fg := newFakeGuac(t)
	h := startWith(t, map[string]string{"RH_GUAC_URL": fg.srv.URL + "/guacamole"})
	admin := myID(h)
	now := time.Now().UTC()
	if err := h.app.Store.Update(func(st *model.State) error {
		st.Devices["dev_xfer"] = &model.Device{Meta: model.Meta{ID: "dev_xfer", Version: 1, CreatedAt: now}, Name: "Ada laptop"}
		st.Sessions["ses_xfer"] = &model.Session{Meta: model.Meta{ID: "ses_xfer", Version: 1, CreatedAt: now}, DeviceID: "dev_xfer", Service: "rdp",
			UserID: admin, GuacConnID: "gcn_xfer", StartedAt: now, Shares: []model.Share{}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	blob, err := guac.Seal(guacKey(t, h), guac.AuthData{Username: "dev@localhost", Expires: guac.Expiry(time.Now(), time.Minute),
		Connections: map[string]guac.Connection{"Ada laptop": {Join: "gcn_xfer"}}})
	if err != nil {
		t.Fatal(err)
	}
	code, tok := redeem(t, h, blob)
	if code != 200 || tok == "" {
		t.Fatalf("redeem: %d", code)
	}
	h.app.Devices.SessionClosed("ses_xfer", 1, 2) // ends: moves to the history
	req, _ := http.NewRequest("POST", h.srv.URL+xferStream+"3/late.txt?token="+tok, strings.NewReader("x"))
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	evs := waitTransfers(h, 1)
	if len(evs) != 1 || evs[0].Resource != "device:dev_xfer" || evs[0].Attrs["session_id"] != "ses_xfer" {
		t.Fatalf("transfer after the end: %d %+v", resp.StatusCode, evs)
	}
}

// fullChunk: a chunk of the size Guacamole's web app sends for all but the
// last part of a file.
var fullChunk = strings.Repeat("x", guac.UploadChunkSize)

// An upload is closed by its short last chunk with its totals; the next file
// on the same stream index (Guacamole reuses them) is a new record, and the
// file name is marked as the client's.
func TestGuacamoleUploadTotalsAndReusedIndex(t *testing.T) {
	h, tok, send := transferEnv(t)
	up := xferStream + "3/big.iso?token=" + tok
	for _, b := range []string{fullChunk, fullChunk, "tail"} {
		if c := send("POST", up, b); c != 204 {
			t.Fatalf("chunk: %d", c)
		}
	}
	evs := waitTransfers(h, 2)
	if len(evs) != 2 {
		t.Fatalf("records: %d", len(evs))
	}
	end, start := evs[0], evs[1]
	if start.Attrs["part"] != "start" || start.Attrs["file_name_source"] != "client" || start.Attrs["bytes"] != nil {
		t.Fatalf("start: %+v", start.Attrs)
	}
	if end.Attrs["part"] != "end" || end.Attrs["chunks"] != int64(3) || end.Attrs["bytes"] != int64(2*guac.UploadChunkSize+4) ||
		end.Attrs["complete"] != true || end.Attrs["reason"] != "complete" || end.Attrs["file_name"] != "big.iso" || end.Outcome != audit.Success {
		t.Fatalf("end: %+v", end.Attrs)
	}
	// The same label again: another file, one record (it fits in one chunk).
	if c := send("POST", up, "small"); c != 204 {
		t.Fatalf("chunk: %d", c)
	}
	evs = waitTransfers(h, 3)
	if len(evs) != 3 || evs[0].Attrs["part"] != "whole" || evs[0].Attrs["bytes"] != int64(5) || evs[0].Attrs["chunks"] != int64(1) {
		t.Fatalf("next file: %d %+v", len(evs), evs[0].Attrs)
	}
}

// A failed chunk in the middle of an upload closes it with its totals, a
// failure, and is not throttled away (the upload had moved data).
func TestGuacamoleUploadFailingMidwayIsClosed(t *testing.T) {
	h, tok, send := transferEnv(t)
	up := xferStream + "3/a.bin?token=" + tok
	send("POST", up, fullChunk)
	if c := send("POST", up, "FAIL"); c != 500 {
		t.Fatalf("failing chunk: %d", c)
	}
	evs := waitTransfers(h, 2)
	if len(evs) != 2 {
		t.Fatalf("records: %d", len(evs))
	}
	if e := evs[0]; e.Outcome != audit.Failure || e.Attrs["reason"] != "failed" || e.Attrs["chunks"] != int64(1) ||
		e.Attrs["bytes"] != int64(guac.UploadChunkSize+4) || e.Attrs["bytes_sent"] != int64(4) || e.Attrs["status"] != 500 {
		t.Fatalf("failure: %+v", e.Attrs)
	}
}

// An informational answer (103 Early Hints) before the real one does not
// make a failing download look like a success.
func TestGuacamoleDownloadAfterAnInformationalAnswer(t *testing.T) {
	h, tok, send := transferEnv(t)
	if c := send("GET", xferStream+"7/early.bin?token="+tok, ""); c != 500 {
		t.Fatalf("early: %d", c)
	}
	evs := waitTransfers(h, 1)
	if len(evs) != 1 || evs[0].Outcome != audit.Failure || evs[0].Attrs["status"] != 500 {
		t.Fatalf("records: %+v", evs)
	}
}

// Upload chunks the client abandons after Guacamole read some of their bytes
// moved data: each is recorded (never throttled), with bytes_sent.
func TestGuacamoleAbortedUploadChunksAreAllAudited(t *testing.T) {
	h, tok, _, fg := transferEnvWith(t)
	for i := range 3 {
		ctx, cancel := context.WithCancel(context.Background())
		pr, pw := io.Pipe()
		req, _ := http.NewRequestWithContext(ctx, "POST", h.srv.URL+xferStream+"8/slowup.bin?token="+tok, pr)
		req.ContentLength = guac.UploadChunkSize
		done := make(chan struct{})
		go func() {
			defer close(done)
			if resp, err := h.client.Do(req); err == nil {
				resp.Body.Close()
			}
		}()
		_, _ = pw.Write([]byte("DATA"))
		for j := 0; j < 300; j++ {
			fg.mu.Lock()
			n := fg.slowUp
			fg.mu.Unlock()
			if n > i {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		pw.CloseWithError(context.Canceled)
		<-done
		if evs := waitTransfers(h, i+1); len(evs) != i+1 {
			t.Fatalf("aborted upload chunk %d not recorded (%d records)", i+1, len(evs))
		}
	}
	for _, e := range transfers(h) {
		if e.Attrs["aborted"] != true || e.Attrs["bytes_sent"] != int64(4) || e.Outcome != audit.Failure {
			t.Fatalf("record: %+v", e.Attrs)
		}
	}
}

// An upload whose Guacamole session ends (here: Sign out) is closed with
// its totals, reason session_ended, the person as actor.
func TestGuacamoleUploadClosedWhenTheSessionEnds(t *testing.T) {
	h, tok, send := transferEnv(t)
	if c := send("POST", xferStream+"3/big.iso?token="+tok, fullChunk); c != 204 {
		t.Fatalf("chunk: %d", c)
	}
	me := myID(h)
	h.do("POST", "/auth/logout", nil, 204, nil)
	evs := waitTransfers(h, 2)
	if len(evs) != 2 {
		t.Fatalf("records: %d", len(evs))
	}
	if e := evs[0]; e.Attrs["part"] != "end" || e.Attrs["reason"] != "session_ended" || e.Attrs["chunks"] != int64(1) ||
		e.Attrs["bytes"] != int64(guac.UploadChunkSize) || e.UserID != me || e.Attrs["file_name"] != "big.iso" {
		t.Fatalf("end: %+v %s", e.Attrs, e.UserID)
	}
}

// An upload left idle, its token never used again, is closed by the
// session-expiry job with its totals.
func TestGuacamoleIdleUploadClosedByTheJob(t *testing.T) {
	h, tok, send := transferEnv(t)
	if c := send("POST", xferStream+"3/big.iso?token="+tok, fullChunk); c != 204 {
		t.Fatalf("chunk: %d", c)
	}
	me := myID(h)
	if err := h.app.API.ExpireGuacSessions(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(transfers(h)); n != 1 {
		t.Fatalf("an upload still going was closed: %d records", n)
	}
	h.app.API.Now = func() time.Time { return time.Now().Add(3 * time.Minute) }
	defer func() { h.app.API.Now = nil }()
	if err := h.app.API.ExpireGuacSessions(context.Background()); err != nil {
		t.Fatal(err)
	}
	evs := transfers(h)
	if len(evs) != 2 || evs[0].Attrs["reason"] != "idle" || evs[0].Attrs["bytes"] != int64(guac.UploadChunkSize) || evs[0].UserID != me {
		t.Fatalf("records: %d %+v", len(evs), evs[0].Attrs)
	}
}

// An admin ending user A's access records the end of A's open upload only,
// for A and without the admin's request (address, request ID); user B's
// upload stays open.
func TestGuacamoleRevokeRecordsOnlyThatUsersUploads(t *testing.T) {
	fg := newFakeGuac(t)
	h := startWith(t, map[string]string{"RH_GUAC_URL": fg.srv.URL + "/guacamole"})
	users := map[string]*harness{}
	toks := map[string]string{}
	ids := map[string]string{}
	for _, name := range []string{"a", "b"} {
		var u struct{ Data struct{ ID string } }
		h.do("POST", "/api/v1/users", map[string]any{"email": name + "@example.com", "role": "operator"}, 201, &u)
		as := h.as(u.Data.ID)
		_, tok := redeem(t, as, sealFor(t, h, name+"@example.com"))
		if tok == "" {
			t.Fatalf("no token for %s", name)
		}
		users[name], toks[name], ids[name] = as, tok, u.Data.ID
		req, _ := http.NewRequest("POST", h.srv.URL+xferStream+"3/"+name+".iso?token="+tok, strings.NewReader(fullChunk))
		resp, err := as.client.Do(req)
		if err != nil || resp.StatusCode != 204 {
			t.Fatalf("upload by %s: %v %v", name, err, resp)
		}
		resp.Body.Close()
	}
	waitTransfers(h, 2)
	var cur struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/users/"+ids["a"], nil, 200, &cur)
	h.do("PATCH", "/api/v1/users/"+ids["a"], map[string]any{"disabled": true}, 200, nil, "If-Match", cur.Data.ETag)
	if !fg.waitRevoked(toks["a"]) {
		t.Fatal("A's Guacamole session not ended")
	}
	evs := waitTransfers(h, 3)
	ends := 0
	for _, e := range evs {
		if e.Attrs["part"] != "end" {
			continue
		}
		ends++
		if e.UserID != ids["a"] || e.Attrs["reason"] != "session_ended" || e.RequestID != "" || e.ClientAddress != "" {
			t.Fatalf("end record: user %s request %q address %q %+v", e.UserID, e.RequestID, e.ClientAddress, e.Attrs)
		}
	}
	if ends != 1 {
		t.Fatalf("end records: %d", ends)
	}
}
