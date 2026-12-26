package integration

// @kind:integration
// @feature:sessions @feature:audit

import (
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
	// Two chunks of one upload: one record.
	for _, chunk := range []string{"first-chunk", "second"} {
		if c := send(h, "POST", stream+"3/plan%20B.docx?token="+tok, chunk); c != 204 {
			t.Fatalf("upload chunk: %d", c)
		}
	}
	if c := send(h, "GET", stream+"4/report.pdf?token="+tok, ""); c != 200 {
		t.Fatalf("download: %d", c)
	}
	evs := transfers(h)
	if len(evs) != 2 {
		t.Fatalf("transfer records: %d %+v", len(evs), evs)
	}
	down, up := evs[0], evs[1]
	if up.Attrs["direction"] != "upload" || up.Attrs["file_name"] != "plan B.docx" || up.Resource != "device:dev_xfer" ||
		up.Attrs["session_id"] != "ses_xfer" || up.UserID != admin || up.Outcome != audit.Success {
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
	if n := len(transfers(h)); n != 2 {
		t.Fatalf("refused transfers recorded: %d", n)
	}

	// A token whose blob names no known session: recorded without a device.
	_, tok2 := redeem(t, h, sealFor(t, h, "dev@localhost"))
	if c := send(h, "POST", stream+"1/x.bin?token="+tok2, "x"); c != 204 {
		t.Fatalf("upload: %d", c)
	}
	if e := transfers(h)[0]; e.Resource != "" || e.Attrs["file_name"] != "x.bin" {
		t.Fatalf("record without a device: %+v", e)
	}
}
