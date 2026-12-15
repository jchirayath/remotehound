package integration

// Integrity signals (ADR-0018): each misuse raises its integrity.* audit
// record and an e-mail admins cannot opt out of; the normal path raises none.

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/app"
	"github.com/jchirayath/remotehound/internal/guac"
	"github.com/jchirayath/remotehound/internal/integrity"
)

// integrityMails counts the e-mails whose subject contains part, after
// sending what is queued.
func integrityMails(t *testing.T, h *harness, m *capMailer, part string) int {
	t.Helper()
	if err := h.app.Notifier.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, msg := range m.all() {
		if strings.Contains(msg.subject, part) {
			n++
		}
	}
	return n
}

// @kind:integration @feature:security
// A correctly signed session cookie RemoteHound never issued (RH_SECRET_KEY
// misused) is refused and signaled once; a real sign-in still works.
func TestIntegrityForgedSessionCookieRefused(t *testing.T) {
	h, m := startWithMail(t)
	adminID := myID(h)
	// Forge: sign a cookie with the server's key, bypassing the sign-in.
	rec := httptest.NewRecorder()
	h.app.API.Auth.Sessions.Issue(rec, adminID, 0)
	req, _ := http.NewRequest("GET", h.srv.URL+"/api/v1/me", nil)
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}
	for i := 0; i < 3; i++ { // a browser retries: one signal, not three
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("forged cookie: %d, want 401", resp.StatusCode)
		}
	}
	if n := auditCountOutcome(h, integrity.SessionForged, "failure"); n != 1 {
		t.Fatalf("integrity.session_forged recorded %d times, want 1", n)
	}
	if integrityMails(t, h, m, "Forged sign-in refused") != 1 {
		t.Fatalf("no forged sign-in e-mail: %+v", m.all())
	}
	// The real sign-in (the harness's own) is in the ledger and keeps working.
	h.do("GET", "/api/v1/me", nil, 200, nil)
	// Nobody can opt out of integrity e-mails.
	h.do("PUT", "/api/v1/me/notifications", map[string]any{"off": []string{"integrity"}}, 400, nil)
}

// @kind:integration @feature:security
// A connect link sealed with the Guacamole key but never minted is refused
// and signaled; an expired one, or one that may predate a restart, is not.
func TestIntegrityForgedConnectLinkSignaled(t *testing.T) {
	fg := newFakeGuac(t)
	h := startWith(t, map[string]string{"RH_GUAC_URL": fg.srv.URL + "/guacamole"})
	h.app.API.StartedAt = time.Now().Add(-time.Hour) // past the restart grace
	seal := func(id string, at time.Time) string {
		s, err := guac.Seal(guacKey(t, h), guac.AuthData{Username: "dev@localhost", Expires: guac.Expiry(at, time.Minute),
			Connections: map[string]guac.Connection{"x": {ID: id, Protocol: "ssh"}}})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if code, _ := redeem(t, h, seal("gcn_never_minted", time.Now())); code != 403 {
		t.Fatalf("forged link: %d, want 403", code)
	}
	if n := auditCountOutcome(h, integrity.GuacLinkForged, "failure"); n != 1 {
		t.Fatalf("integrity.guac_link_forged recorded %d times, want 1", n)
	}
	// A forged join link into a session that never existed: signaled too (a
	// join minted here whose session has since gone is not).
	joinBlob, err := guac.Seal(guacKey(t, h), guac.AuthData{Username: "dev@localhost", Expires: guac.Expiry(time.Now(), time.Minute),
		Connections: map[string]guac.Connection{"x": {Join: "$never-joined"}}})
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := redeem(t, h, joinBlob); code != 403 {
		t.Fatalf("forged join: %d, want 403", code)
	}
	if n := auditCountOutcome(h, integrity.GuacLinkForged, "failure"); n != 2 {
		t.Fatalf("forged join: integrity.guac_link_forged recorded %d times, want 2", n)
	}
	// An expired forgery is only a stale link: refused, not signaled.
	if code, _ := redeem(t, h, seal("gcn_old", time.Now().Add(-2*time.Minute))); code != 403 {
		t.Fatalf("expired link: %d, want 403", code)
	}
	// Within the restart grace a link minted before it may still arrive.
	h.app.API.StartedAt = time.Now()
	redeem(t, h, seal("gcn_before_restart", time.Now()))
	if n := auditCountOutcome(h, integrity.GuacLinkForged, "failure"); n != 2 {
		t.Fatalf("an expired link or one within the restart grace was signaled: %d", n)
	}
}

// dialListener connects to a device's tunnel listener the way guacd does.
func dialListener(t *testing.T, h *harness, devID, kind string) {
	t.Helper()
	port := 0
	for _, in := range h.app.Tunnel.Infos() {
		if in.DeviceID != devID {
			continue
		}
		for _, f := range in.Forwards {
			if f.Kind == kind {
				port = f.InternalPort
			}
		}
	}
	if port == 0 {
		t.Fatalf("no listener for %s/%s", devID, kind)
	}
	g, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	_ = g.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.ReadFull(g, make([]byte, 7))
	g.Close()
	time.Sleep(50 * time.Millisecond) // the session is recorded as the connection opens
}

// @kind:integration @feature:security
// A listener connection nobody clicked Connect for, with no session on that
// device in the last 12 hours, is signaled; a reconnect after a real session
// is not; a connection from an address that is not guacd's always is.
func TestIntegrityUnclaimedSessionSignaled(t *testing.T) {
	h := start(t)
	// Set before any tunnel goroutine reads it; flipped later through the atomic.
	var notGuacd atomic.Bool
	realAddrs := h.app.Devices.GuacdAddrs
	h.app.Devices.GuacdAddrs = func() []string {
		if notGuacd.Load() {
			return []string{"10.9.9.9"}
		}
		if realAddrs == nil {
			return nil
		}
		return realAddrs()
	}
	var grp struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Ops"}, 201, &grp)
	devID := enrollOnline(t, h, grp.Data.ID)

	dialListener(t, h, devID, "ssh") // nobody clicked, nobody connected today
	if n := auditCountOutcome(h, integrity.SessionUnclaimed, "failure"); n != 1 {
		t.Fatalf("unclaimed connection signaled %d times, want 1", n)
	}
	// A real Connect, then a connection with no click (Guacamole reconnecting).
	h.do("POST", "/api/v1/devices/"+devID+"/connect", map[string]any{"service": "ssh"}, 200, nil)
	dialListener(t, h, devID, "ssh") // claims the click
	dialListener(t, h, devID, "ssh") // the reconnect
	if n := auditCountOutcome(h, integrity.SessionUnclaimed, "failure"); n != 1 {
		t.Fatalf("a reconnect after a real session was signaled: %d", n)
	}
	// Something other than guacd reaches the listener: signaled even now.
	notGuacd.Store(true)
	dialListener(t, h, devID, "ssh")
	if n := auditCountOutcome(h, integrity.SessionUnclaimed, "failure"); n != 2 {
		t.Fatalf("connection from a non-guacd address: %d signals, want 2", n)
	}
}

// @kind:integration @feature:security
// state.json written by something else while RemoteHound runs: signaled once,
// the edited file kept for inspection; RemoteHound's own writes raise nothing.
func TestIntegrityStateFileEditedWhileRunning(t *testing.T) {
	h := start(t)
	startJobs(t, h)
	path := h.app.Store.Path()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // the same change is reported once
		if err := h.app.Jobs.RunNow(app.StateIntegrityJob); err != nil {
			t.Fatal(err)
		}
		waitAudit(t, h, integrity.StateChanged)
	}
	if n := auditCountOutcome(h, integrity.StateChanged, "failure"); n != 1 {
		t.Fatalf("integrity.state_changed recorded %d times, want 1", n)
	}
	kept, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "state.json.changed-*"))
	if len(kept) != 1 {
		t.Fatalf("edited file not kept: %v", kept)
	}
	// RemoteHound's own next write replaces the file and raises nothing.
	h.do("POST", "/api/v1/groups", map[string]any{"name": "After"}, 201, nil)
	_ = h.app.Jobs.RunNow(app.StateIntegrityJob)
	time.Sleep(100 * time.Millisecond)
	if n := auditCountOutcome(h, integrity.StateChanged, "failure"); n != 1 {
		t.Fatalf("RemoteHound's own write was signaled: %d", n)
	}
}

// @kind:integration @feature:security
// An edited audit log is signaled by the chain check, once per problem.
func TestIntegrityAuditChainBrokenSignaled(t *testing.T) {
	h := start(t)
	startJobs(t, h)
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Ops-integrity"}, 201, nil)
	p := filepath.Join(filepath.Dir(h.app.Store.Path()), "audit.jsonl")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(b), `"group.create"`)
	if i < 0 {
		t.Fatalf("no group.create record to edit in the audit log")
	}
	edited := string(b[:i]) + `"group.creat3"` + string(b[i+len(`"group.create"`):])
	if err := os.WriteFile(p, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	// Two finished runs that both see the break. A RunNow while a run is under
	// way is dropped, so kick until the failure count (idle only) moves.
	failures := func() int {
		for _, s := range h.app.Jobs.Statuses() {
			if s.Name == "audit-verify" && !s.Running {
				return s.ConsecutiveFailures
			}
		}
		return -1
	}
	for run := 0; run < 2; run++ {
		base := -1
		waitFor(t, "audit-verify idle", func() bool { base = failures(); return base >= 0 })
		waitFor(t, "audit-verify run", func() bool {
			if failures() > base {
				return true
			}
			_ = h.app.Jobs.RunNow("audit-verify")
			return false
		})
	}
	waitAudit(t, h, integrity.AuditBroken)
	if n := auditCountOutcome(h, integrity.AuditBroken, "failure"); n != 1 {
		t.Fatalf("integrity.audit_broken recorded %d times, want 1", n)
	}
}

// waitAudit waits (reading the audit file, not the rate-limited API) until
// event has been recorded; jobs run in the background.
func waitAudit(t *testing.T, h *harness, event string) {
	t.Helper()
	p := filepath.Join(filepath.Dir(h.app.Store.Path()), "audit.jsonl")
	waitFor(t, event, func() bool {
		b, _ := os.ReadFile(p)
		return strings.Contains(string(b), `"`+event+`"`)
	})
}

// startJobs runs the background jobs for this test (RunNow only kicks a
// running registry).
func startJobs(t *testing.T, h *harness) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); h.app.Jobs.Wait() })
	h.app.Jobs.Start(ctx)
}
