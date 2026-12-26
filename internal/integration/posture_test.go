// Device posture end to end in-process (ADR-0015): turning checks on in
// Settings makes the security.posture schedule; a device runs it over the real
// tunnel and task login; a report with a finding quarantines the device, which
// then refuses new sessions (connect, share, join) while tasks keep running;
// an admin's Clear (passkey always) lifts it and acknowledges the finding.
// Plus the denied paths: operators and viewers, other groups (404), settings
// without step-up, a posture line printed by another task, and a re-enrolled
// quarantined machine.
//
// @kind:integration
// @feature:posture
package integration

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"

	"github.com/jchirayath/remotehound/internal/model"
)

type postureRec struct {
	Data struct {
		DeviceID string `json:"device_id"`
		State    string
		AtRisk   bool `json:"at_risk"`
		Findings []struct {
			Key, Reason, Note string
			Threat            *struct{ Source, Name, State string }
		}
		Latest *struct {
			AVProduct string `json:"av_product"`
			Threats   []struct{ Name string }
			Dropped   []string
			RunID     string `json:"run_id"`
		}
		History []json.RawMessage
	}
}

func postureLine(threats string) string {
	return "probe av_scan failed\n" +
		`RH-POSTURE-V1 {RUN} {"v":1,"window_days":14,"av_product":"ClamAV","clamd":"on","av_sig_age_hours":5,"firewall":"on",` +
		`"threats":[` + threats + `],"errors":"av_scan"}` + "\n"
}

func mirai(last int64) string {
	return fmt.Sprintf(`{"source":"clamav","name":"Unix.Trojan.Mirai-1","state":"active","count":1,"last_unix":%d}`, last)
}

// runPosture answers the next task line on d, which must be security.posture,
// with output.
func runPosture(t *testing.T, h *harness, d *taskDevice, output string) string {
	t.Helper()
	run := d.nextTask(t)
	out, stderr, err := d.taskCmd(h, "task-fetch v1 "+run, "")
	if err != nil {
		t.Fatalf("fetch: %v %s", err, stderr)
	}
	var p struct {
		Task    string
		Params  map[string]string
		Timeout int `json:"timeout_seconds"`
	}
	if json.Unmarshal([]byte(out), &p) != nil || p.Task != "security.posture" || len(p.Params) != 0 || p.Timeout != 300 {
		t.Fatalf("payload %q", out)
	}
	if out, _, err := d.taskCmd(h, "task-result v1 "+run+" done 0", strings.ReplaceAll(output, "{RUN}", run)); err != nil || out != "ok\n" {
		t.Fatalf("result: %q %v", out, err)
	}
	return run
}

func postureOf(t *testing.T, h *harness, id string) postureRec {
	t.Helper()
	var rec postureRec
	h.do("GET", "/api/v1/devices/"+id+"/posture", nil, 200, &rec)
	return rec
}

func checkNow(t *testing.T, h *harness, id string) {
	t.Helper()
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "security.posture", "target": map[string]any{"device_ids": []string{id}}}, 201, nil)
}

func TestPostureFindingQuarantinesUntilCleared(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	ada := enrollTaskDevice(t, h, ops, "ada-box", "agent v2 os=linux ver=10 tasks=catalog")
	if rec := postureOf(t, h, ada.id); rec.Data.State != "unknown" || rec.Data.AtRisk {
		t.Fatalf("before: %+v", rec.Data)
	}

	// Checks on: a server schedule, and the first check goes out now.
	patchAs(t, h, "/api/v1/settings", map[string]any{"posture_collect": true})
	now := time.Now().Unix()
	run := runPosture(t, h, ada, postureLine(mirai(now-3600)))
	rec := postureOf(t, h, ada.id)
	if !rec.Data.AtRisk || rec.Data.State != "at_risk" || len(rec.Data.Findings) != 1 || rec.Data.Findings[0].Threat.Name != "Unix.Trojan.Mirai-1" ||
		rec.Data.Latest == nil || rec.Data.Latest.RunID != run || rec.Data.Latest.AVProduct != "ClamAV" {
		t.Fatalf("after a finding: %+v", rec.Data)
	}
	if auditCount(h, "device.posture", "device:"+ada.id) != 1 || auditCount(h, "device.posture_at_risk", "device:"+ada.id) != 1 {
		t.Fatal("report or quarantine not audited once")
	}

	// It shows on the device, in the list filter and in health.
	var list struct{ Data []struct{ ID string } }
	h.do("GET", "/api/v1/devices?posture=at_risk", nil, 200, &list)
	if len(list.Data) != 1 || list.Data[0].ID != ada.id {
		t.Fatalf("filter at_risk: %+v", list.Data)
	}
	h.do("GET", "/api/v1/devices?posture=ok", nil, 200, &list)
	if len(list.Data) != 0 {
		t.Fatalf("filter ok: %+v", list.Data)
	}
	h.do("GET", "/api/v1/devices?posture=bogus", nil, 400, nil)
	var hr healthRec
	h.do("GET", "/api/v1/devices/"+ada.id+"/health", nil, 200, &hr)
	if hr.Data.Status != "critical" || hr.Data.Issues[0].Rule != "posture_at_risk" {
		t.Fatalf("health: %+v", hr.Data)
	}

	// New sessions are refused, and the refusal is audited.
	st, body := h.call("POST", "/api/v1/devices/"+ada.id+"/connect", map[string]any{"service": "ssh"})
	if st != 409 || code(body) != "DEVICE_AT_RISK" {
		t.Fatalf("connect: %d %v", st, body)
	}
	if auditCountOutcome(h, "session.open", "denied") < 1 && auditCountOutcome(h, "session.open", "failure") < 1 {
		t.Fatal("refused connect not audited")
	}
	// Share and join of a session opened before the quarantine are refused too.
	owner := myID(h)
	sid := "ses_beforerisk01"
	if err := h.app.Store.Update(func(st *model.State) error {
		n := time.Now().UTC()
		st.Sessions[sid] = &model.Session{Meta: model.Meta{ID: sid, CreatedAt: n, UpdatedAt: n, Version: 1}, DeviceID: ada.id, Service: "ssh",
			UserID: owner, GuacConnID: "gcn_beforerisk01", StartedAt: n, Shares: []model.Share{}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	other := newUser(t, h, "admin2@example.com", "admin")
	if st, body := h.call("POST", "/api/v1/sessions/"+sid+"/shares", map[string]any{"user_id": other, "mode": "view", "ttl_minutes": 30}); st != 409 || code(body) != "DEVICE_AT_RISK" {
		t.Fatalf("share: %d %v", st, body)
	}
	if st, body := h.call("POST", "/api/v1/sessions/"+sid+"/join", nil); st != 409 || code(body) != "DEVICE_AT_RISK" {
		t.Fatalf("join: %d %v", st, body)
	}
	// The open session is not ended.
	h.app.Store.View(func(st *model.State) {
		if ss := st.Sessions[sid]; ss == nil || !ss.EndedAt.IsZero() {
			t.Error("the open session was ended")
		}
	})

	// Tasks still run: Check now reaches the device; the same finding again
	// adds nothing, and a clean report does not lift the quarantine.
	checkNow(t, h, ada.id)
	runPosture(t, h, ada, postureLine(""))
	if rec := postureOf(t, h, ada.id); !rec.Data.AtRisk || len(rec.Data.Findings) != 1 || len(rec.Data.History) != 2 {
		t.Fatalf("a clean report lifted the quarantine: %+v", rec.Data)
	}

	// A posture line printed by another task is ignored.
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "logs.errors", "target": map[string]any{"device_ids": []string{ada.id}}}, 201, nil)
	lrun := ada.nextTask(t)
	if _, _, err := ada.taskCmd(h, "task-fetch v1 "+lrun, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ada.taskCmd(h, "task-result v1 "+lrun+" done 0", strings.ReplaceAll(postureLine(mirai(now-60)), "{RUN}", lrun)); err != nil {
		t.Fatal(err)
	}
	if rec := postureOf(t, h, ada.id); len(rec.Data.History) != 2 || len(rec.Data.Findings) != 1 {
		t.Fatalf("a logs.errors output counted as a posture report: %+v", rec.Data)
	}

	// Clear: a note is required, and a passkey every time.
	h.do("POST", "/api/v1/devices/"+ada.id+"/posture/clear", map[string]any{"note": ""}, 400, nil)
	h.do("POST", "/api/v1/devices/"+ada.id+"/posture/clear", map[string]any{"note": "x"}, 403, nil) // no passkey yet
	a := wt.New(wt.ES256)
	pk := registerPasskey(t, h, a, "Ada key")
	// A passkey added just now cannot do it (a stolen session could add one).
	st, body = h.call("POST", "/api/v1/devices/"+ada.id+"/posture/clear", map[string]any{"note": "Scanned clean; Mirai binary removed."})
	if st != 403 || code(body) != "PASSKEY_TOO_NEW" {
		t.Fatalf("clear with a new passkey: %d %v", st, body)
	}
	if err := h.app.Store.Update(func(st *model.State) error { st.Passkeys[pk].CreatedAt = time.Now().Add(-25 * time.Hour); return nil }); err != nil {
		t.Fatal(err)
	}
	st, body = h.call("POST", "/api/v1/devices/"+ada.id+"/posture/clear", map[string]any{"note": "Scanned clean; Mirai binary removed."})
	chID, ch, action := stepUpChallenge(t, st, body)
	if action != "device.posture_clear" {
		t.Fatalf("action %q", action)
	}
	confirm(t, h, a, chID, ch)
	h.do("POST", "/api/v1/devices/"+ada.id+"/posture/clear", map[string]any{"note": "Scanned clean; Mirai binary removed."}, 200, nil)
	if rec := postureOf(t, h, ada.id); rec.Data.AtRisk || rec.Data.State != "ok" {
		t.Fatalf("after clear: %+v", rec.Data)
	}
	if auditCount(h, "device.posture_clear", "device:"+ada.id) != 1 {
		t.Fatal("clear not audited once")
	}
	h.do("POST", "/api/v1/devices/"+ada.id+"/posture/clear", map[string]any{"note": "again"}, 409, nil)

	// Acknowledged: the same detection does not quarantine again; a later one does.
	checkNow(t, h, ada.id)
	runPosture(t, h, ada, postureLine(mirai(now-3600)))
	if rec := postureOf(t, h, ada.id); rec.Data.AtRisk {
		t.Fatal("an acknowledged finding quarantined again")
	}
	checkNow(t, h, ada.id)
	runPosture(t, h, ada, postureLine(mirai(now-30)))
	if rec := postureOf(t, h, ada.id); !rec.Data.AtRisk {
		t.Fatal("a new detection did not quarantine")
	}

	// An admin may connect anyway, with a passkey: the at-risk check passes
	// (the device has no forwarded port here, so the next check answers).
	st, body = h.call("POST", "/api/v1/devices/"+ada.id+"/connect", map[string]any{"service": "ssh", "posture_override": true})
	if st == 409 && code(body) == "DEVICE_AT_RISK" || code(body) == "STEPUP_REQUIRED" {
		t.Fatalf("override (within the passkey grant): %d %v", st, body)
	}
}

func TestPostureDeniedPaths(t *testing.T) {
	h := start(t)
	ops, lab := newGroup(t, h, "Ops"), newGroup(t, h, "Lab")
	ada := enrollTaskDevice(t, h, ops, "ada-box", "agent v2 os=linux ver=10 tasks=catalog")
	lab1 := enrollTaskDevice(t, h, lab, "lab-box", "")
	var op, viewer struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops}}, 201, &op)
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "role": "viewer", "group_ids": []string{ops}}, 201, &viewer)
	asOp, asViewer := h.as(op.Data.ID), h.as(viewer.Data.ID)

	// Reading: own group yes (a viewer too); another group 404.
	asViewer.do("GET", "/api/v1/devices/"+ada.id+"/posture", nil, 200, nil)
	asOp.do("GET", "/api/v1/devices/"+lab1.id+"/posture", nil, 404, nil)

	// Marking and clearing are admin-only: 403 in the group, 404 outside it.
	asOp.do("POST", "/api/v1/devices/"+ada.id+"/posture/quarantine", map[string]any{"note": "looks odd"}, 403, nil)
	asOp.do("POST", "/api/v1/devices/"+lab1.id+"/posture/quarantine", map[string]any{"note": "x"}, 404, nil)
	asViewer.do("POST", "/api/v1/devices/"+ada.id+"/posture/clear", map[string]any{"note": "x"}, 403, nil)
	if auditAny(h, "device.posture_at_risk") != 0 {
		t.Fatal("a refused mark was recorded")
	}

	// An admin marks it (step-up per policy: none needed without a passkey here).
	h.do("POST", "/api/v1/devices/"+ada.id+"/posture/quarantine", map[string]any{"note": "seen beaconing on the proxy"}, 200, nil)
	if rec := postureOf(t, h, ada.id); !rec.Data.AtRisk || rec.Data.Findings[0].Reason != "manual" {
		t.Fatalf("mark: %+v", rec.Data)
	}
	// Operators are refused, also when they ask to connect anyway.
	if st, body := asOp.call("POST", "/api/v1/devices/"+ada.id+"/connect", map[string]any{"service": "ssh"}); st != 409 || code(body) != "DEVICE_AT_RISK" {
		t.Fatalf("operator connect: %d %v", st, body)
	}
	asOp.do("POST", "/api/v1/devices/"+ada.id+"/connect", map[string]any{"service": "ssh", "posture_override": true}, 403, nil)
	asOp.do("POST", "/api/v1/devices/"+ada.id+"/posture/clear", map[string]any{"note": "fine"}, 403, nil)

	// Settings: admin-only, validated, and with a passkey a change needs it.
	var s struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &s)
	asOp.do("PATCH", "/api/v1/settings", map[string]any{"posture_collect": true}, 403, nil, "If-Match", s.Data.ETag)
	h.do("PATCH", "/api/v1/settings", map[string]any{"posture_interval_hours": 5}, 400, nil, "If-Match", s.Data.ETag)
	h.do("PATCH", "/api/v1/settings", map[string]any{"posture_ignore": []string{"/etc/passwd"}}, 400, nil, "If-Match", s.Data.ETag)
	// Re-enrolling the quarantined machine (same hostname and OS) starts at risk.
	again := enrollTaskDevice(t, h, ops, "ada-box", "")
	if rec := postureOf(t, h, again.id); !rec.Data.AtRisk || rec.Data.Findings[0].Reason != "reenrolled" ||
		!strings.Contains(rec.Data.Findings[0].Note, ada.id) {
		t.Fatalf("re-enrolled: %+v", rec.Data)
	}
	// A different machine does not.
	bob := enrollTaskDevice(t, h, ops, "bob-box", "")
	if rec := postureOf(t, h, bob.id); rec.Data.AtRisk {
		t.Fatal("an unrelated device started at risk")
	}

	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")
	for _, body := range []map[string]any{{"posture_collect": true}, {"posture_interval_hours": 1}, {"posture_ignore": []string{"PUA:Win32/Presenoker"}}} {
		h.do("GET", "/api/v1/settings", nil, 200, &s)
		st, out := h.call("PATCH", "/api/v1/settings", body, "If-Match", s.Data.ETag)
		if _, _, action := stepUpChallenge(t, st, out); action != "settings.security" {
			t.Fatalf("%v: action %q", body, action)
		}
	}
}

// The tunnel refuses a connection to a device at risk before anything reaches
// the device, whatever Guacamole token opened it: here a link minted before
// the quarantine, dialled as guacd would (ADR-0015 §7). An admin's override,
// with a settled passkey, gets through once the admin has signed in with it at
// the Guacamole gate, not before: until then an old token reconnecting while
// the admin's link is pending cannot take its one admission.
func TestPostureTunnelRefusesConnections(t *testing.T) {
	fg := newFakeGuac(t)
	f := newAccessFixtureWith(t, map[string]string{"RH_GUAC_URL": fg.srv.URL + "/guacamole"})
	h := f.h
	var conn struct{ Data struct{ URL string } }
	h.do("POST", "/api/v1/devices/"+f.devID+"/connect", map[string]any{"service": "ssh"}, 200, &conn)
	var params map[string]string
	for _, c := range openBlob(t, h, conn.Data.URL).Connections {
		params = c.Parameters
	}
	h.do("POST", "/api/v1/devices/"+f.devID+"/posture/quarantine", map[string]any{"note": "seen beaconing"}, 200, nil)

	g, err := net.Dial("tcp", net.JoinHostPort(params["hostname"], params["port"]))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	g.SetReadDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	if b, _ := io.ReadAll(g); len(b) != 0 {
		t.Fatalf("the device answered a connection while at risk: %q", b)
	}
	var list struct{ Data []struct{ ID string } }
	h.do("GET", "/api/v1/sessions?active=true&device_id="+f.devID, nil, 200, &list)
	if len(list.Data) != 0 {
		t.Fatalf("a refused connection was recorded as a session: %+v", list.Data)
	}

	// Connect anyway: admins only, with a settled passkey.
	f.op.do("POST", "/api/v1/devices/"+f.devID+"/connect", map[string]any{"service": "ssh", "posture_override": true}, 403, nil)
	if auditCountOutcome(h, "session.open", "denied") < 1 {
		t.Fatal("the operator's refused override was not audited")
	}
	a := wt.New(wt.ES256)
	pk := registerPasskey(t, h, a, "Ada key")
	if st, body := h.call("POST", "/api/v1/devices/"+f.devID+"/connect", map[string]any{"service": "ssh", "posture_override": true}); st != 403 || code(body) != "PASSKEY_TOO_NEW" {
		t.Fatalf("override with a new passkey: %d %v", st, body)
	}
	if err := h.app.Store.Update(func(st *model.State) error { st.Passkeys[pk].CreatedAt = time.Now().Add(-25 * time.Hour); return nil }); err != nil {
		t.Fatal(err)
	}
	st, body := h.call("POST", "/api/v1/devices/"+f.devID+"/connect", map[string]any{"service": "ssh", "posture_override": true})
	chID, ch, action := stepUpChallenge(t, st, body)
	if action != "device.posture_override" {
		t.Fatalf("action %q", action)
	}
	confirm(t, h, a, chID, ch)
	h.do("POST", "/api/v1/devices/"+f.devID+"/connect", map[string]any{"service": "ssh", "posture_override": true}, 200, &conn)
	for _, c := range openBlob(t, h, conn.Data.URL).Connections {
		params = c.Parameters
	}
	// Not signed in with the override yet: the old token's reconnect is refused.
	g1, err := net.Dial("tcp", net.JoinHostPort(params["hostname"], params["port"]))
	if err != nil {
		t.Fatal(err)
	}
	g1.SetReadDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	if b, _ := io.ReadAll(g1); len(b) != 0 {
		t.Fatalf("a connection rode on an override nobody had signed in with: %q", b)
	}
	g1.Close()
	u, _ := url.Parse("http://x" + conn.Data.URL)
	if code, tok := redeem(t, h, u.Query().Get("data")); code != 200 || tok == "" {
		t.Fatalf("signing in with the override: %d %q", code, tok)
	}
	g2, err := net.Dial("tcp", net.JoinHostPort(params["hostname"], params["port"]))
	if err != nil {
		t.Fatal(err)
	}
	defer g2.Close()
	g2.SetReadDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	if _, err := io.ReadFull(g2, make([]byte, 7)); err != nil {
		t.Fatalf("the override connection did not reach the device: %v", err)
	}
}
