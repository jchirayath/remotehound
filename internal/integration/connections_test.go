// Connection history end to end in-process (ADR-0016): real tunnel logins and
// logouts over SSH become a timeline, a connection list and a fleet view;
// other groups, unknown ranges and a deleted device's data are covered too.
//
// @kind:integration
// @feature:connections
package integration

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

type timelineRec struct {
	DeviceID string `json:"device_id"`
	Name     string
	Online   bool
	From, To time.Time
	Summary  struct {
		UptimePercent *float64 `json:"uptime_percent"`
		Drops         int
	}
	Segments []struct{ State string }
}

type connectionsRec struct {
	Data []struct {
		ID            string
		EndedAt       *time.Time `json:"ended_at"`
		Reason        string
		ClientAddress string `json:"client_address"`
	}
	Meta struct {
		Total int
		Next  string `json:"next_page_token"`
	}
}

func TestConnectionHistory(t *testing.T) {
	h := start(t)
	h.app.History.Start() // app.Run does this; the harness serves the tunnel only
	ops, other := newGroup(t, h, "Ops"), newGroup(t, h, "Other")
	id, dial := presenceDevice(t, h, ops)
	path := "/api/v1/devices/" + id

	// Enrolled, never connected: nothing is claimed beyond what is known.
	var one struct{ Data timelineRec }
	var conns connectionsRec
	h.do("GET", path+"/connections", nil, 200, &conns)
	if len(conns.Data) != 0 || conns.Meta.Total != 0 {
		t.Fatalf("before any login: %+v", conns)
	}

	list := func() connectionsRec {
		var c connectionsRec
		h.do("GET", path+"/connections", nil, 200, &c)
		return c
	}
	cl := dial()
	waitFor(t, "the login", func() bool { return list().Meta.Total == 1 })
	time.Sleep(20 * time.Millisecond) // connections have a length in milliseconds
	cl.Close()
	waitFor(t, "the logout", func() bool { return list().Data[0].EndedAt != nil })
	if c := list().Data[0]; c.Reason != "disconnected" || c.ClientAddress != "127.0.0.1" {
		t.Fatalf("connection: %+v", c)
	}
	time.Sleep(20 * time.Millisecond)
	dial()
	waitFor(t, "the second login", func() bool { return list().Meta.Total == 2 })

	// An admin asks for a reconnect: the reason is kept.
	h.do("POST", path+"/reconnect", nil, 202, nil)
	waitFor(t, "the reconnect", func() bool { return list().Data[0].EndedAt != nil })
	if c := list().Data[0]; c.Reason != "reconnect" {
		t.Fatalf("reason: %+v", c)
	}

	time.Sleep(20 * time.Millisecond) // so does the second drop
	h.do("GET", path+"/timeline?range=7d", nil, 200, &one)
	tl := one.Data
	if tl.DeviceID != id || tl.To.Sub(tl.From) != 7*24*time.Hour || tl.Summary.Drops != 2 || tl.Summary.UptimePercent == nil ||
		len(tl.Segments) < 2 || tl.Segments[0].State != "unknown" {
		t.Fatalf("timeline: %+v", tl)
	}

	// Paging follows the shared cursor rules.
	h.do("GET", path+"/connections?page_size=1", nil, 200, &conns)
	if len(conns.Data) != 1 || conns.Meta.Next == "" || conns.Meta.Total != 2 {
		t.Fatalf("page: %+v", conns)
	}
	first := conns.Data[0].ID
	h.do("GET", path+"/connections?page_size=1&page_token="+url.QueryEscape(conns.Meta.Next), nil, 200, &conns)
	if len(conns.Data) != 1 || conns.Data[0].ID == first {
		t.Fatalf("second page: %+v", conns)
	}

	// Bad input.
	h.do("GET", path+"/timeline?range=1y", nil, 400, nil)
	h.do("GET", "/api/v1/connections/timeline?range=%2e%2e", nil, 400, nil)

	// Who may see it: the group's viewer does; another group's operator gets
	// 404 and does not find the device in the fleet view.
	var viewer, outsider struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "role": "viewer", "group_ids": []string{ops}}, 201, &viewer)
	h.do("POST", "/api/v1/users", map[string]any{"email": "op-other@example.com", "role": "operator", "group_ids": []string{other}}, 201, &outsider)
	var fleet struct {
		Data []timelineRec
		Meta struct{ Total int }
	}
	v := h.as(viewer.Data.ID)
	v.do("GET", path+"/timeline", nil, 200, &one)
	v.do("GET", path+"/connections", nil, 200, nil)
	v.do("GET", "/api/v1/connections/timeline?range=30d", nil, 200, &fleet)
	if len(fleet.Data) != 1 || fleet.Meta.Total != 1 || fleet.Data[0].DeviceID != id || fleet.Data[0].Name != "presence-box" || len(fleet.Data[0].Segments) == 0 {
		t.Fatalf("fleet for the group's viewer: %+v", fleet)
	}
	o := h.as(outsider.Data.ID)
	o.do("GET", path+"/timeline", nil, 404, nil)
	o.do("GET", path+"/connections", nil, 404, nil)
	o.do("GET", "/api/v1/connections/timeline?group_id="+ops, nil, 200, &fleet)
	if len(fleet.Data) != 0 || fleet.Meta.Total != 0 {
		t.Fatalf("another group's devices leaked: %+v", fleet)
	}

	// The fleet view reads a file per device: its own limit, per user.
	limited := false
	for range 100 {
		if code, _ := v.call("GET", "/api/v1/connections/timeline", nil); code == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("100 fleet views in a row were all answered")
	}
	v.do("GET", path+"/timeline", nil, 200, nil)

	// Deleting the device deletes its history.
	blobs := store.NewBlobs(h.app.Cfg.DataDir)
	if ids, _ := blobs.List("connections"); len(ids) != 1 {
		t.Fatalf("stored histories: %v", ids)
	}
	h.do("DELETE", path, nil, 204, nil)
	if ids, _ := blobs.List("connections"); len(ids) != 0 {
		t.Fatalf("history left after the device was deleted: %v", ids)
	}
}

// The retention setting: default, limits, audited change, and the job that
// applies it.
func TestConnectionRetentionSetting(t *testing.T) {
	h := start(t)
	h.app.History.Start()
	var st struct {
		Data struct {
			Days int `json:"connection_retention_days"`
		}
	}
	h.do("GET", "/api/v1/settings", nil, 200, &st)
	if st.Data.Days != 90 {
		t.Fatalf("default: %d", st.Data.Days)
	}
	before := auditAny(h, "settings.update")
	patchAs(t, h, "/api/v1/settings", map[string]any{"connection_retention_days": 30})
	h.do("GET", "/api/v1/settings", nil, 200, &st)
	if st.Data.Days != 30 || auditAny(h, "settings.update") != before+1 {
		t.Fatalf("after the change: %d", st.Data.Days)
	}
	etag := h.do("GET", "/api/v1/settings", nil, 200, nil).Get("ETag")
	h.do("PATCH", "/api/v1/settings", map[string]any{"connection_retention_days": 0}, 400, nil, "If-Match", etag)

	// A history whose device is gone (say, from a restored backup) does not stay.
	if err := store.NewBlobs(h.app.Cfg.DataDir).Put("connections", "dev_orphan", []byte(`{"conns":[]}`)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); h.app.Jobs.Wait() })
	h.app.Jobs.Start(ctx)
	if err := h.app.Jobs.RunNow("retention"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the retention job", func() bool {
		ids, _ := store.NewBlobs(h.app.Cfg.DataDir).List("connections")
		return len(ids) == 0
	})
	h.app.Store.View(func(s *model.State) {
		if s.Settings.ConnectionRetentionDays != 30 {
			t.Errorf("stored: %d", s.Settings.ConnectionRetentionDays)
		}
	})
}

// An unreadable history must not keep recordings past their time.
func TestRetentionGoesOnWhenHistoryFails(t *testing.T) {
	h := start(t)
	h.app.History.Start()
	blobs := filepath.Join(h.app.Cfg.DataDir, "blobs")
	if err := os.MkdirAll(blobs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blobs, "connections"), nil, 0o600); err != nil { // a file, not a folder
		t.Fatal(err)
	}
	old := filepath.Join(h.app.Cfg.RecordingsDir, "old-recording")
	if err := os.MkdirAll(filepath.Dir(old), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().AddDate(-1, 0, 0)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); h.app.Jobs.Wait() })
	h.app.Jobs.Start(ctx)
	if err := h.app.Jobs.RunNow("retention"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the old recording's removal", func() bool { _, err := os.Stat(old); return os.IsNotExist(err) })
	// What it deleted is in the audit trail, once.
	waitFor(t, "the retention audit record", func() bool { return countAudit(t, h, "data.retention") == 1 })
	var aud struct {
		Data []struct{ Attrs map[string]any }
	}
	h.do("GET", "/api/v1/audit?event=data.retention", nil, 200, &aud)
	if a := aud.Data[0].Attrs; a["recordings"] != float64(1) || a["sessions"] != float64(0) {
		t.Fatalf("attrs %v", a)
	}
}
