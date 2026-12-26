// Ended sessions leave state.json for the history file: the API answers the
// same across the move, and actions on an ended session answer as before.
//
// @kind:integration
// @feature:sessions
package integration

import (
	"context"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

// sessionAnywhere returns the session from the state, or from the history
// once it has ended.
func sessionAnywhere(t *testing.T, h *harness, id string) *model.Session {
	t.Helper()
	var ss *model.Session
	h.app.Store.View(func(st *model.State) {
		if x := st.Sessions[id]; x != nil {
			cp := *x
			ss = &cp
		}
	})
	if ss == nil {
		ss = store.FindSession(h.app.Store.History(), id)
	}
	if ss == nil {
		t.Fatalf("session %s is in neither the state nor the history", id)
	}
	return ss
}

func TestEndedSessionMovesToHistoryAndStaysListed(t *testing.T) {
	h := start(t)
	me := myID(h)
	n := time.Now().UTC().Add(-time.Hour)
	if err := h.app.Store.Update(func(st *model.State) error {
		for i, id := range []string{"ses_hist_a", "ses_hist_b"} {
			st.Sessions[id] = &model.Session{Meta: model.Meta{ID: id, CreatedAt: n, UpdatedAt: n, Version: 1}, DeviceID: "dev_gone",
				Service: "ssh", UserID: me, StartedAt: n.Add(time.Duration(i) * time.Minute), Shares: []model.Share{}}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	type list struct {
		Data []struct {
			ID      string
			Active  bool
			EndedAt *time.Time `json:"ended_at"`
		}
		Meta struct{ Total int }
	}
	var before list
	h.do("GET", "/api/v1/sessions", nil, 200, &before)

	h.app.Devices.SessionClosed("ses_hist_a", 10, 20) // the tunnel's hook
	h.app.Store.View(func(st *model.State) {
		if _, ok := st.Sessions["ses_hist_a"]; ok {
			t.Error("the ended session is still in the state")
		}
	})
	if ss := sessionAnywhere(t, h, "ses_hist_a"); ss.EndedAt.IsZero() || ss.BytesIn != 10 || ss.BytesOut != 20 {
		t.Fatalf("history copy: %+v", ss)
	}

	var after list
	h.do("GET", "/api/v1/sessions", nil, 200, &after)
	if after.Meta.Total != before.Meta.Total || len(after.Data) != len(before.Data) {
		t.Fatalf("list changed size across the move: %+v vs %+v", before, after)
	}
	for i := range after.Data {
		if after.Data[i].ID != before.Data[i].ID {
			t.Fatalf("order changed across the move: %+v vs %+v", before.Data, after.Data)
		}
		if after.Data[i].ID == "ses_hist_a" && (after.Data[i].Active || after.Data[i].EndedAt == nil) {
			t.Fatalf("ended session listed as live: %+v", after.Data[i])
		}
	}
	var ended list
	h.do("GET", "/api/v1/sessions?active=false", nil, 200, &ended)
	if ended.Meta.Total != 1 || ended.Data[0].ID != "ses_hist_a" {
		t.Fatalf("active=false: %+v", ended)
	}
	var live list
	h.do("GET", "/api/v1/sessions?active=true", nil, 200, &live)
	for _, x := range live.Data {
		if x.ID == "ses_hist_a" {
			t.Fatalf("active=true lists the ended session: %+v", live)
		}
	}

	// Acting on it answers as it did when it was in the state.
	if st, body := h.call("POST", "/api/v1/sessions/ses_hist_a/terminate", nil); st != 409 {
		t.Fatalf("terminate an ended session: %d %v", st, body)
	}
	if st, body := h.call("POST", "/api/v1/sessions/ses_hist_a/join", nil); st != 403 {
		t.Fatalf("join an ended session: %d %v", st, body)
	}
	other := newUser(t, h, "hist2@example.com", "admin")
	if st, body := h.call("POST", "/api/v1/sessions/ses_hist_a/shares", map[string]any{"user_id": other, "mode": "view", "ttl_minutes": 30}); st != 403 {
		t.Fatalf("share an ended session: %d %v", st, body)
	}
	if st, body := h.call("POST", "/api/v1/sessions/ses_nope/terminate", nil); st != 404 {
		t.Fatalf("terminate an unknown session: %d %v", st, body)
	}
}

// The retention job prunes ended sessions from the history after
// session_retention_days (default 90), and leaves newer ones and live ones.
func TestRetentionPrunesSessionHistory(t *testing.T) {
	h := start(t)
	now := time.Now().UTC()
	old, recent := now.AddDate(0, 0, -91), now.AddDate(0, 0, -89)
	if err := h.app.Store.Update(func(st *model.State) error {
		for id, at := range map[string]time.Time{"ses_ret_old": old, "ses_ret_new": recent, "ses_ret_live": {}} {
			st.Sessions[id] = &model.Session{Meta: model.Meta{ID: id}, DeviceID: "dev_x", UserID: "usr_x",
				StartedAt: now.AddDate(0, 0, -100), EndedAt: at, Shares: []model.Share{}}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); h.app.Jobs.Wait() })
	h.app.Jobs.Start(ctx)
	if err := h.app.Jobs.RunNow("retention"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the retention job", func() bool { return store.FindSession(h.app.Store.History(), "ses_ret_old") == nil })
	if store.FindSession(h.app.Store.History(), "ses_ret_new") == nil {
		t.Fatal("a session inside the retention was pruned")
	}
	// The live one is never pruned (session-reconcile may have ended it
	// since: it has no tunnel behind it; then it ended now, inside the window).
	sessionAnywhere(t, h, "ses_ret_live")
	waitFor(t, "the retention audit", func() bool { return auditAny(h, "data.retention") > 0 })
}
