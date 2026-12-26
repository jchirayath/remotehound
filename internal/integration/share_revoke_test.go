// Shares on ended sessions can still be taken away: the history keeps the
// session unchanged, and the removal is kept in the live state.
//
// @kind:integration
// @feature:sessions
package integration

import (
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

// endedSharedSession puts a live session of the caller with a view share for
// grantee into the state and ends it (it moves to the history).
func endedSharedSession(t *testing.T, h *harness, id, grantee string) {
	t.Helper()
	me := myID(h)
	n := time.Now().UTC().Add(-10 * time.Minute)
	if err := h.app.Store.Update(func(st *model.State) error {
		st.Sessions[id] = &model.Session{Meta: model.Meta{ID: id, CreatedAt: n, UpdatedAt: n, Version: 1}, DeviceID: "dev_gone",
			Service: "ssh", UserID: me, StartedAt: n,
			Shares: []model.Share{{UserID: grantee, Mode: model.ShareView, CreatedAt: n, ExpiresAt: n.Add(time.Hour)}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h.app.Devices.SessionClosed(id, 1, 2)
	h.app.Store.View(func(st *model.State) {
		if _, ok := st.Sessions[id]; ok {
			t.Fatal("precondition: the session ended")
		}
	})
}

// sees reports whether the session is in h's Sessions list.
func sees(h *harness, id string) bool {
	var list struct {
		Data []struct {
			ID     string
			Shares []struct {
				UserID string `json:"user_id"`
			}
		}
	}
	h.do("GET", "/api/v1/sessions", nil, 200, &list)
	for _, x := range list.Data {
		if x.ID == id {
			return true
		}
	}
	return false
}

// sharesOn returns the grantees the Sessions list shows on the session.
func sharesOn(h *harness, id string) []string {
	var list struct {
		Data []struct {
			ID     string
			Shares []struct {
				UserID string `json:"user_id"`
			}
		}
	}
	h.do("GET", "/api/v1/sessions", nil, 200, &list)
	var out []string
	for _, x := range list.Data {
		if x.ID == id {
			for _, s := range x.Shares {
				out = append(out, s.UserID)
			}
		}
	}
	return out
}

func TestRemovingAShareFromAnEndedSession(t *testing.T) {
	h := start(t)
	grantee := newUser(t, h, "rev1@example.com", "operator")
	endedSharedSession(t, h, "ses_rev_a", grantee)
	g := h.as(grantee)
	if !sees(g, "ses_rev_a") {
		t.Fatal("precondition: the grantee sees the ended session")
	}
	if st, body := h.call("DELETE", "/api/v1/sessions/ses_rev_a/shares/"+grantee, nil); st != 200 {
		t.Fatalf("remove the share of an ended session: %d %v", st, body)
	}
	if sees(g, "ses_rev_a") {
		t.Fatal("the grantee still sees the session after the share was removed")
	}
	if got := sharesOn(h, "ses_rev_a"); len(got) != 0 {
		t.Fatalf("the owner still sees the share: %v", got)
	}
	// Removing it again, or one that is not there, still answers 200.
	if st, body := h.call("DELETE", "/api/v1/sessions/ses_rev_a/shares/"+grantee, nil); st != 200 {
		t.Fatalf("again: %d %v", st, body)
	}
	// It lasts across a restart (the record is in state.json).
	h.app.Store.View(func(st *model.State) {
		if len(st.ShareRevocations) != 1 {
			t.Fatalf("revocations: %+v", st.ShareRevocations)
		}
	})
	// Someone the session is not shared with still cannot.
	other := newUser(t, h, "rev1b@example.com", "operator")
	if st, _ := h.as(other).call("DELETE", "/api/v1/sessions/ses_rev_a/shares/"+grantee, nil); st != 404 {
		t.Fatalf("a stranger removing a share: %d", st)
	}
}

func TestEndUserAccessRevokesSharesOnEndedSessions(t *testing.T) {
	h := start(t)
	grantee := newUser(t, h, "rev2@example.com", "operator")
	endedSharedSession(t, h, "ses_rev_b", grantee)
	if !sees(h.as(grantee), "ses_rev_b") {
		t.Fatal("precondition: the grantee sees the ended session")
	}
	var cur struct {
		Data struct {
			ETag string `json:"etag"`
		}
	}
	h.do("GET", "/api/v1/users/"+grantee, nil, 200, &cur)
	h.do("PATCH", "/api/v1/users/"+grantee, map[string]any{"role": "viewer"}, 200, nil, "If-Match", cur.Data.ETag)
	if sees(h.asGen(grantee, 1), "ses_rev_b") {
		t.Fatal("the grantee still sees the ended session after their access was ended")
	}
}

// A device moving out of a grantee's group revokes their shares on its ended
// sessions too; a grantee who still sees the new group keeps theirs.
func TestDeviceMoveRevokesSharesOnEndedSessions(t *testing.T) {
	f := newAccessFixture(t)
	var lab struct{ Data struct{ ID string } }
	f.h.do("POST", "/api/v1/groups", map[string]any{"name": "Lab"}, 201, &lab)
	var stays, goes struct{ Data struct{ ID string } }
	f.h.do("POST", "/api/v1/users", map[string]any{"email": "stays3@example.com", "role": "operator", "group_ids": []string{f.grp, lab.Data.ID}}, 201, &stays)
	f.h.do("POST", "/api/v1/users", map[string]any{"email": "goes3@example.com", "role": "operator", "group_ids": []string{f.grp}}, 201, &goes)
	n := time.Now().UTC().Add(-10 * time.Minute)
	if err := f.h.app.Store.Update(func(st *model.State) error {
		st.Sessions["ses_rev_c"] = &model.Session{Meta: model.Meta{ID: "ses_rev_c", CreatedAt: n, UpdatedAt: n, Version: 1}, DeviceID: f.devID,
			Service: "ssh", UserID: f.uid, StartedAt: n, Shares: []model.Share{
				{UserID: stays.Data.ID, Mode: model.ShareView, CreatedAt: n, ExpiresAt: n.Add(time.Hour)},
				{UserID: goes.Data.ID, Mode: model.ShareView, CreatedAt: n, ExpiresAt: n.Add(time.Hour)}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.h.app.Devices.SessionClosed("ses_rev_c", 1, 2)
	if !sees(f.h.as(goes.Data.ID), "ses_rev_c") || !sees(f.h.as(stays.Data.ID), "ses_rev_c") {
		t.Fatal("precondition: both grantees see the ended session")
	}
	var dev struct{ Data struct{ ETag string } }
	f.h.do("GET", "/api/v1/devices/"+f.devID, nil, 200, &dev)
	f.h.do("PATCH", "/api/v1/devices/"+f.devID, map[string]any{"group_id": lab.Data.ID}, 200, nil, "If-Match", dev.Data.ETag)
	if sees(f.h.as(goes.Data.ID), "ses_rev_c") {
		t.Fatal("a grantee outside the new group still sees the ended session")
	}
	if !sees(f.h.as(stays.Data.ID), "ses_rev_c") {
		t.Fatal("a grantee still in the new group lost the ended session")
	}
}
