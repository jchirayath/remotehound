// @feature:sessions
package device

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/tunnel"
)

// The sessions list reads live sessions from the state and ended ones from the
// history; every filter and every page is what the old single list gave: the
// same sessions in the same order (newest start first, then ID), the same
// totals and tokens. Built against a reference over all sessions in memory.
func TestListSessionsAcrossHistoryMatchesOneList(t *testing.T) {
	t0 := time.Now().UTC().Add(-48 * time.Hour)
	var all []*model.Session
	for i := range 37 {
		id := fmt.Sprintf("ses_%02d", i)
		ss := &model.Session{Meta: model.Meta{ID: id}, DeviceID: []string{"dev_1", "dev_2"}[i%2], UserID: []string{"usr_a", "usr_b", "usr_c"}[i%3],
			StartedAt: t0.Add(time.Duration(i/3) * time.Minute), Shares: []model.Share{}} // three to a start time: ties
		if i%4 == 0 {
			ss.Shares = []model.Share{{UserID: "usr_a", Mode: model.ShareView, ExpiresAt: time.Now().Add(time.Hour)}}
		}
		all = append(all, ss)
	}
	ended := func(ss *model.Session) bool { return ss.ID[len(ss.ID)-1]%3 != 0 } // two thirds
	fs, err := store.Open(t.TempDir(), func(st *model.State) {
		st.Devices["dev_1"] = &model.Device{Meta: model.Meta{ID: "dev_1"}, Name: "one"}
		st.Devices["dev_2"] = &model.Device{Meta: model.Meta{ID: "dev_2"}, Name: "two"}
		for _, ss := range all {
			cp := *ss
			st.Sessions[ss.ID] = &cp
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.Update(func(st *model.State) error { // they end: into the history
		for _, ss := range st.Sessions {
			if ended(ss) {
				ss.EndedAt = ss.StartedAt.Add(time.Hour)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, ss := range all {
		if ended(ss) {
			ss.EndedAt = ss.StartedAt.Add(time.Hour)
		}
	}
	n := 0
	fs.View(func(st *model.State) { n = len(st.Sessions) })
	if n == 0 || n == len(all) || fs.History().Len() != len(all)-n {
		t.Fatalf("precondition: %d live in the state, %d in the history", n, fs.History().Len())
	}
	s := &Service{Store: fs}

	// reference: the old ListSessions over one in-memory list.
	reference := func(a *authz.Actor, f SessionFilter) ([]string, string, int, error) {
		now := time.Now().UTC()
		var keep []*model.Session
		for _, ss := range all {
			if !authz.CanSeeSession(a, ss, now) || (f.DeviceID != "" && ss.DeviceID != f.DeviceID) {
				continue
			}
			if f.Active != nil && *f.Active != ss.EndedAt.IsZero() {
				continue
			}
			if f.Scope == "mine" && ss.UserID != a.UserID || f.Scope == "shared" && ss.ActiveShare(a.UserID, now) == nil {
				continue
			}
			keep = append(keep, ss)
		}
		slices.SortFunc(keep, sessionOrder)
		page, next, err := store.PageOf(keep, func(ss *model.Session) string { return ss.ID }, f.PageSize, f.PageToken)
		if err != nil {
			return nil, "", 0, err
		}
		var ids []string
		for _, ss := range page {
			ids = append(ids, ss.ID)
		}
		return ids, next, len(keep), nil
	}
	yes, no := true, false
	actors := []*authz.Actor{{UserID: "usr_a", Role: model.RoleOperator}, {UserID: "usr_admin", Role: model.RoleAdmin}}
	for _, a := range actors {
		for _, f := range []SessionFilter{{}, {Active: &yes}, {Active: &no}, {DeviceID: "dev_2"}, {Scope: "mine"}, {Scope: "shared"}, {Scope: "mine", Active: &no}} {
			for _, size := range []int{0, 1, 4, 7, 500} {
				f.PageSize, f.PageToken = size, ""
				for pages := 0; ; pages++ {
					wantIDs, wantNext, wantTotal, _ := reference(a, f)
					got, next, total, err := s.ListSessions(a, f)
					if err != nil {
						t.Fatal(err)
					}
					var gotIDs []string
					for _, v := range got {
						gotIDs = append(gotIDs, v.ID)
						if (v.EndedAt == nil) != v.Active || v.DeviceName == "" {
							t.Fatalf("view: %+v", v)
						}
					}
					if fmt.Sprint(gotIDs) != fmt.Sprint(wantIDs) || next != wantNext || total != wantTotal {
						t.Fatalf("%s %+v page %d:\n got %v %q %d\nwant %v %q %d", a.UserID, f, pages, gotIDs, next, total, wantIDs, wantNext, wantTotal)
					}
					if next == "" || pages > 40 {
						break
					}
					f.PageToken = next
				}
				// An unknown token, or one outside this filter (a live session
				// for active=false, an ended one in the history for active=true):
				// BAD_PAGE_TOKEN, as the single list answered.
				for _, tok := range []string{"ses_unknown", "ses_00", "ses_01"} {
					f.PageToken = tok
					_, _, _, wantErr := reference(a, f)
					got, _, _, err := s.ListSessions(a, f)
					if (wantErr == nil) != (err == nil) || (err != nil && (apierr.As(err).Code != apierr.CodeBadPageToken || got != nil)) {
						t.Fatalf("token %s %+v: got %v, want %v", tok, f, err, wantErr)
					}
				}
			}
		}
	}
}

// Actions on an ended session (now in the history) answer as they did when it
// was in the state; an unknown one stays 404.
func TestActionsOnEndedSessionInHistory(t *testing.T) {
	fs, err := store.Open(t.TempDir(), func(st *model.State) {
		st.Devices["dev_1"] = &model.Device{Meta: model.Meta{ID: "dev_1"}, Name: "one", GroupID: "grp_1"}
		st.Users["usr_b"] = &model.User{Meta: model.Meta{ID: "usr_b"}, Role: model.RoleAdmin}
		st.Sessions["ses_x"] = &model.Session{Meta: model.Meta{ID: "ses_x"}, DeviceID: "dev_1", UserID: "usr_a",
			StartedAt: time.Now().Add(-time.Hour), EndedAt: time.Now(), Shares: []model.Share{}}
	})
	if err != nil {
		t.Fatal(err)
	}
	fs.View(func(st *model.State) {
		if len(st.Sessions) != 0 {
			t.Fatal("precondition: the ended session is in the history")
		}
	})
	s := &Service{Store: fs, Tunnel: &tunnel.Server{}}
	owner := &authz.Actor{UserID: "usr_a", Role: model.RoleOperator, GroupIDs: []string{"grp_1"}}
	stranger := &authz.Actor{UserID: "usr_z", Role: model.RoleOperator}
	status := func(err error) int {
		if err == nil {
			return 200
		}
		return apierr.As(err).Status
	}
	if _, err := s.Share(t.Context(), owner, "ses_x", "usr_b", model.ShareView, time.Hour); status(err) != 403 {
		t.Fatalf("share: %v", err)
	}
	if _, err := s.Unshare(t.Context(), owner, "ses_x", "usr_b"); status(err) != 200 { // recorded as a revocation
		t.Fatalf("unshare: %v", err)
	}
	if _, err := s.Join(t.Context(), owner, "ses_x"); status(err) != 403 {
		t.Fatalf("join: %v", err)
	}
	if err := s.Terminate(t.Context(), owner, "ses_x"); status(err) != 409 {
		t.Fatalf("terminate: %v", err)
	}
	for _, id := range []string{"ses_x", "ses_unknown"} { // someone who cannot see it
		if _, err := s.Share(t.Context(), stranger, id, "usr_b", model.ShareView, time.Hour); status(err) != 404 {
			t.Fatalf("share as a stranger %s: %v", id, err)
		}
		if _, err := s.Unshare(t.Context(), stranger, id, "usr_b"); status(err) != 404 {
			t.Fatalf("unshare as a stranger %s: %v", id, err)
		}
		if err := s.Terminate(t.Context(), stranger, id); status(err) != 404 {
			t.Fatalf("terminate as a stranger %s: %v", id, err)
		}
		if _, err := s.Join(t.Context(), stranger, id); status(err) != 404 {
			t.Fatalf("join as a stranger %s: %v", id, err)
		}
	}
}
