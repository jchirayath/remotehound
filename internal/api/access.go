package api

import (
	"context"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/model"
)

// EndUserAccess is called whenever a user's rights shrink or might have changed
// (role, groups, disabled, deleted, an IdP role mapping change). Bumping
// SessionGen only ends RemoteHound's cookie; a desktop already open in
// Guacamole would keep running. So, with the simplest correct rule (no
// per-device re-evaluation):
//   - every live session the user OWNS is terminated at the tunnel;
//   - every share granted TO the user on someone else's session is removed,
//     so they cannot rejoin (the owner can share again if still wanted);
//   - their Guacamole sessions are revoked, which closes any connection they
//     joined as a grantee without ending the owner's session.
//
// One audit record per call, only when something was ended or removed.
func (s *Server) EndUserAccess(ctx context.Context, userID, reason string) {
	var live []string
	granted := false
	s.Store.View(func(st *model.State) {
		for _, ss := range st.Sessions {
			if ss.UserID == userID && ss.EndedAt.IsZero() {
				live = append(live, ss.ID)
			}
			for _, sh := range ss.Shares {
				if sh.UserID == userID {
					granted = true
				}
			}
		}
	})
	sort.Strings(live)
	ended := []string{}
	for _, id := range live {
		if s.Tunnel.TerminateSession(id) {
			ended = append(ended, id)
		}
	}
	unshared := []string{}
	var shareErr error
	if granted {
		now := time.Now().UTC()
		shareErr = s.Store.Update(func(st *model.State) error {
			unshared = unshared[:0]
			for _, ss := range st.Sessions {
				kept := ss.Shares[:0]
				for _, sh := range ss.Shares {
					if sh.UserID != userID {
						kept = append(kept, sh)
					}
				}
				if len(kept) != len(ss.Shares) {
					ss.Shares = kept
					ss.Touch(now)
					unshared = append(unshared, ss.ID)
				}
			}
			return nil
		})
		sort.Strings(unshared)
	}
	// Ended sessions are in the history, which is not changed: their shares
	// are revoked in the state (a grantee could still see them otherwise).
	if s.Devices != nil {
		ids, err := s.Devices.RevokeEndedShares(func(_ *model.Session, sh model.Share) bool { return sh.UserID == userID })
		shareErr = errors.Join(shareErr, err)
		unshared = mergeIDs(unshared, ids)
	}
	revoked := 0
	if s.GuacSessions != nil {
		revoked = s.GuacSessions.Revoke(ctx, userID)
	}
	web := s.revokeWeb(userID, "access_changed")
	s.GuacHost.RevokeUser(userID)                                 // nil host: none; as at Sign out, not left to the generation bump alone
	jump, termErr := s.closeTerminalFor(userID, "access_changed") // the window closes too: open it again with a passkey
	if shareErr != nil {
		unshared = []string{} // the store kept them
	}
	err := errors.Join(shareErr, termErr)
	if err == nil && len(ended) == 0 && len(unshared) == 0 && revoked == 0 && web == 0 && jump == 0 {
		return
	}
	attrs := map[string]any{"reason": reason, "sessions": ended, "shares_removed": unshared, "guacamole_sessions": revoked, "web_sign_ins": web,
		"terminal_logins": jump}
	if err != nil {
		logx.L().WarnContext(ctx, "Access change not fully saved", logx.Event("user.sessions_ended"), logx.Err(err))
		attrs["error"] = err.Error()
		s.Audit.Record(ctx, "user.sessions_ended", audit.Failure, "user:"+userID, attrs)
		return
	}
	s.Audit.Record(ctx, "user.sessions_ended", audit.Success, "user:"+userID, attrs)
}

// EndDeviceAccessLost is EndUserAccess seen from the device: it is called
// after a device moved from group oldGroup to another, when the people who
// may reach it changed although no user did. Everyone who could connect to it
// before and cannot now loses what they have, open or not:
//   - a live session on it whose owner may no longer connect to it is
//     terminated at the tunnel, and so is every unattributed one (whoever is
//     behind it may be one of them; someone still allowed connects again);
//   - a share on a session on it whose grantee no longer sees its group is
//     removed (a share needs that, as when it is made);
//   - the Guacamole sessions of everyone who lost access are revoked — also of
//     those with nothing open on it now, since a token from an earlier
//     session can pick the connection again in Guacamole, which the tunnel
//     cannot tell from a new one — and their pending connect links for it are
//     dropped, so a connection is never credited to them. (Guacamole sessions
//     are revoked per person, so their desktops on other devices close too;
//     they connect again from RemoteHound.)
//
// The Guacamole gate checks every new connect or join against the device's
// group as it is now (device.BlobAllowed), so a link minted before the move
// does not work either. One audit record per call, only when something ended.
func (s *Server) EndDeviceAccessLost(ctx context.Context, deviceID, oldGroup, reason string) {
	var live, users []string
	type grant struct{ session, user string }
	var drop []grant
	lost := map[string]bool{}
	sees := map[string]bool{} // users who see the device's group now
	s.Store.View(func(st *model.State) {
		d := st.Devices[deviceID]
		if d == nil {
			return
		}
		actor := func(id string) *authz.Actor {
			u := st.Users[id]
			if u == nil {
				return nil
			}
			return &authz.Actor{UserID: u.ID, Role: u.Role, GroupIDs: u.GroupIDs}
		}
		now, was := authz.Resource{GroupID: d.GroupID}, authz.Resource{GroupID: oldGroup}
		for id := range st.Users {
			a := actor(id)
			if authz.Can(a, authz.DeviceConnect, was) && !authz.Can(a, authz.DeviceConnect, now) {
				lost[id] = true
			}
			sees[id] = authz.SeesGroup(a, d.GroupID)
		}
		for _, ss := range st.Sessions {
			if ss.DeviceID != deviceID || !ss.EndedAt.IsZero() {
				continue
			}
			if ss.UserID == "" || !authz.Can(actor(ss.UserID), authz.DeviceConnect, now) {
				live = append(live, ss.ID)
				if ss.UserID != "" {
					lost[ss.UserID] = true
				}
			}
			for _, sh := range ss.Shares {
				if a := actor(sh.UserID); a == nil || !authz.SeesGroup(a, d.GroupID) {
					drop = append(drop, grant{ss.ID, sh.UserID})
					lost[sh.UserID] = true
				}
			}
		}
		for u := range lost {
			users = append(users, u)
		}
	})
	sort.Strings(live)
	sort.Strings(users)
	links := 0
	if s.Devices != nil {
		links = s.Devices.ForgetLinks(deviceID, lost)
	}
	// Shares first: a session terminated below moves to the history as it
	// ends (its record is not changed after that), so it goes with the shares
	// that are left.
	unshared := []string{}
	if len(drop) > 0 {
		gone := map[grant]bool{}
		for _, g := range drop {
			gone[g] = true
		}
		now := time.Now().UTC()
		if err := s.Store.Update(func(st *model.State) error {
			unshared = unshared[:0]
			for _, ss := range st.Sessions {
				if ss.DeviceID != deviceID {
					continue
				}
				kept := ss.Shares[:0]
				for _, sh := range ss.Shares {
					if !gone[grant{ss.ID, sh.UserID}] {
						kept = append(kept, sh)
					}
				}
				if len(kept) != len(ss.Shares) {
					ss.Shares = kept
					ss.Touch(now)
					unshared = append(unshared, ss.ID)
				}
			}
			return nil
		}); err != nil {
			// The shares stay (the gate's join check still sees them): say so.
			s.Audit.Record(ctx, "device.access_ended", audit.Failure, "device:"+deviceID,
				map[string]any{"reason": reason, "error": "shares not removed", "users": users})
			unshared = unshared[:0]
		}
		sort.Strings(unshared)
	}
	ended := []string{}
	for _, id := range live {
		if s.Tunnel.TerminateSession(id) {
			ended = append(ended, id)
		}
	}
	// Shares on its ended sessions (in the history, which is not changed,
	// including those just terminated) are revoked in the state.
	if s.Devices != nil && len(sees) > 0 {
		ids, err := s.Devices.RevokeEndedShares(func(ss *model.Session, sh model.Share) bool {
			return ss.DeviceID == deviceID && !sees[sh.UserID]
		})
		if err != nil {
			s.Audit.Record(ctx, "device.access_ended", audit.Failure, "device:"+deviceID,
				map[string]any{"reason": reason, "error": "shares on ended sessions not removed", "users": users})
		}
		unshared = mergeIDs(unshared, ids)
	}
	revoked := 0
	if s.GuacSessions != nil {
		for _, u := range users {
			revoked += s.GuacSessions.Revoke(ctx, u)
		}
	}
	web := 0
	for _, u := range users {
		web += s.revokeWeb(u, "access_changed")
	}
	if len(ended) == 0 && len(unshared) == 0 && revoked == 0 && links == 0 && web == 0 {
		return
	}
	s.Audit.Record(ctx, "device.access_ended", audit.Success, "device:"+deviceID,
		map[string]any{"reason": reason, "sessions": ended, "shares_removed": unshared, "users": users,
			"guacamole_sessions": revoked, "links_dropped": links, "web_sign_ins": web})
}

// mergeIDs adds ids to a sorted list once each, sorted.
func mergeIDs(list, ids []string) []string {
	for _, id := range ids {
		if !slices.Contains(list, id) {
			list = append(list, id)
		}
	}
	slices.Sort(list)
	return list
}
