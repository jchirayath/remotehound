package device

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/guac"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/posture"
)

// SessionView is a session as the caller may see it. The can_* flags are
// computed by the same authz rules the server enforces (UI gating only).
type SessionView struct {
	ID            string      `json:"id"`
	DeviceID      string      `json:"device_id"`
	DeviceName    string      `json:"device_name"`
	DeviceDeleted bool        `json:"device_deleted,omitempty"`
	Service       string      `json:"service"`
	ServiceName   string      `json:"service_name,omitempty"` // an added service's name (ADR-0020)
	Via           string      `json:"via,omitempty"`          // "web" or "terminal" (ADR-0020); "" = the console
	UserID        string      `json:"user_id"`
	UserEmail     string      `json:"user_email"`
	StartedAt     time.Time   `json:"started_at"`
	EndedAt       *time.Time  `json:"ended_at"`
	Active        bool        `json:"active"`
	BytesIn       int64       `json:"bytes_in"`
	BytesOut      int64       `json:"bytes_out"`
	Recording     string      `json:"recording"`
	Mine          bool        `json:"mine"`
	Shares        []ShareView `json:"shares"`
	MyShare       *ShareView  `json:"my_share"`
	CanJoin       bool        `json:"can_join"`
	CanShare      bool        `json:"can_share"`
	CanTerminate  bool        `json:"can_terminate"`
}

// ShareView is a grant with the grantee's email.
type ShareView struct {
	UserID    string    `json:"user_id"`
	UserEmail string    `json:"user_email"`
	Mode      string    `json:"mode"`
	ExpiresAt time.Time `json:"expires_at"`
}

// SessionFilter for ListSessions.
type SessionFilter struct {
	DeviceID  string
	Active    *bool
	Scope     string // "" = everything visible, "mine", "shared"
	PageSize  int
	PageToken string
}

func toSessionView(a *authz.Actor, ss *model.Session, st *model.State, now time.Time) SessionView {
	devGroup := ""
	if d := st.Devices[ss.DeviceID]; d != nil {
		devGroup = d.GroupID
	}
	v := SessionView{ID: ss.ID, DeviceID: ss.DeviceID, DeviceName: "(deleted device)", Service: ss.Service, UserID: ss.UserID,
		StartedAt: ss.StartedAt, Active: ss.EndedAt.IsZero(), BytesIn: ss.BytesIn, BytesOut: ss.BytesOut, Recording: ss.Recording,
		Mine: ss.UserID == a.UserID, Shares: []ShareView{}, Via: ss.Via,
		CanJoin: authz.CanJoinSession(a, ss, devGroup, now) && ss.GuacConnID != "", CanShare: authz.CanShareSession(a, ss) && ss.Via == "", CanTerminate: authz.CanEndSession(a, ss) && ss.EndedAt.IsZero()}
	if d := st.Devices[ss.DeviceID]; d != nil {
		v.DeviceName = d.Name
		if strings.HasPrefix(ss.Service, model.ExtraServicePrefix+"_") {
			v.ServiceName = serviceLabel(d, ss.Service)
		}
	} else {
		v.DeviceDeleted = true
		// Keep the name people knew it by: the enrollment that created it remembers it.
		for _, e := range st.Enrollments {
			if e.DeviceID == ss.DeviceID && e.Name != "" {
				v.DeviceName = e.Name + " (deleted device)"
				break
			}
		}
	}
	if u := st.Users[ss.UserID]; u != nil {
		v.UserEmail = u.Email
	}
	if !ss.EndedAt.IsZero() {
		t := ss.EndedAt
		v.EndedAt = &t
	}
	for _, sh := range ss.Shares {
		if !now.Before(sh.ExpiresAt) {
			continue
		}
		sv := ShareView{UserID: sh.UserID, Mode: sh.Mode, ExpiresAt: sh.ExpiresAt}
		if u := st.Users[sh.UserID]; u != nil {
			sv.UserEmail = u.Email
		}
		// Only the owner and admins see the whole share list; a grantee sees their own grant.
		if v.Mine || a.IsAdmin() {
			v.Shares = append(v.Shares, sv)
		}
		if sh.UserID == a.UserID {
			cp := sv
			v.MyShare = &cp
		}
	}
	return v
}

// ListSessions returns the sessions the actor may see: their own, those shared
// with them, and (admins) every session's metadata. Live sessions come from
// the state, ended ones from the history; newest start first (then ID), so the
// order and the pages are what they were when both lived in the state.
//
// Memory stays bounded whatever the history's size: the history is read as a
// stream, once to count and find the page token, once more to keep only the
// page (at most PageSize+1 sessions held at a time, plus the live ones). A
// token that names no session in the list is BAD_PAGE_TOKEN, as store.PageOf
// answers.
func (s *Service) ListSessions(a *authz.Actor, f SessionFilter) ([]SessionView, string, int, error) {
	now := time.Now().UTC()
	match := func(ss *model.Session) bool {
		if !authz.CanSeeSession(a, ss, now) || (f.DeviceID != "" && ss.DeviceID != f.DeviceID) {
			return false
		}
		if f.Active != nil && *f.Active != ss.EndedAt.IsZero() {
			return false
		}
		switch f.Scope {
		case "mine":
			return ss.UserID == a.UserID
		case "shared":
			return ss.ActiveShare(a.UserID, now) != nil
		}
		return true
	}
	// The state first, then the history: a session ending in between is then
	// in both (and the history's ended copy wins), never in neither.
	live := map[string]*model.Session{}
	var revs []model.ShareRevocation // shares removed from ended sessions
	s.Store.View(func(st *model.State) {
		revs = slices.Clone(st.ShareRevocations)
		for _, ss := range st.Sessions {
			if match(ss) {
				cp := *ss
				cp.Shares = slices.Clone(ss.Shares)
				live[ss.ID] = &cp
			}
		}
	})
	var snap *store.HistorySnapshot
	if h := s.Store.History(); h != nil && (f.Active == nil || !*f.Active) {
		var err error
		if snap, err = h.Snapshot(); err != nil {
			logx.L().Error("Could not read the session history", logx.Event("session.history_failed"), logx.Err(err))
			snap = nil
		}
	}
	if snap != nil {
		defer snap.Close()
	}
	ended := func(fn func(*model.Session)) {
		if snap == nil {
			return
		}
		_ = snap.Scan(func(r store.HistoryRecord) bool {
			if r.Kind != store.KindSession {
				return true
			}
			ss, err := r.Session()
			if err != nil {
				return true
			}
			delete(live, ss.ID) // the history's ended copy wins, matched or not
			model.DropRevoked(ss, revs)
			if match(ss) {
				fn(ss)
			}
			return true
		})
	}

	// Pass 1: the total, the sort key of the page token, and which live
	// sessions have ended meanwhile.
	total := 0
	var tok *model.Session
	ended(func(ss *model.Session) {
		total++
		if f.PageToken != "" && ss.ID == f.PageToken {
			tok = ss
		}
	})
	total += len(live)
	if t := live[f.PageToken]; f.PageToken != "" && t != nil {
		tok = t
	}
	if f.PageToken != "" && tok == nil {
		return nil, "", 0, apierr.BadPageToken()
	}
	// Pass 2: the page, after the token.
	size := f.PageSize
	if size <= 0 {
		size = 50
	}
	if size > 200 {
		size = 200
	}
	var cand []*model.Session
	keep := func(ss *model.Session) {
		if tok != nil && !sessionBefore(tok, ss) {
			return
		}
		cand = append(cand, ss)
		if len(cand) > 4*(size+1) {
			slices.SortFunc(cand, sessionOrder)
			cand = cand[:size+1]
		}
	}
	for _, ss := range live {
		keep(ss)
	}
	if snap != nil && len(live) < total {
		ended(keep)
	}
	slices.SortFunc(cand, sessionOrder)
	next := ""
	if len(cand) > size {
		cand = cand[:size]
		next = cand[size-1].ID
	}
	out := make([]SessionView, len(cand))
	s.Store.View(func(st *model.State) {
		for i, ss := range cand {
			out[i] = toSessionView(a, ss, st, now) // only the page's views are built
		}
	})
	return out, next, total, nil
}

// sessionOrder sorts sessions newest start first, then by ID (descending).
func sessionOrder(x, y *model.Session) int {
	if c := y.StartedAt.Compare(x.StartedAt); c != 0 {
		return c
	}
	return strings.Compare(y.ID, x.ID)
}

// sessionBefore reports whether x sorts before y.
func sessionBefore(x, y *model.Session) bool { return sessionOrder(x, y) < 0 }

// findSession returns a copy of the session with that ID: the live one from
// the state, or an ended one from the history (without the shares removed
// since it ended). ended reports which.
func (s *Service) findSession(id string) (ss *model.Session, ended bool) {
	var revs []model.ShareRevocation
	s.Store.View(func(st *model.State) {
		if x, ok := st.Sessions[id]; ok {
			cp := *x
			cp.Shares = slices.Clone(x.Shares)
			ss = &cp
		}
		revs = slices.Clone(st.ShareRevocations)
	})
	if ss != nil {
		return ss, false
	}
	if h := s.Store.History(); h != nil {
		if x := store.FindSession(h, id); x != nil {
			model.DropRevoked(x, revs)
			return x, true
		}
	}
	return nil, false
}

// RevokeEndedShares records, for every ended session that may still have a
// live share (it ended less than model.ShareTTLMax ago), the removal of each
// live share drop selects (the history is not changed: State.RevokeShare).
// It returns the sessions it removed a share from.
func (s *Service) RevokeEndedShares(drop func(ss *model.Session, sh model.Share) bool) ([]string, error) {
	h := s.Store.History()
	if h == nil {
		return nil, nil
	}
	now := time.Now().UTC()
	type grant struct {
		session, user string
		until         time.Time
	}
	var revs []model.ShareRevocation
	s.Store.View(func(st *model.State) { revs = slices.Clone(st.ShareRevocations) })
	var found []grant
	err := store.ScanSessions(h, true, func(r store.HistoryRecord, ss *model.Session) bool {
		if r.At.Before(now.Add(-model.ShareTTLMax - time.Hour)) { // newest end first; the hour allows for order
			return false
		}
		model.DropRevoked(ss, revs)
		for _, sh := range ss.Shares {
			if now.Before(sh.ExpiresAt) && drop(ss, sh) {
				found = append(found, grant{ss.ID, sh.UserID, sh.ExpiresAt})
			}
		}
		return true
	})
	if err != nil || len(found) == 0 {
		return nil, err
	}
	err = s.Store.Update(func(st *model.State) error {
		for _, g := range found {
			st.RevokeShare(g.session, g.user, g.until, now)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(found))
	for _, g := range found {
		if !slices.Contains(ids, g.session) {
			ids = append(ids, g.session)
		}
	}
	slices.Sort(ids)
	return ids, nil
}

func (s *Service) sessionNotFound() error {
	return apierr.NotFound(apierr.CodeSessionNotFound, "No session with that ID (or you cannot see it).")
}

// Share lets the owner grant another user view or control of a live session.
func (s *Service) Share(ctx context.Context, a *authz.Actor, sessionID, userID, mode string, ttl time.Duration) (SessionView, error) {
	now := time.Now().UTC()
	var out SessionView
	err := s.Store.Update(func(st *model.State) error {
		ss, ok := st.Sessions[sessionID]
		if !ok || !authz.CanSeeSession(a, ss, now) {
			return s.sessionNotFound()
		}
		if !authz.CanShareSession(a, ss) {
			return apierr.Forbidden("Only the person who opened a live session can share it.")
		}
		if d := st.Devices[ss.DeviceID]; d != nil {
			if ex := d.ExtraService(ss.Service); ex != nil && model.WebKind(ex.Kind) {
				return apierr.Conflict(apierr.CodeValidation, "A web page is not shared: the other person opens it themselves.")
			}
		}
		if ss.Via == model.ViaTerminal {
			return apierr.Conflict(apierr.CodeValidation, "A connection from someone's own terminal is not shared.")
		}
		if userID == a.UserID {
			return apierr.Validation([]apierr.FieldError{{Pointer: "/user_id", Code: "SELF", Detail: "You already own this session."}})
		}
		u, ok := st.Users[userID]
		if !ok || u.Disabled {
			return apierr.Validation([]apierr.FieldError{{Pointer: "/user_id", Code: "NOT_FOUND", Detail: "Pick an active user."}})
		}
		// Only someone who may see the device: a member of its group, or an
		// admin. (A non-admin owner's devices are in their own groups, so this
		// is at least as strict as "shares a group with the owner".)
		groupID := ""
		if d := st.Devices[ss.DeviceID]; d != nil {
			groupID = d.GroupID
		}
		if !authz.SeesGroup(&authz.Actor{UserID: u.ID, Role: u.Role, GroupIDs: u.GroupIDs}, groupID) {
			return apierr.Validation([]apierr.FieldError{{Pointer: "/user_id", Code: "NO_ACCESS", Detail: "Pick someone in this device's group (or an admin)."}})
		}
		if mode == model.ShareControl && u.Role == model.RoleViewer {
			return apierr.Validation([]apierr.FieldError{{Pointer: "/mode", Code: "ROLE", Detail: "Viewers can only be given view access."}})
		}
		// No new shares into a device at risk (ADR-0015).
		if d := st.Devices[ss.DeviceID]; d != nil && posture.AtRisk(st, d.ID) {
			return apierr.Conflict(apierr.CodeDeviceAtRisk, atRiskDetail(d.Name))
		}
		kept := ss.Shares[:0]
		for _, sh := range ss.Shares {
			if sh.UserID != userID && now.Before(sh.ExpiresAt) {
				kept = append(kept, sh)
			}
		}
		ss.Shares = append(kept, model.Share{UserID: userID, Mode: mode, CreatedAt: now, ExpiresAt: now.Add(ttl)})
		ss.Touch(now)
		out = toSessionView(a, ss, st, now)
		return nil
	})
	attrs := map[string]any{"grantee": userID, "mode": mode, "ttl_minutes": int(ttl.Minutes())}
	if err != nil && apierr.As(err).Code == apierr.CodeSessionNotFound {
		// An ended session is in the history: it is visible but not shared.
		if ss, ended := s.findSession(sessionID); ended && authz.CanSeeSession(a, ss, now) {
			err = apierr.Forbidden("Only the person who opened a live session can share it.")
		}
	}
	if err != nil {
		s.Audit.Record(ctx, "session.share", outcomeOf(err), "session:"+sessionID, attrs)
		return SessionView{}, err
	}
	s.Audit.Record(ctx, "session.share", audit.Success, "session:"+sessionID, attrs)
	return out, nil
}

// Unshare removes a grant (owner or admin).
func (s *Service) Unshare(ctx context.Context, a *authz.Actor, sessionID, userID string) (SessionView, error) {
	now := time.Now().UTC()
	var out SessionView
	err := s.Store.Update(func(st *model.State) error {
		ss, ok := st.Sessions[sessionID]
		if !ok || !authz.CanSeeSession(a, ss, now) {
			return s.sessionNotFound()
		}
		if ss.UserID != a.UserID && !a.IsAdmin() {
			return apierr.Forbidden("Only the session owner or an admin can remove access.")
		}
		kept := ss.Shares[:0]
		for _, sh := range ss.Shares {
			if sh.UserID != userID {
				kept = append(kept, sh)
			}
		}
		ss.Shares = kept
		ss.Touch(now)
		out = toSessionView(a, ss, st, now)
		return nil
	})
	if err != nil && apierr.As(err).Code == apierr.CodeSessionNotFound {
		// An ended session is in the history, which is not changed: the
		// removal is recorded in the state (a grantee could still see the
		// session until the share expired).
		if ss, ended := s.findSession(sessionID); ended && authz.CanSeeSession(a, ss, now) {
			if ss.UserID != a.UserID && !a.IsAdmin() {
				return SessionView{}, apierr.Forbidden("Only the session owner or an admin can remove access.")
			}
			err = s.Store.Update(func(st *model.State) error {
				for _, sh := range ss.Shares {
					if sh.UserID == userID {
						st.RevokeShare(sessionID, userID, sh.ExpiresAt, now)
					}
				}
				model.DropRevoked(ss, st.ShareRevocations)
				out = toSessionView(a, ss, st, now)
				return nil
			})
		}
	}
	if err == nil {
		s.Audit.Record(ctx, "session.unshare", audit.Success, "session:"+sessionID, map[string]any{"grantee": userID})
	}
	return out, err
}

// Join mints a token that joins the owner's live Guacamole connection — for
// the owner (rejoin) or a user with a live share. No role can bypass this.
func (s *Service) Join(ctx context.Context, a *authz.Actor, sessionID string) (ConnectResult, error) {
	now := time.Now().UTC()
	var ss model.Session
	var devName, devGroup, label string
	var ttlSec int
	found, atRisk := false, false
	if x, _ := s.findSession(sessionID); x != nil && authz.CanSeeSession(a, x, now) {
		ss, found = *x, true
	}
	s.Store.View(func(st *model.State) {
		if found {
			if d := st.Devices[ss.DeviceID]; d != nil {
				devName, devGroup, atRisk = d.Name, d.GroupID, posture.AtRisk(st, d.ID)
				if ex := d.ExtraService(ss.Service); ex != nil {
					label = ex.Name
				}
			}
		}
		ttlSec = st.Settings.ConnectTokenTTLSeconds
	})
	if !found {
		return ConnectResult{}, s.sessionNotFound()
	}
	if ss.UserID == a.UserID && !authz.Can(a, authz.DeviceConnect, authz.Resource{GroupID: devGroup}) {
		// The owner's rights changed since they opened it (demoted, removed from
		// the device's group, device deleted): rejoining would restore control.
		s.Audit.Record(ctx, "session.join", audit.Denied, "session:"+sessionID, map[string]any{"reason": "no_device_access"})
		if !authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: devGroup}) {
			return ConnectResult{}, s.sessionNotFound()
		}
		return ConnectResult{}, apierr.Forbidden("Your role no longer lets you connect to this device, so you cannot rejoin this session.")
	}
	if !authz.CanJoinSession(a, &ss, devGroup, now) {
		s.Audit.Record(ctx, "session.join", audit.Denied, "session:"+sessionID, nil)
		return ConnectResult{}, apierr.Forbidden("Only the session owner, or someone they shared it with, can join it.")
	}
	// A device at risk takes no new viewers or controllers, the owner's
	// rejoin included (ADR-0015); the open session itself is not ended.
	if atRisk {
		s.Audit.Record(ctx, "session.join", audit.Denied, "session:"+sessionID, map[string]any{"reason": apierr.CodeDeviceAtRisk})
		return ConnectResult{}, apierr.Conflict(apierr.CodeDeviceAtRisk, atRiskDetail(devName))
	}
	if ss.GuacConnID == "" {
		return ConnectResult{}, apierr.Conflict(apierr.CodeSessionNotFound, "This session cannot be joined (it was opened before sharing was available).")
	}
	params := map[string]string{}
	mode := "owner"
	if ss.UserID != a.UserID {
		mode = ss.ActiveShare(a.UserID, now).Mode
		// Re-check the grantee's CURRENT role: a user demoted to viewer after
		// receiving a control share must only watch.
		if mode == model.ShareView || a.Role == model.RoleViewer {
			mode = model.ShareView
			params["read-only"] = "true"
		}
	}
	ttl := time.Duration(ttlSec) * time.Second
	name := ConnectionName(devName, ss.Service) + " (shared)"
	if label != "" {
		name = ConnectionName(devName+" / "+label, "shared")
	}
	sealed, err := guac.Seal(s.Secrets.GuacJSONKey.Bytes(), guac.AuthData{Username: a.Email, Expires: guac.Expiry(now, ttl),
		Connections: map[string]guac.Connection{name: {Join: ss.GuacConnID, Parameters: params}}})
	if err != nil {
		return ConnectResult{}, apierr.Internal(err)
	}
	s.recordJoin(ss.GuacConnID, now.Add(ttl+30*time.Second))
	s.Audit.Record(ctx, "session.join", audit.Success, "session:"+sessionID, map[string]any{"mode": mode, "owner": ss.UserID})
	return ConnectResult{URL: guac.ConnectURL(s.GuacPublicPath, name, sealed), ExpiresAt: now.Add(ttl), ConnectionName: name}, nil
}

// Terminate ends a live session at the tunnel (owner or admin).
func (s *Service) Terminate(ctx context.Context, a *authz.Actor, sessionID string) error {
	now := time.Now().UTC()
	ss, _ := s.findSession(sessionID) // an ended one is refused below, as before
	if ss == nil || !authz.CanSeeSession(a, ss, now) {
		return s.sessionNotFound()
	}
	if !authz.CanEndSession(a, ss) {
		s.Audit.Record(ctx, "session.terminate", audit.Denied, "session:"+sessionID, nil)
		return apierr.Forbidden("Only the session owner or an admin can end it.")
	}
	if !s.Tunnel.TerminateSession(sessionID) && (s.EndWeb == nil || !s.EndWeb(sessionID)) {
		return apierr.Conflict(apierr.CodeSessionNotFound, "That session has already ended.")
	}
	s.Audit.Record(ctx, "session.terminate", audit.Success, "session:"+sessionID, map[string]any{"owner": ss.UserID, "by_admin": ss.UserID != a.UserID})
	return nil
}
