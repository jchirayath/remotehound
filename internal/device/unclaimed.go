package device

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/integrity"
	"github.com/jchirayath/remotehound/internal/model"
)

// UnclaimedWindow: a tunnel listener connection with no Connect behind it is
// taken for one of Guacamole's own reconnects when someone had a session on
// that device and service in this window (ADR-0018). Betty's 20 ownerless
// sessions in three weeks all followed a real one within minutes.
const UnclaimedWindow = 12 * time.Hour

// anyPending reports whether a Connect click for device and service is
// waiting to be claimed (whoever made it).
func (s *Service) anyPending(deviceID, kind string) bool {
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	now := time.Now()
	for _, p := range s.pending {
		if p.deviceID == deviceID && p.kind == kind && p.until.After(now) {
			return true
		}
	}
	return false
}

// checkUnclaimed raises integrity.session_unclaimed for a listener connection
// nobody clicked Connect for (ADR-0018) when it is not explainable as a
// Guacamole reconnect: it came from an address that is not guacd's, or nobody
// had a session on that device and service in the last UnclaimedWindow.
func (s *Service) checkUnclaimed(sess *model.Session) {
	reason := ""
	if s.GuacdAddrs != nil {
		if addrs := s.GuacdAddrs(); len(addrs) > 0 && !slices.Contains(addrs, sess.ClientAddress) {
			reason = "not_guacd"
		}
	}
	if reason == "" {
		recent := false
		since := sess.StartedAt.Add(-UnclaimedWindow)
		counts := func(o *model.Session) bool {
			if o.ID == sess.ID || o.DeviceID != sess.DeviceID || o.Service != sess.Service || o.UserID == "" {
				return false
			}
			// An open session counts only by its start: one a crash left open
			// must not silence this for good.
			return o.StartedAt.After(since) || (!o.EndedAt.IsZero() && o.EndedAt.After(since))
		}
		s.Store.View(func(st *model.State) {
			for _, o := range st.Sessions {
				if counts(o) {
					recent = true
					return
				}
			}
		})
		if h := s.Store.History(); !recent && h != nil {
			// Ended sessions, newest end first; one that ended before since
			// cannot count (its start is earlier still). The hour allows for
			// records a little out of order.
			_ = store.ScanSessions(h, true, func(r store.HistoryRecord, o *model.Session) bool {
				if r.At.Before(since.Add(-time.Hour)) {
					return false
				}
				recent = counts(o)
				return !recent
			})
		}
		if recent {
			return // one of Guacamole's reconnects, most likely: the session is recorded without an owner, as before
		}
		reason = "no_recent_session"
	}
	held, ok := unclaimedBudget.take(sess.DeviceID+"/"+sess.Service, sess.StartedAt)
	if !ok {
		return // over the hourly cap for this device and service: counted, said with the next one
	}
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: sess.DeviceID})
	var rec integrity.Recorder
	if s.Audit != nil {
		rec = s.Audit
	}
	integrity.Signal(ctx, rec, integrity.SessionUnclaimed, "device:"+sess.DeviceID, map[string]any{
		"service": sess.Service, "origin": sess.ClientAddress, "reason": reason, "session_id": sess.ID, "held_back": held})
}

// unclaimedPerHour caps integrity.session_unclaimed per device and service:
// something on the internal network reconnecting in a loop must not fill the
// audit log. Those beyond it are counted and named (held_back) in the next.
const unclaimedPerHour = 5

type hourlyCap struct {
	mu sync.Mutex
	m  map[string]*capWindow
}

type capWindow struct {
	start      time.Time
	used, held int
}

var unclaimedBudget = &hourlyCap{m: map[string]*capWindow{}}

// take reports whether one more signal for key fits this hour, and how many
// were held back since the last one that did.
func (c *hourlyCap) take(key string, now time.Time) (held int, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := c.m[key]
	if w == nil || now.Sub(w.start) >= time.Hour {
		if len(c.m) >= 4096 {
			c.m = map[string]*capWindow{}
		}
		prev := 0
		if w != nil {
			prev = w.held
		}
		w = &capWindow{start: now, held: prev}
		c.m[key] = w
	}
	if w.used >= unclaimedPerHour {
		w.held++
		return 0, false
	}
	w.used++
	held, w.held = w.held, 0
	return held, true
}

// recordJoin remembers a join link this run minted until it expires.
func (s *Service) recordJoin(connID string, until time.Time) {
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	if s.mintedJoins == nil {
		s.mintedJoins = map[string]time.Time{}
	}
	now := time.Now()
	for id, u := range s.mintedJoins {
		if !u.After(now) {
			delete(s.mintedJoins, id)
		}
	}
	s.mintedJoins[connID] = until
}

// joinMinted reports whether this run minted a still-live join link for connID.
func (s *Service) joinMinted(connID string, now time.Time) bool {
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	u, ok := s.mintedJoins[connID]
	return ok && u.After(now)
}
