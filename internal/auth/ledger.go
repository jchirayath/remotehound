package auth

import (
	"context"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/integrity"
	"github.com/jchirayath/remotehound/internal/model"
)

// The sign-in ledger (ADR-0018). A session cookie is signed with the server's
// key, so one forged with a copy of RH_SECRET_KEY verifies like a real one. The
// ledger records each session RemoteHound issues; a correctly signed cookie
// issued after the ledger started that it does not hold is refused and raises
// integrity.session_forged.

// perUserSignIns bounds the ledger: each user keeps their newest sessions,
// and one more ends that user's oldest, never anyone else's. Only existing
// users sign in, so the ledger holds at most users × perUserSignIns entries;
// there is no overall cap that one account could fill to lock others out.
const perUserSignIns = 50

// Ledger timing. Entries are kept for the longest session the Settings allow
// (plus an hour), so raising the limit never makes a live session unknown.
// Cookies from before the ledger started are accepted for preLedgerGrace only:
// a key holder could otherwise backdate forged cookies for days.
const (
	keepSignIns    = 168*time.Hour + time.Hour
	preLedgerGrace = 24 * time.Hour
)

// MarkRestored records that this start found the state restored, recovered or
// edited (ADR-0018): sessions issued before now that the ledger lacks are
// refused without a forged signal.
func MarkRestored(st store.Store, now time.Time) error {
	return st.Update(func(s *model.State) error {
		if s.SignIns != nil {
			s.SignIns.RestoredAt = now.UTC().Truncate(time.Second)
		}
		return nil
	})
}

// StartLedger begins the ledger if the state has none (the first start of a
// version that keeps it, or after an older binary dropped it). Cookies issued
// before now cannot be checked; they are accepted for preLedgerGrace.
//
// It also clamps times set in the future (ADR-0018): a Since years ahead would
// make every forged cookie "from before the ledger", a future RestoredAt or
// eviction mark would refuse real sessions quietly. Only an edit of the state
// puts them there; future reports whether one was found.
func StartLedger(st store.Store, now time.Time) (future bool, err error) {
	now = now.UTC().Truncate(time.Second)
	limit := now.Add(time.Minute) // clock skew between restarts
	err = st.Update(func(s *model.State) error {
		l := s.SignIns
		if l == nil {
			s.SignIns = &model.SignInLedger{Since: now, Entries: map[string]model.SignIn{}}
			return nil
		}
		if l.Since.After(limit) {
			l.Since, future = now, true
		}
		if l.RestoredAt.After(limit) {
			l.RestoredAt, future = now, true
		}
		for u, at := range l.Evicted {
			if at.After(limit) {
				l.Evicted[u], future = now, true
			}
		}
		for k, e := range l.Entries {
			if e.IssuedAt.After(limit) {
				delete(l.Entries, k)
				future = true
			}
		}
		return nil
	})
	return future, err
}

// StartSession issues a session cookie for u and records it in the ledger.
// If the ledger cannot be written, the cookie is withdrawn and the sign-in
// fails: a session the ledger does not hold would be refused anyway.
func (a *Authenticator) StartSession(w http.ResponseWriter, u *model.User) error {
	sid, issued := a.Sessions.Issue(w, u.ID, u.SessionGen)
	now := issued
	err := a.Store.Update(func(s *model.State) error {
		if s.SignIns == nil {
			s.SignIns = &model.SignInLedger{Since: now.Truncate(time.Second), Entries: map[string]model.SignIn{}}
		}
		if s.SignIns.Entries == nil {
			s.SignIns.Entries = map[string]model.SignIn{}
		}
		pruneLedger(s.SignIns, now, keepSignIns)
		capUser(s.SignIns, u.ID)
		s.SignIns.Entries[SignInKey(sid)] = model.SignIn{UserID: u.ID, IssuedAt: issued}
		return nil
	})
	if err != nil {
		a.Sessions.Clear(w)
		return err
	}
	return nil
}

// pruneLedger drops entries past the absolute limit (with an hour's grace),
// and eviction marks no cookie could still pass.
func pruneLedger(l *model.SignInLedger, now time.Time, absolute time.Duration) {
	if absolute <= 0 {
		absolute = 24 * time.Hour
	}
	for k, e := range l.Entries {
		if now.Sub(e.IssuedAt) > absolute+time.Hour {
			delete(l.Entries, k)
		}
	}
	for u, at := range l.Evicted {
		if now.Sub(at) > absolute+time.Hour {
			delete(l.Evicted, u)
		}
	}
}

// capUser makes room for one more session of userID: past perUserSignIns, it
// drops that user's oldest and remembers its issue time, so the cookie is
// refused as ended rather than signaled as forged.
func capUser(l *model.SignInLedger, userID string) {
	var keys []string
	for k, e := range l.Entries {
		if e.UserID == userID {
			keys = append(keys, k)
		}
	}
	if len(keys) < perUserSignIns {
		return
	}
	sort.Slice(keys, func(i, j int) bool { return l.Entries[keys[i]].IssuedAt.Before(l.Entries[keys[j]].IssuedAt) })
	if l.Evicted == nil {
		l.Evicted = map[string]time.Time{}
	}
	for _, k := range keys[:len(keys)-perUserSignIns+1] {
		if at := l.Entries[k].IssuedAt; at.After(l.Evicted[userID]) {
			l.Evicted[userID] = at
		}
		delete(l.Entries, k)
	}
}

// ledgerVerdict decides a verified cookie against the ledger. refuse: the
// ledger does not vouch for it. forged: refused, and not for a reason
// RemoteHound caused itself (the user's own cap, a restore): a correctly signed
// session that was never issued, or whose user or issue time differs from the
// one issued under that session ID. Read under the store's read lock.
func ledgerVerdict(s *model.State, sess *Session, now time.Time) (refuse, forged bool) {
	l := s.SignIns
	if l == nil || sess.IssuedAt.IsZero() {
		return false, false // no ledger yet: cannot tell
	}
	if sess.IssuedAt.Unix() < l.Since.Unix() {
		// From before the ledger: accepted for a day after it started, then
		// refused quietly (it cannot be told from a backdated forgery).
		return !now.Before(l.Since.Add(preLedgerGrace)), false
	}
	if e, ok := l.Entries[SignInKey(sess.SID)]; ok {
		if e.UserID == sess.UserID && e.IssuedAt.Unix() == sess.IssuedAt.Unix() {
			return false, false
		}
		return true, true // a real session ID re-signed for another user or time
	}
	if ev, ok := l.Evicted[sess.UserID]; ok && !sess.IssuedAt.After(ev) {
		return true, false // ended to keep the user within their cap
	}
	if !l.RestoredAt.IsZero() && sess.IssuedAt.Before(l.RestoredAt) {
		return true, false // lost with a restore
	}
	return true, true
}

// SignInHeld reports whether the sign-in ledger still vouches for a console
// session (ADR-0018): what Authenticate checks of a cookie, for a session
// known by its parts (a sign-in on the Guacamole host keeps them). Read under
// the store's read lock. A proxy sign-in (no issue time) is always held.
func SignInHeld(s *model.State, userID, sid string, issuedAt, now time.Time) bool {
	refuse, _ := ledgerVerdict(s, &Session{UserID: userID, SID: sid, IssuedAt: issuedAt}, now)
	return !refuse
}

// forgedSeen keeps each forged session's signal to one (a browser retries
// every request with the same cookie). Bounded: cleared when full.
var forgedSeen = struct {
	sync.Mutex
	m map[string]bool
}{m: map[string]bool{}}

func (a *Authenticator) signalForged(ctx context.Context, sess *Session, claimedEmail string) {
	k := SignInKey(sess.SID)
	forgedSeen.Lock()
	if forgedSeen.m[k] {
		forgedSeen.Unlock()
		return
	}
	if len(forgedSeen.m) >= 1024 {
		forgedSeen.m = map[string]bool{}
	}
	forgedSeen.m[k] = true
	forgedSeen.Unlock()
	var rec integrity.Recorder
	if a.Audit != nil {
		rec = a.Audit
	}
	integrity.Signal(ctx, rec, integrity.SessionForged, "user:"+sess.UserID, map[string]any{
		"claimed_email": claimedEmail, "issued_at": sess.IssuedAt.UTC().Format(time.RFC3339)})
}
