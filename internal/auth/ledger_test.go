package auth

// @feature:security

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

// @kind:unit
// The ledger's verdict. A ledgered session must match its user and issue time
// (a real session ID re-signed for someone else is forged); one the user's own
// newer sign-ins pushed out, or lost with a restore, is refused quietly; a
// cookie from before the ledger is accepted for a day after it started.
func TestLedgerVerdict(t *testing.T) {
	since := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	issued := since.Add(time.Hour)
	st := &model.State{SignIns: &model.SignInLedger{Since: since,
		Entries:    map[string]model.SignIn{SignInKey("known"): {UserID: "u", IssuedAt: issued}},
		Evicted:    map[string]time.Time{"u": since.Add(time.Hour)},
		RestoredAt: since.Add(3 * time.Hour)}}
	now := since.Add(4 * time.Hour)
	cases := []struct {
		name, sid, user string
		issued          time.Time
		now             time.Time
		refuse, forged  bool
	}{
		{"ledgered", "known", "u", issued, now, false, false},
		{"known SID, other user", "known", "admin", issued, now, true, true},
		{"known SID, other time", "known", "u", issued.Add(time.Second), now, true, true},
		{"never issued", "unknown", "v", since.Add(3*time.Hour + time.Minute), now, true, true},
		{"before the ledger, within a day", "unknown", "v", since.Add(-time.Second), now, false, false},
		{"before the ledger, after a day", "unknown", "v", since.Add(-time.Second), since.Add(25 * time.Hour), true, false},
		{"evicted by the user's cap", "evicted", "u", since.Add(time.Hour), now, true, false},
		{"lost with a restore", "lost", "v", since.Add(2 * time.Hour), now, true, false},
	}
	for _, c := range cases {
		refuse, forged := ledgerVerdict(st, &Session{SID: c.sid, UserID: c.user, IssuedAt: c.issued}, c.now)
		if refuse != c.refuse || forged != c.forged {
			t.Fatalf("%s: refuse=%v forged=%v, want %v %v", c.name, refuse, forged, c.refuse, c.forged)
		}
	}
	if refuse, _ := ledgerVerdict(&model.State{}, &Session{SID: "x", IssuedAt: since}, now); refuse {
		t.Fatal("no ledger refused a cookie")
	}
}

// @kind:unit
// Pruning drops entries and eviction marks past the absolute limit (and an
// hour); the per-user cap only ever drops that user's own oldest sessions.
func TestPruneLedger(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	l := &model.SignInLedger{Entries: map[string]model.SignIn{
		"old": {IssuedAt: now.Add(-14 * time.Hour)}, "fresh": {IssuedAt: now.Add(-time.Hour)},
	}, Evicted: map[string]time.Time{"gone": now.Add(-14 * time.Hour), "kept": now.Add(-time.Hour)}}
	pruneLedger(l, now, 12*time.Hour)
	if _, ok := l.Entries["old"]; ok || len(l.Entries) != 1 {
		t.Fatalf("entries after prune: %v", l.Entries)
	}
	if _, ok := l.Evicted["gone"]; ok || len(l.Evicted) != 1 {
		t.Fatalf("eviction marks after prune: %v", l.Evicted)
	}

	l = &model.SignInLedger{Entries: map[string]model.SignIn{"other": {UserID: "v", IssuedAt: now.Add(-11 * time.Hour)}}}
	for i := 0; i < perUserSignIns; i++ {
		l.Entries[SignInKey(time.Duration(i).String())] = model.SignIn{UserID: "u", IssuedAt: now.Add(-time.Duration(perUserSignIns-i) * time.Minute)}
	}
	capUser(l, "u")
	if _, ok := l.Entries["other"]; !ok {
		t.Fatal("another user's session was evicted")
	}
	if _, ok := l.Entries[SignInKey(time.Duration(0).String())]; ok || len(l.Entries) != perUserSignIns {
		t.Fatalf("user's oldest not evicted: %d entries", len(l.Entries))
	}
	if want := now.Add(-time.Duration(perUserSignIns) * time.Minute); !l.Evicted["u"].Equal(want) {
		t.Fatalf("eviction mark %s, want %s", l.Evicted["u"], want)
	}
	capUser(l, "v")
	if len(l.Entries) != perUserSignIns {
		t.Fatal("a user under the cap lost a session")
	}
}

// @kind:unit
// The integrity MAC is keyed and purpose-bound, and never equals a cookie or
// CSRF signature over the same bytes.
func TestMACPurposes(t *testing.T) {
	s := &Sessions{Key: []byte("0123456789abcdef0123456789abcdef")}
	other := &Sessions{Key: []byte("fedcba9876543210fedcba9876543210")}
	b := []byte("state")
	if string(s.MAC("state", b)) == string(s.MAC("config", b)) || string(s.MAC("state", b)) == string(other.MAC("state", b)) {
		t.Fatal("MAC not bound to purpose and key")
	}
	if SignInKey("a") == SignInKey("b") || len(SignInKey("a")) != 32 {
		t.Fatal("sign-in key")
	}
}

// @kind:unit
// Signing in once more than the cap ends that user's oldest session (refused,
// not signaled as forged) and nobody else's.
func TestStartSessionCapsEachUser(t *testing.T) {
	a := newAuth(t)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	a.Sessions = &Sessions{Key: []byte("0123456789abcdef0123456789abcdef"), Now: func() time.Time { return now }}
	sid := func(rec *httptest.ResponseRecorder) *Session {
		r := httptest.NewRequest("GET", "/", nil)
		for _, c := range rec.Result().Cookies() {
			r.AddCookie(c)
		}
		return a.Sessions.Read(httptest.NewRecorder(), r, 24*time.Hour, 48*time.Hour)
	}
	other := httptest.NewRecorder()
	if err := a.StartSession(other, &model.User{Meta: model.Meta{ID: "v"}}); err != nil {
		t.Fatal(err)
	}
	var first *Session
	for i := 0; i <= perUserSignIns; i++ {
		now = now.Add(time.Minute)
		rec := httptest.NewRecorder()
		if err := a.StartSession(rec, &model.User{Meta: model.Meta{ID: "u"}}); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = sid(rec)
		}
	}
	a.Store.View(func(s *model.State) {
		if n := len(s.SignIns.Entries); n != perUserSignIns+1 {
			t.Fatalf("ledger holds %d, want %d", n, perUserSignIns+1)
		}
		if refuse, forged := ledgerVerdict(s, first, now); !refuse || forged {
			t.Fatalf("oldest session over the cap: refuse=%v forged=%v", refuse, forged)
		}
		if refuse, _ := ledgerVerdict(s, sid(other), now); refuse {
			t.Fatal("another user's session was ended")
		}
	})
}
