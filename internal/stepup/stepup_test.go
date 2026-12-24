// @kind:unit
// @feature:passkeys
package stepup

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *clock               { return &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)} }
func codeOf(err error) string        { return apierr.As(err).Code }
func dec(t *testing.T, s string) []byte {
	t.Helper()
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return b
}

const origin = "https://rh.example.com"

func newService(t *testing.T, policy string) (*Service, *clock) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir, func(s *model.State) {
		s.Settings = model.DefaultSettings(origin, "rh.example.com", 2222)
		s.Settings.StepUpPolicy = policy
		for _, u := range []model.User{{Meta: model.Meta{ID: "usr_ada"}, Email: "ada@example.com", Role: model.RoleAdmin},
			{Meta: model.Meta{ID: "usr_op"}, Email: "op@example.com", Role: model.RoleOperator}} {
			cp := u
			s.Users[u.ID] = &cp
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	aud, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { aud.Close() })
	c := newClock()
	return &Service{Store: st, Audit: aud, Now: c.now}, c
}

func register(t *testing.T, s *Service, user, sid string, a *wt.Authenticator) *model.Passkey {
	t.Helper()
	o, err := s.BeginRegistration(user, sid)
	if err != nil {
		t.Fatal(err)
	}
	cd, att := a.Create(wt.Options{Origin: origin, RPID: "rh.example.com", Challenge: dec(t, o.PublicKey.Challenge)})
	p, err := s.FinishRegistration(context.Background(), user, sid, Registration{ChallengeID: o.ChallengeID, ClientDataJSON: cd, AttestationObject: att})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func answer(t *testing.T, a *wt.Authenticator, o *RequestOptions) AssertionInput {
	cd, ad, sig := a.Get(wt.Options{Origin: origin, RPID: "rh.example.com", Challenge: dec(t, o.PublicKey.Challenge)})
	return AssertionInput{ChallengeID: o.ChallengeID, CredentialID: base64.RawURLEncoding.EncodeToString(a.CredID), ClientDataJSON: cd, AuthenticatorData: ad, Signature: sig}
}

func TestRPForUsesHostAndExactOrigin(t *testing.T) {
	for in, want := range map[string][2]string{
		"https://rh.example.com":       {"rh.example.com", "https://rh.example.com"},
		"https://RH.Example.com:8443/": {"rh.example.com", "https://rh.example.com:8443"},
		"http://127.0.0.1":             {"127.0.0.1", "http://127.0.0.1"},
	} {
		rp, err := RPFor(in)
		if err != nil || rp.ID != want[0] || rp.Origin != want[1] {
			t.Errorf("%s: %+v %v", in, rp, err)
		}
	}
	for _, bad := range []string{"", "ftp://x", "https://", "not a url"} {
		if _, err := RPFor(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestChallengesAreRandomSingleUseBoundAndShortLived(t *testing.T) {
	s, c := newService(t, model.StepUpAdmins)
	a := wt.New(wt.ES256)
	register(t, s, "usr_ada", "sid1", a)

	o1, ok, err := s.BeginAssertion("usr_ada", "sid1", ActDeviceDelete)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	o2, _, _ := s.BeginAssertion("usr_ada", "sid1", ActDeviceDelete)
	if o1.PublicKey.Challenge == o2.PublicKey.Challenge || len(dec(t, o1.PublicKey.Challenge)) != 32 {
		t.Fatal("challenges are not fresh 32-byte values")
	}
	// Wrong session, then wrong user: refused, and the challenge is gone.
	if _, _, err := s.FinishAssertion(context.Background(), "usr_ada", "sid2", answer(t, a, o1)); codeOf(err) != apierr.CodeStepUpChallenge {
		t.Fatalf("other session: %v", err)
	}
	if _, _, err := s.FinishAssertion(context.Background(), "usr_ada", "sid1", answer(t, a, o1)); codeOf(err) != apierr.CodeStepUpChallenge {
		t.Fatalf("challenge survived a failed attempt: %v", err)
	}
	if _, _, err := s.FinishAssertion(context.Background(), "usr_op", "sid1", answer(t, a, o2)); codeOf(err) != apierr.CodeStepUpChallenge {
		t.Fatalf("other user: %v", err)
	}
	// Expiry.
	o3, _, _ := s.BeginAssertion("usr_ada", "sid1", ActDeviceDelete)
	c.add(ChallengeTTL + time.Second)
	if _, _, err := s.FinishAssertion(context.Background(), "usr_ada", "sid1", answer(t, a, o3)); codeOf(err) != apierr.CodeStepUpChallenge {
		t.Fatalf("expired: %v", err)
	}
	// A registration challenge is not a step-up challenge.
	reg, _ := s.BeginRegistration("usr_ada", "sid1")
	in := answer(t, a, &RequestOptions{ChallengeID: reg.ChallengeID, PublicKey: struct {
		Challenge        string           `json:"challenge"`
		RPID             string           `json:"rpId"`
		AllowCredentials []credDescriptor `json:"allowCredentials"`
		UserVerification string           `json:"userVerification"`
		Timeout          int              `json:"timeout"`
	}{Challenge: reg.PublicKey.Challenge}})
	if _, _, err := s.FinishAssertion(context.Background(), "usr_ada", "sid1", in); codeOf(err) != apierr.CodeStepUpChallenge {
		t.Fatalf("purpose: %v", err)
	}
	// Success, then replay.
	o4, _, _ := s.BeginAssertion("usr_ada", "sid1", ActDeviceDelete)
	ans := answer(t, a, o4)
	tok, exp, err := s.FinishAssertion(context.Background(), "usr_ada", "sid1", ans)
	if err != nil || tok == "" || !exp.Equal(c.now().Add(Window)) {
		t.Fatalf("ok: %q %v %v", tok, exp, err)
	}
	if _, _, err := s.FinishAssertion(context.Background(), "usr_ada", "sid1", ans); codeOf(err) != apierr.CodeStepUpChallenge {
		t.Fatalf("replay: %v", err)
	}
}

func TestOutstandingChallengesAreCappedPerUser(t *testing.T) {
	s, _ := newService(t, model.StepUpAdmins)
	a := wt.New(wt.ES256)
	register(t, s, "usr_ada", "sid1", a)
	first, _, _ := s.BeginAssertion("usr_ada", "sid1", ActUserDelete)
	for i := 0; i < maxPerUser; i++ {
		s.BeginAssertion("usr_ada", "sid1", ActUserDelete)
	}
	n := 0
	for _, c := range s.challenges {
		if c.userID == "usr_ada" {
			n++
		}
	}
	if n != maxPerUser {
		t.Fatalf("%d outstanding, want %d", n, maxPerUser)
	}
	if _, ok := s.challenges[first.ChallengeID]; ok {
		t.Fatal("the oldest challenge was not dropped")
	}
}

func TestGrantsAreBoundToUserSessionAndWindow(t *testing.T) {
	s, c := newService(t, model.StepUpAdmins)
	a := wt.New(wt.EdDSA)
	register(t, s, "usr_ada", "sid1", a)
	o, _, _ := s.BeginAssertion("usr_ada", "sid1", ActUserRole)
	tok, _, err := s.FinishAssertion(context.Background(), "usr_ada", "sid1", answer(t, a, o))
	if err != nil {
		t.Fatal(err)
	}
	if !s.Granted("usr_ada", "sid1", tok, ActUserRole) {
		t.Fatal("grant not honored")
	}
	for name, ok := range map[string]bool{
		"other session": s.Granted("usr_ada", "sid2", tok, ActUserRole),
		"other user":    s.Granted("usr_op", "sid1", tok, ActUserRole),
		"other token":   s.Granted("usr_ada", "sid1", tok+"0", ActUserRole),
		"empty token":   s.Granted("usr_ada", "sid1", "", ActUserRole),
	} {
		if ok {
			t.Errorf("%s: granted", name)
		}
	}
	c.add(Window)
	if s.Granted("usr_ada", "sid1", tok, ActUserRole) {
		t.Fatal("grant outlived the window")
	}
	// Sign-out drops the session's grants.
	o, _, _ = s.BeginAssertion("usr_ada", "sid1", ActUserRole)
	tok, _, _ = s.FinishAssertion(context.Background(), "usr_ada", "sid1", answer(t, a, o))
	s.RevokeSession("sid1")
	if s.Granted("usr_ada", "sid1", tok, ActUserRole) {
		t.Fatal("grant survived sign-out")
	}
}

func TestNeedForEachPolicy(t *testing.T) {
	for _, c := range []struct {
		policy, user, role string
		passkey            bool
		want               Need
	}{
		{"", "usr_ada", model.RoleAdmin, true, NeedNone}, // existing installs: off
		{model.StepUpOff, "usr_ada", model.RoleAdmin, true, NeedNone},
		{model.StepUpAdmins, "usr_ada", model.RoleAdmin, true, NeedAssertion},
		{model.StepUpAdmins, "usr_ada", model.RoleAdmin, false, NeedNudge},
		{model.StepUpAdmins, "usr_op", model.RoleOperator, true, NeedNone},
		{model.StepUpRequired, "usr_op", model.RoleOperator, false, NeedBlocked},
		{model.StepUpRequired, "usr_op", model.RoleOperator, true, NeedAssertion},
		{model.StepUpRequired, "usr_ada", model.RoleAdmin, true, NeedAssertion},
	} {
		s, _ := newService(t, c.policy)
		if c.passkey {
			register(t, s, c.user, "sid", wt.New(wt.ES256))
		}
		if got := s.NeedFor(c.user, c.role); got != c.want {
			t.Errorf("%q %s passkey=%v: %s, want %s", c.policy, c.role, c.passkey, got, c.want)
		}
	}
}

func TestPasskeyForAnotherHostDoesNotCount(t *testing.T) {
	s, _ := newService(t, model.StepUpRequired)
	register(t, s, "usr_ada", "sid", wt.New(wt.ES256))
	_ = s.Store.Update(func(st *model.State) error {
		for _, p := range st.Passkeys {
			p.RPID = "old.example.com"
		}
		return nil
	})
	if got := s.NeedFor("usr_ada", model.RoleAdmin); got != NeedBlocked {
		t.Fatalf("need %s", got)
	}
	if v := s.List("usr_ada"); len(v) != 1 || v[0].Usable {
		t.Fatalf("list: %+v", v)
	}
	if got := s.AdminsWithoutPasskey(); len(got) != 1 || got[0].ID != "usr_ada" {
		t.Fatalf("admins without passkey: %+v", got)
	}
}

func TestPasskeyLimitAndNames(t *testing.T) {
	s, _ := newService(t, model.StepUpAdmins)
	for i := 0; i < MaxPasskeysPerUser; i++ {
		p := register(t, s, "usr_ada", "sid", wt.New(wt.ES256))
		if p.Name != "Passkey "+itoa(i+1) {
			t.Fatalf("default name %q", p.Name)
		}
	}
	if _, err := s.BeginRegistration("usr_ada", "sid"); codeOf(err) != apierr.CodePasskeyLimit {
		t.Fatalf("limit: %v", err)
	}
}

func TestRecoveryOncePerValueAndTimeLimited(t *testing.T) {
	s, c := newService(t, model.StepUpRequired)
	if err := s.StartRecovery(context.Background(), "ada-break-glass"); err != nil {
		t.Fatal(err)
	}
	if got := s.NeedFor("usr_op", model.RoleOperator); got != NeedNone {
		t.Fatalf("during recovery: %s", got)
	}
	c.add(RecoveryLength)
	if got := s.NeedFor("usr_op", model.RoleOperator); got != NeedBlocked {
		t.Fatalf("after recovery window: %s", got)
	}
	s2 := &Service{Store: s.Store, Audit: s.Audit, Now: c.now} // a restart with the same value
	if err := s2.StartRecovery(context.Background(), "ada-break-glass"); err != nil {
		t.Fatal(err)
	}
	if rec, _ := s2.Recovering(); rec {
		t.Fatal("the same value worked twice")
	}
	if err := s2.StartRecovery(context.Background(), "ada-break-glass-2"); err != nil {
		t.Fatal(err)
	}
	if rec, _ := s2.Recovering(); !rec {
		t.Fatal("a new value did not work")
	}
}

func TestOneGrantPerSessionAndAPerUserCap(t *testing.T) {
	s, _ := newService(t, model.StepUpAdmins)
	a := wt.New(wt.ES256)
	register(t, s, "usr_ada", "sid1", a)
	grant := func(sid string) string {
		o, _, _ := s.BeginAssertion("usr_ada", sid, ActUserDelete)
		tok, _, err := s.FinishAssertion(context.Background(), "usr_ada", sid, answer(t, a, o))
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	t1 := grant("sid1")
	t2 := grant("sid1")
	if s.Granted("usr_ada", "sid1", t1, ActUserRole) || !s.Granted("usr_ada", "sid1", t2, ActUserRole) || len(s.grants) != 1 {
		t.Fatalf("a new confirmation must replace the session's old grant (%d grants)", len(s.grants))
	}
	for i := 0; i < maxGrantsPerUser+5; i++ {
		grant("sid-" + itoa(i))
	}
	if len(s.grants) > maxGrantsPerUser {
		t.Fatalf("%d grants for one user, cap %d", len(s.grants), maxGrantsPerUser)
	}
	// Deleting a passkey ends the grants made with it.
	last := grant("sid-last")
	p := s.List("usr_ada")[0]
	if err := s.Delete(context.Background(), "usr_ada", p.ID); err != nil {
		t.Fatal(err)
	}
	if s.Granted("usr_ada", "sid-last", last, ActUserRole) {
		t.Fatal("grant outlived its passkey")
	}
}

func TestRPForDropsDefaultPorts(t *testing.T) {
	for in, want := range map[string]string{"https://rh.example.com:443": "https://rh.example.com", "http://127.0.0.1:80": "http://127.0.0.1", "https://[::1]:443": "https://[::1]"} {
		if rp, err := RPFor(in); err != nil || rp.Origin != want {
			t.Errorf("%s: %+v %v", in, rp, err)
		}
	}
}

func TestAAGUIDString(t *testing.T) {
	var a [16]byte
	for i := range a {
		a[i] = byte(i)
	}
	if got := AAGUIDString(a); got != "00010203-0405-0607-0809-0a0b0c0d0e0f" {
		t.Fatal(got)
	}
}

// deleteFirst deletes every passkey just before the next write: a passkey
// removed after its assertion was checked, before its sign count is saved.
type deleteFirst struct{ store.Store }

func (d deleteFirst) Update(fn func(*model.State) error) error {
	if err := d.Store.Update(func(st *model.State) error {
		for id := range st.Passkeys {
			delete(st.Passkeys, id)
		}
		return nil
	}); err != nil {
		return err
	}
	return d.Store.Update(fn)
}

func TestPasskeyDeletedDuringConfirmationIsRefused(t *testing.T) {
	s, _ := newService(t, model.StepUpAdmins)
	a := wt.New(wt.EdDSA)
	register(t, s, "usr_ada", "sid1", a)
	o, _, _ := s.BeginAssertion("usr_ada", "sid1", ActUserRole)
	s.Store = deleteFirst{s.Store}
	tok, _, err := s.FinishAssertion(context.Background(), "usr_ada", "sid1", answer(t, a, o))
	if err == nil || s.Granted("usr_ada", "sid1", tok, ActUserRole) {
		t.Fatal("a deleted passkey confirmed the action")
	}
	if codeOf(err) != apierr.CodeStepUpFailed {
		t.Fatalf("code %q", codeOf(err))
	}
	evs, _ := s.Audit.List(audit.Query{Event: "stepup.failed"})
	if len(evs) != 1 || evs[0].Outcome != audit.Failure {
		t.Fatalf("audit %+v", evs)
	}
}

// revokeDuring revokes the user's grants while the sign count is saved: after
// the assertion was checked, before the grant is made.
type revokeDuring struct {
	store.Store
	s *Service
}

func (r revokeDuring) Update(fn func(*model.State) error) error {
	err := r.Store.Update(fn)
	r.s.RevokeUser("usr_ada")
	return err
}

func TestRevokeDuringConfirmationLeavesNoGrant(t *testing.T) {
	s, _ := newService(t, model.StepUpAdmins)
	a := wt.New(wt.EdDSA)
	register(t, s, "usr_ada", "sid1", a)
	o, _, _ := s.BeginAssertion("usr_ada", "sid1", ActUserRole)
	s.Store = revokeDuring{s.Store, s}
	tok, _, err := s.FinishAssertion(context.Background(), "usr_ada", "sid1", answer(t, a, o))
	if err == nil || codeOf(err) != apierr.CodeStepUpFailed || s.Granted("usr_ada", "sid1", tok, ActUserRole) {
		t.Fatalf("a grant outlived the revocation: %v", err)
	}
	// The next confirmation, with nothing revoked meanwhile, works.
	s.Store = s.Store.(revokeDuring).Store
	o, _, _ = s.BeginAssertion("usr_ada", "sid1", ActUserRole)
	if tok, _, err = s.FinishAssertion(context.Background(), "usr_ada", "sid1", answer(t, a, o)); err != nil || !s.Granted("usr_ada", "sid1", tok, ActUserRole) {
		t.Fatalf("after: %v", err)
	}
}
