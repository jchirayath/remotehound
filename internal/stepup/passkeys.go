package stepup

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/webauthn"
)

func challengeErr() error {
	return apierr.BadRequest(apierr.CodeStepUpChallenge, "That passkey request expired, was already used, or belongs to another sign-in. Try again.")
}

func verifyErr(reason string) error {
	return apierr.New(http.StatusBadRequest, apierr.CodeStepUpFailed, "Your passkey's answer could not be verified ("+strings.ReplaceAll(reason, "_", " ")+"). Try again with a passkey registered for this account and this address.")
}

// FinishRegistration verifies and stores a new passkey.
func (s *Service) FinishRegistration(ctx context.Context, userID, sid string, in Registration) (*model.Passkey, error) {
	c, ok := s.take(in.ChallengeID, userID, sid, "register")
	if !ok {
		s.Audit.Record(ctx, "passkey.register", audit.Failure, "user:"+userID, map[string]any{"reason": "challenge"})
		return nil, challengeErr()
	}
	rp, err := s.RP()
	if err != nil {
		return nil, apierr.Conflict(apierr.CodeStepUpFailed, "Passkeys need a valid public URL in Settings.")
	}
	cred, err := rp.VerifyRegistration(c.value, in.ClientDataJSON, in.AttestationObject)
	if err != nil {
		reason := webauthn.ReasonOf(err)
		logx.L().InfoContext(ctx, "Passkey registration refused", logx.Event("passkey.register_refused"), slog.String("app.reason", reason), logx.Err(err))
		s.Audit.Record(ctx, "passkey.register", audit.Failure, "user:"+userID, map[string]any{"reason": reason})
		return nil, verifyErr(reason)
	}
	now := s.now().UTC()
	name := strings.TrimSpace(in.Name)
	p := &model.Passkey{Meta: model.Meta{ID: ids.New("pk"), CreatedAt: now, UpdatedAt: now, Version: 1},
		UserID: userID, CredentialID: b64.EncodeToString(cred.ID), PublicKey: b64.EncodeToString(cred.PublicKey), Alg: cred.Alg,
		SignCount: cred.SignCount, Transports: cleanTransports(in.Transports), Name: name, AAGUID: AAGUIDString(cred.AAGUID),
		RPID: rp.ID, BackedUp: cred.BackedUp}
	err = s.Store.Update(func(st *model.State) error {
		if _, ok := st.Users[userID]; !ok {
			return apierr.NotFound(apierr.CodeUserNotFound, "Your account no longer exists.")
		}
		n := 0
		for _, o := range st.Passkeys {
			if o.CredentialID == p.CredentialID {
				return apierr.Conflict(apierr.CodePasskeyExists, "This passkey is already registered.")
			}
			if o.UserID == userID {
				n++
			}
		}
		if n >= MaxPasskeysPerUser {
			return apierr.Conflict(apierr.CodePasskeyLimit, "You have the maximum of 10 passkeys. Delete one first.")
		}
		if p.Name == "" {
			p.Name = "Passkey " + itoa(n+1)
		}
		st.Passkeys[p.ID] = p
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.Audit.Record(ctx, "passkey.register", audit.Success, "passkey:"+p.ID,
		map[string]any{"name": p.Name, "alg": p.Alg, "aaguid": p.AAGUID, "format": cred.Format, "backed_up": p.BackedUp})
	cp := *p
	return &cp, nil
}

// ---- step-up assertion -----------------------------------------------------------

// BeginAssertion makes a step-up challenge for action. ok=false when the user
// has no passkey at this address that can confirm it.
func (s *Service) BeginAssertion(userID, sid, action string) (*RequestOptions, bool, error) {
	rp, err := s.RP()
	if err != nil {
		return nil, false, nil
	}
	var allow []credDescriptor
	s.Store.View(func(st *model.State) {
		for _, p := range st.Passkeys {
			if p.UserID == userID && p.RPID == rp.ID && (!needsSettled(action) || s.settled(p)) {
				allow = append(allow, credDescriptor{Type: "public-key", ID: p.CredentialID, Transports: p.Transports})
			}
		}
	})
	if len(allow) == 0 {
		return nil, false, nil
	}
	sort.Slice(allow, func(i, j int) bool { return allow[i].ID < allow[j].ID })
	id, err := s.newChallenge(&challenge{userID: userID, sid: sid, purpose: "stepup", action: action})
	if err != nil {
		return nil, true, err
	}
	o := &RequestOptions{ChallengeID: id, Action: action}
	s.mu.Lock()
	c := s.challenges[id]
	o.PublicKey.Challenge = b64.EncodeToString(c.value)
	o.ExpiresAt = c.expires.UTC().Format(time.RFC3339)
	s.mu.Unlock()
	o.PublicKey.RPID = rp.ID
	o.PublicKey.AllowCredentials = allow
	o.PublicKey.UserVerification = "required"
	o.PublicKey.Timeout = timeoutMs
	return o, true, nil
}

// AssertionInput is a finished navigator.credentials.get() response.
type AssertionInput struct {
	ChallengeID       string
	CredentialID      string // base64url
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte
	UserHandle        []byte // optional; must be this user's handle when present
}

// errPasskeyGone: the passkey was deleted between the check and the update.
var errPasskeyGone = errors.New("passkey deleted during the confirmation")

// FinishAssertion verifies a step-up and returns a grant token (for the
// cookie) and its expiry.
func (s *Service) FinishAssertion(ctx context.Context, userID, sid string, in AssertionInput) (string, time.Time, error) {
	c, ok := s.take(in.ChallengeID, userID, sid, "stepup")
	action := ""
	if c != nil && ok {
		action = c.action
	}
	failed := func(reason, passkeyID string) error {
		res := "user:" + userID
		if passkeyID != "" {
			res = "passkey:" + passkeyID
		}
		s.Audit.Record(ctx, "stepup.failed", audit.Failure, res, map[string]any{"reason": reason, "action": action})
		if reason == "challenge" {
			return challengeErr()
		}
		return verifyErr(reason)
	}
	if !ok {
		return "", time.Time{}, failed("challenge", "")
	}
	s.mu.Lock()
	gen := s.revoked[userID]
	s.mu.Unlock()
	rp, err := s.RP()
	if err != nil {
		return "", time.Time{}, failed(webauthn.ReasonOrigin, "")
	}
	var pk model.Passkey
	found := false
	s.Store.View(func(st *model.State) {
		for _, p := range st.Passkeys {
			if p.UserID == userID && p.RPID == rp.ID && subtle.ConstantTimeCompare([]byte(p.CredentialID), []byte(in.CredentialID)) == 1 {
				pk, found = *p, true
				return
			}
		}
	})
	if !found {
		return "", time.Time{}, failed(webauthn.ReasonCredential, "")
	}
	if len(in.UserHandle) > 0 && subtle.ConstantTimeCompare(in.UserHandle, []byte(userID)) != 1 {
		return "", time.Time{}, failed(webauthn.ReasonCredential, pk.ID)
	}
	key, err := b64.DecodeString(pk.PublicKey)
	if err != nil {
		return "", time.Time{}, failed(webauthn.ReasonAlgorithm, pk.ID)
	}
	res, err := rp.VerifyAssertion(c.value, key, pk.SignCount, webauthn.Assertion{
		ClientDataJSON: in.ClientDataJSON, AuthenticatorData: in.AuthenticatorData, Signature: in.Signature})
	if err != nil {
		logx.L().InfoContext(ctx, "Step-up assertion refused", logx.Event("stepup.refused"), slog.String("app.reason", webauthn.ReasonOf(err)), logx.Err(err))
		return "", time.Time{}, failed(webauthn.ReasonOf(err), pk.ID)
	}
	now := s.now().UTC()
	if err := s.Store.Update(func(st *model.State) error {
		p, ok := st.Passkeys[pk.ID]
		if !ok {
			return errPasskeyGone
		}
		if res.SignCount > p.SignCount {
			p.SignCount = res.SignCount
		}
		p.BackedUp = res.BackedUp
		p.LastUsedAt = &now
		return nil
	}); errors.Is(err, errPasskeyGone) {
		// Deleted while this confirmation was in flight: like an unknown one.
		return "", time.Time{}, failed(webauthn.ReasonCredential, pk.ID)
	} else if err != nil { // best effort: the assertion already verified
		// A sign count not saved weakens clone detection next time.
		logx.L().WarnContext(ctx, "Passkey sign count not saved", logx.Event("stepup.sign_count"), logx.Err(err))
	}
	attrs := map[string]any{"action": action, "passkey": pk.Name}
	if res.CountRegressed {
		attrs["sign_count_regressed"] = true
		attrs["sign_count"], attrs["stored_sign_count"] = res.SignCount, pk.SignCount
		logx.L().WarnContext(ctx, "Passkey sign count did not increase (possible cloned authenticator)", logx.Event("passkey.sign_count_regressed"),
			slog.String("app.passkey_id", pk.ID), slog.Int64("app.sign_count", int64(res.SignCount)), slog.Int64("app.stored_sign_count", int64(pk.SignCount)))
	}
	token := ids.Hex(32)
	exp := now.Add(Window)
	s.mu.Lock()
	if s.revoked[userID] != gen { // revoked (a passkey removed) while this was checked
		s.mu.Unlock()
		return "", time.Time{}, failed(webauthn.ReasonCredential, pk.ID)
	}
	if s.grants == nil {
		s.grants = map[string]*grant{}
	}
	var mine []string
	for k, g := range s.grants {
		switch {
		case !now.Before(g.expires), g.userID == userID && g.sid == sid: // expired, or replaced by this one
			delete(s.grants, k)
		case g.userID == userID:
			mine = append(mine, k)
		}
	}
	if len(mine) >= maxGrantsPerUser {
		sort.Slice(mine, func(i, j int) bool { return s.grants[mine[i]].expires.Before(s.grants[mine[j]].expires) })
		for _, k := range mine[:len(mine)-maxGrantsPerUser+1] {
			delete(s.grants, k)
		}
	}
	if len(s.grants) >= maxGrants {
		s.mu.Unlock()
		return "", time.Time{}, apierr.New(http.StatusServiceUnavailable, apierr.CodeUnavailable, "Too many confirmations are active. Try again in a minute.")
	}
	s.grants[hashToken(token)] = &grant{userID: userID, sid: sid, expires: exp, settled: s.settled(&pk), action: action}
	s.mu.Unlock()
	s.Audit.Record(ctx, "stepup.ok", audit.Success, "passkey:"+pk.ID, attrs)
	return token, exp, nil
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte("stepup:" + t))
	return hex.EncodeToString(h[:])
}

// Granted reports whether token is a live grant for userID in session sid
// that covers action.
func (s *Service) Granted(userID, sid, token, action string) bool {
	if needsOwnConfirmation(action) {
		return s.takeGrant(userID, sid, token, action)
	}
	g, ok := s.grantFor(userID, sid, token)
	return ok && (g.settled || !needsSettled(action))
}

// takeGrant uses up a grant made for action itself, settled if action needs
// it: one confirmation, one use (adding an SSH key, opening terminal access).
func (s *Service) takeGrant(userID, sid, token, action string) bool {
	if token == "" || len(token) > 128 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := hashToken(token)
	g, ok := s.grants[k]
	if !ok || !s.now().Before(g.expires) || g.userID != userID || subtle.ConstantTimeCompare([]byte(g.sid), []byte(sid)) != 1 ||
		g.action != action || (needsSettled(action) && !g.settled) {
		return false
	}
	delete(s.grants, k)
	return true
}

// GrantExpiry returns when the user's grant for sid ends (zero if none).
func (s *Service) GrantExpiry(userID, sid, token string) time.Time {
	g, _ := s.grantFor(userID, sid, token)
	return g.expires
}

// grantFor finds a live grant. Lookup, expiry and binding are checked under
// one lock.
func (s *Service) grantFor(userID, sid, token string) (grant, bool) {
	if token == "" || len(token) > 128 {
		return grant{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := hashToken(token)
	g, ok := s.grants[k]
	if !ok {
		return grant{}, false
	}
	if !s.now().Before(g.expires) {
		delete(s.grants, k)
		return grant{}, false
	}
	if g.userID != userID || subtle.ConstantTimeCompare([]byte(g.sid), []byte(sid)) != 1 {
		return grant{}, false
	}
	return *g, true
}

// RevokeSession drops grants and challenges of a session (sign-out).
func (s *Service) RevokeSession(sid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, g := range s.grants {
		if g.sid == sid {
			delete(s.grants, k)
		}
	}
	for k, c := range s.challenges {
		if c.sid == sid {
			delete(s.challenges, k)
		}
	}
}

// RevokeUser drops every grant and challenge of a user (passkey removed,
// user deleted).
func (s *Service) RevokeUser(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked == nil {
		s.revoked = map[string]uint64{}
	}
	s.revoked[userID]++
	for k, g := range s.grants {
		if g.userID == userID {
			delete(s.grants, k)
		}
	}
	for k, c := range s.challenges {
		if c.userID == userID {
			delete(s.challenges, k)
		}
	}
}

// ---- passkey management ------------------------------------------------------------

// View is a passkey as the API shows it (no key material).
type View struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	AAGUID     string     `json:"aaguid"`
	Alg        string     `json:"alg"`
	Transports []string   `json:"transports"`
	BackedUp   bool       `json:"backed_up"`
	Usable     bool       `json:"usable"` // registered for this server's current address
	ETag       string     `json:"etag"`
}

var algNames = map[int64]string{webauthn.AlgES256: "ES256", webauthn.AlgEdDSA: "EdDSA", webauthn.AlgRS256: "RS256"}

func toView(p *model.Passkey, rpID string) View {
	v := View{ID: p.ID, Name: p.Name, CreatedAt: p.CreatedAt, LastUsedAt: p.LastUsedAt, AAGUID: p.AAGUID, Alg: algNames[p.Alg],
		Transports: append([]string{}, p.Transports...), BackedUp: p.BackedUp, Usable: p.RPID == rpID, ETag: p.ETag()}
	return v
}

// List returns the user's passkeys, oldest first.
func (s *Service) List(userID string) []View {
	rp, _ := s.RP()
	out := []View{}
	s.Store.View(func(st *model.State) {
		for _, p := range st.Passkeys {
			if p.UserID == userID {
				out = append(out, toView(p, rp.ID))
			}
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// ViewOf returns one stored passkey as the API shows it.
func (s *Service) ViewOf(p *model.Passkey) View {
	rp, _ := s.RP()
	return toView(p, rp.ID)
}

// Exists reports whether passkey id belongs to userID, and whether it is
// usable at the current address.
func (s *Service) Exists(userID, id string) (exists, usableHere bool) {
	rp, _ := s.RP()
	s.Store.View(func(st *model.State) {
		if p, found := st.Passkeys[id]; found && p.UserID == userID {
			exists, usableHere = true, p.RPID == rp.ID
		}
	})
	return exists, usableHere
}

func notFound() error {
	return apierr.NotFound(apierr.CodePasskeyNotFound, "No passkey with that ID on your account.")
}

// Rename changes a passkey's name.
func (s *Service) Rename(ctx context.Context, userID, id, name string) (View, error) {
	var out View
	rp, _ := s.RP()
	err := s.Store.Update(func(st *model.State) error {
		p, ok := st.Passkeys[id]
		if !ok || p.UserID != userID {
			return notFound()
		}
		p.Name = strings.TrimSpace(name)
		p.Touch(s.now().UTC())
		out = toView(p, rp.ID)
		return nil
	})
	if err != nil {
		return out, err
	}
	s.Audit.Record(ctx, "passkey.rename", audit.Success, "passkey:"+id, map[string]any{"name": out.Name})
	return out, nil
}

// Delete removes one of the user's passkeys.
func (s *Service) Delete(ctx context.Context, userID, id string) error {
	var name string
	err := s.Store.Update(func(st *model.State) error {
		p, ok := st.Passkeys[id]
		if !ok || p.UserID != userID {
			return notFound()
		}
		name = p.Name
		delete(st.Passkeys, id)
		return nil
	})
	if err != nil {
		return err
	}
	s.RevokeUser(userID) // a confirmation made with it must not outlive it
	s.Audit.Record(ctx, "passkey.delete", audit.Success, "passkey:"+id, map[string]any{"name": name, "owner": userID})
	return nil
}

// DeleteAll removes every passkey of targetUserID (an admin helping someone
// who lost theirs, or user deletion). It returns how many went.
func (s *Service) DeleteAll(ctx context.Context, targetUserID, why string) (int, error) {
	n := 0
	err := s.Store.Update(func(st *model.State) error {
		if _, ok := st.Users[targetUserID]; !ok && why != "user_deleted" {
			return apierr.NotFound(apierr.CodeUserNotFound, "No user with that ID.")
		}
		for k, p := range st.Passkeys {
			if p.UserID == targetUserID {
				delete(st.Passkeys, k)
				n++
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	s.RevokeUser(targetUserID)
	if n > 0 {
		s.Audit.Record(ctx, "passkey.delete", audit.Success, "user:"+targetUserID, map[string]any{"all": true, "count": n, "reason": why})
	}
	return n, nil
}

// Person is an admin listed by AdminsWithoutPasskey.
type Person struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
}

// AdminsWithoutPasskey lists enabled admins with no passkey usable here.
func (s *Service) AdminsWithoutPasskey() []Person {
	rp, _ := s.RP()
	out := []Person{}
	s.Store.View(func(st *model.State) {
		for _, u := range st.Users {
			if u.Role == model.RoleAdmin && !u.Disabled && usable(st, u.ID, rp.ID) == 0 {
				out = append(out, Person{ID: u.ID, Email: u.Email, DisplayName: u.DisplayName})
			}
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out
}

// ---- recovery --------------------------------------------------------------------

// StartRecovery applies RH_STEPUP_RECOVERY at boot: step-up is off for
// RecoveryLength, once per distinct value (the value's hash is kept so a
// restart with the same value enforces step-up again). Audited either way.
func (s *Service) StartRecovery(ctx context.Context, value string) error {
	if value == "" {
		return nil
	}
	h := sha256.Sum256([]byte("stepup-recovery:" + value))
	sum := hex.EncodeToString(h[:])
	used := false
	err := s.Store.Update(func(st *model.State) error {
		if slices.Contains(st.StepUpRecoveries, sum) {
			used = true
			return errors.New("used")
		}
		st.StepUpRecoveries = append(st.StepUpRecoveries, sum)
		if len(st.StepUpRecoveries) > 50 {
			st.StepUpRecoveries = st.StepUpRecoveries[len(st.StepUpRecoveries)-50:]
		}
		return nil
	})
	if used {
		logx.L().ErrorContext(ctx, "RH_STEPUP_RECOVERY was already used once; step-up stays on. Set a new value to recover again, and remove it afterwards.", logx.Event("stepup.recovery_refused"))
		s.Audit.Record(ctx, "stepup.recovery", audit.Denied, "system", map[string]any{"reason": "value_already_used"})
		return nil
	}
	if err != nil {
		return err
	}
	until := s.now().Add(RecoveryLength)
	s.mu.Lock()
	s.recoveryUntil = until
	s.mu.Unlock()
	logx.L().WarnContext(ctx, "Step-up recovery: passkey confirmation is OFF until "+until.UTC().Format(time.RFC3339)+". Remove RH_STEPUP_RECOVERY once you are back in.", logx.Event("stepup.recovery"))
	s.Audit.Record(ctx, "stepup.recovery", audit.Success, "system", map[string]any{"until": until.UTC().Format(time.RFC3339)})
	return nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// AAGUIDString formats an AAGUID as 8-4-4-4-12 hex.
func AAGUIDString(a [16]byte) string {
	h := hex.EncodeToString(a[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func cleanTransports(in []string) []string {
	var out []string
	for _, t := range in {
		if slices.Contains(transports, t) && !slices.Contains(out, t) && len(out) < len(transports) {
			out = append(out, t)
		}
	}
	return out
}
