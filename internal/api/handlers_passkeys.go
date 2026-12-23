package api

import (
	"encoding/base64"
	"net/http"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/stepup"
)

// ---- step-up gate (ADR-0009) -------------------------------------------------------

// Step-up grant cookie: HttpOnly, SameSite=Strict (a cross-site request never
// carries it), lives as long as the grant. __Host- needs https; dev runs on http.
const (
	stepUpCookie    = "__Host-rh_stepup"
	stepUpCookieDev = "rh_stepup_dev"
)

func (s *Server) stepUpCookieName() string {
	if s.Auth.Sessions.Secure {
		return stepUpCookie
	}
	return stepUpCookieDev
}

func (s *Server) stepUpToken(r *http.Request) string {
	if c, err := r.Cookie(s.stepUpCookieName()); err == nil {
		return c.Value
	}
	return ""
}

// stepUp gates a dangerous action. Call it AFTER the handler's authorization
// and existence checks (so 403/404 come first) and BEFORE any change. It
// returns false after writing STEPUP_REQUIRED (with a challenge) or
// STEPUP_NO_PASSKEY.
func (s *Server) stepUp(w http.ResponseWriter, r *http.Request, action string) bool {
	return s.stepUpGate(w, r, action, false)
}

// stepUpGate with force=true always asks for an assertion (and a passkey),
// whatever the policy — used to switch the policy to "required", so nobody
// can enable a rule they cannot satisfy themselves.
func (s *Server) stepUpGate(w http.ResponseWriter, r *http.Request, action string, force bool) bool {
	a := authz.ActorFrom(r.Context())
	sess := sessionFrom(r.Context())
	if a.Anonymous() || sess == nil {
		s.fail(w, r, apierr.Unauthenticated())
		return false
	}
	need := s.StepUp.NeedFor(a.UserID, a.Role)
	if force {
		need = stepup.NeedAssertion
		if !s.StepUp.CanConfirm(a.UserID, action) {
			need = stepup.NeedBlocked
		}
	}
	switch need {
	case stepup.NeedNone, stepup.NeedNudge:
		if rec, _ := s.StepUp.Recovering(); rec && s.StepUp.Policy() != model.StepUpOff {
			s.Audit.Record(r.Context(), "stepup.ok", audit.Success, "user:"+a.UserID, map[string]any{"action": action, "recovery": true})
		}
		return true
	case stepup.NeedBlocked:
		if s.StepUp.HasPasskey(a.UserID) && !s.StepUp.CanConfirm(a.UserID, action) {
			s.Audit.Record(r.Context(), "stepup.required", audit.Denied, "user:"+a.UserID, map[string]any{"action": action, "reason": "passkey_too_new"})
			msg := "A passkey can sign you in to machines 24 hours after you added it, so that one added by someone else is noticed first. Until then, connect with a password."
			if action == stepup.ActPostureClear || action == stepup.ActPostureOverride {
				msg = "A passkey can clear a device at risk, or connect to one anyway, 24 hours after you added it, so that one added by someone else is noticed first. Use an older passkey, or ask another admin."
			}
			if action == stepup.ActTerminalOpen || action == stepup.ActSSHKeyAdd {
				msg = "A passkey can add SSH keys and open terminal access 24 hours after you added it, so that one added by someone else is noticed first. Use an older passkey."
			}
			if action == stepup.ActPublicLinkCreate {
				msg = "A passkey can share a device's web page with a public link 24 hours after you added it, so that one added by someone else is noticed first. Use an older passkey, or ask someone else in the group."
			}
			if action == stepup.ActServiceApproveNetwork {
				msg = "A passkey can approve a service that reaches another machine on a device's network 24 hours after you added it, so that one added by someone else is noticed first. Use an older passkey, or ask someone else in the group."
			}
			s.fail(w, r, apierr.New(http.StatusForbidden, apierr.CodePasskeyTooNew, msg))
			return false
		}
		s.Audit.Record(r.Context(), "stepup.required", audit.Denied, "user:"+a.UserID, map[string]any{"action": action, "reason": "no_passkey"})
		s.fail(w, r, apierr.New(http.StatusForbidden, apierr.CodeStepUpNoPasskey,
			"This action needs confirmation with a passkey, and you have none for this address yet. Add one on your Profile, then try again."))
		return false
	}
	if s.StepUp.Granted(a.UserID, sess.SID, s.stepUpToken(r), action) {
		return true
	}
	// A cross-site navigation (a link to a recording on another site carries the
	// Lax session cookie) gets no challenge: it cannot answer one, and minting
	// them would push out the user's own.
	if r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Site") != "" && r.Header.Get("Sec-Fetch-Site") != "same-origin" {
		s.fail(w, r, apierr.New(http.StatusForbidden, apierr.CodeStepUpRequired, "Open this from RemoteHound itself and confirm with your passkey."))
		return false
	}
	opts, ok, err := s.StepUp.BeginAssertion(a.UserID, sess.SID, action)
	if err != nil {
		s.fail(w, r, err)
		return false
	}
	if !ok { // raced with a passkey deletion: treat as no passkey
		s.fail(w, r, apierr.New(http.StatusForbidden, apierr.CodeStepUpNoPasskey, "Add a passkey on your Profile, then try again."))
		return false
	}
	s.Audit.Record(r.Context(), "stepup.required", audit.Success, "user:"+a.UserID, map[string]any{"action": action})
	s.fail(w, r, apierr.New(http.StatusForbidden, apierr.CodeStepUpRequired,
		"Confirm with your passkey to continue. This covers dangerous actions for the next 5 minutes.").WithExt("stepup", opts))
	return false
}

// stepUpSummary is the "stepup" member of /api/v1/me.
type stepUpSummary struct {
	Policy      string          `json:"policy"`
	Need        stepup.Need     `json:"need"`
	Passkeys    int             `json:"passkeys"`
	Recovery    bool            `json:"recovery"`
	ConfirmedTo *time.Time      `json:"confirmed_until"`
	Actions     []stepup.Action `json:"actions"`
}

func (s *Server) stepUpFor(r *http.Request, a *authz.Actor) stepUpSummary {
	v := stepUpSummary{Policy: s.StepUp.Policy(), Need: s.StepUp.NeedFor(a.UserID, a.Role), Passkeys: s.StepUp.Count(a.UserID), Actions: stepup.Actions}
	v.Recovery, _ = s.StepUp.Recovering()
	if sess := sessionFrom(r.Context()); sess != nil {
		if t := s.StepUp.GrantExpiry(a.UserID, sess.SID, s.stepUpToken(r)); !t.IsZero() {
			v.ConfirmedTo = &t
		}
	}
	return v
}

// ---- passkeys on your Profile ------------------------------------------------------

func (s *Server) listPasskeys(w http.ResponseWriter, r *http.Request) {
	a := authz.ActorFrom(r.Context())
	out := s.StepUp.List(a.UserID)
	writeJSON(w, http.StatusOK, out, &meta{Total: len(out)})
}

// passkeyOptions begins a registration. Adding a passkey when you already
// have one is a dangerous action (a stolen session must not be able to add
// the thief's authenticator); the first one only needs your session.
func (s *Server) passkeyOptions(w http.ResponseWriter, r *http.Request) {
	a := authz.ActorFrom(r.Context())
	sess := sessionFrom(r.Context())
	if s.StepUp.HasPasskey(a.UserID) && !s.stepUp(w, r, stepup.ActPasskeyRegister) {
		return
	}
	out, err := s.StepUp.BeginRegistration(a.UserID, sess.SID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out, nil)
}

// b64Field decodes a base64url member, collecting a field error.
func b64Field(v *validate.Collector, ptr, in string, max int) []byte {
	if in == "" {
		v.Add(ptr, "REQUIRED", "Missing.")
		return nil
	}
	if len(in) > max*4/3+4 {
		v.Add(ptr, "TOO_LONG", "Too long.")
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(in)
	if err != nil {
		v.Add(ptr, "NOT_BASE64URL", "Must be base64url without padding.")
		return nil
	}
	return b
}

func (s *Server) createPasskey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ChallengeID string `json:"challenge_id"`
		Name        string `json:"name"`
		Credential  struct {
			ID       string `json:"id"`
			Type     string `json:"type"`
			Response struct {
				ClientDataJSON    string   `json:"client_data_json"`
				AttestationObject string   `json:"attestation_object"`
				Transports        []string `json:"transports"`
			} `json:"response"`
		} `json:"credential"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var v validate.Collector
	v.Required("/challenge_id", in.ChallengeID)
	v.MaxLen("/challenge_id", in.ChallengeID, 64)
	if in.Name != "" {
		v.Name("/name", in.Name)
	}
	v.OneOf("/credential/type", in.Credential.Type, "public-key")
	if len(in.Credential.Response.Transports) > 8 {
		v.Add("/credential/response/transports", "TOO_MANY", "At most 8.")
	}
	cd := b64Field(&v, "/credential/response/client_data_json", in.Credential.Response.ClientDataJSON, 4<<10)
	att := b64Field(&v, "/credential/response/attestation_object", in.Credential.Response.AttestationObject, 16<<10)
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	a := authz.ActorFrom(r.Context())
	// Checked again at finish: a registration begun with no passkey must not
	// become an unconfirmed second one because the first landed meanwhile.
	if s.StepUp.HasPasskey(a.UserID) && !s.stepUp(w, r, stepup.ActPasskeyRegister) {
		return
	}
	p, err := s.StepUp.FinishRegistration(r.Context(), a.UserID, sessionFrom(r.Context()).SID, stepup.Registration{
		ChallengeID: in.ChallengeID, Name: in.Name, ClientDataJSON: cd, AttestationObject: att, Transports: in.Credential.Response.Transports})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, s.StepUp.ViewOf(p), nil)
}

func (s *Server) renamePasskey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var v validate.Collector
	v.Name("/name", in.Name)
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	out, err := s.StepUp.Rename(r.Context(), authz.ActorFrom(r.Context()).UserID, r.PathValue("id"), in.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out, nil)
}

func (s *Server) deletePasskey(w http.ResponseWriter, r *http.Request) {
	a := authz.ActorFrom(r.Context())
	id := r.PathValue("id")
	exists, usableHere := s.StepUp.Exists(a.UserID, id)
	if !exists {
		s.fail(w, r, apierr.NotFound(apierr.CodePasskeyNotFound, "No passkey with that ID on your account."))
		return
	}
	// A passkey made for another address can confirm nothing here, so removing
	// it needs no confirmation (and someone holding only such keys is not stuck).
	if usableHere && !s.stepUp(w, r, stepup.ActPasskeyDelete) {
		return
	}
	if err := s.StepUp.Delete(r.Context(), a.UserID, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// verifyStepUp finishes a step-up: on success the grant cookie is set and the
// UI retries the action it was asked to confirm.
func (s *Server) verifyStepUp(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ChallengeID string `json:"challenge_id"`
		Credential  struct {
			ID       string `json:"id"`
			Type     string `json:"type"`
			Response struct {
				ClientDataJSON    string `json:"client_data_json"`
				AuthenticatorData string `json:"authenticator_data"`
				Signature         string `json:"signature"`
				UserHandle        string `json:"user_handle"`
			} `json:"response"`
		} `json:"credential"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var v validate.Collector
	v.Required("/challenge_id", in.ChallengeID)
	v.MaxLen("/challenge_id", in.ChallengeID, 64)
	v.OneOf("/credential/type", in.Credential.Type, "public-key")
	v.Required("/credential/id", in.Credential.ID)
	v.MaxLen("/credential/id", in.Credential.ID, 1400)
	cd := b64Field(&v, "/credential/response/client_data_json", in.Credential.Response.ClientDataJSON, 4<<10)
	ad := b64Field(&v, "/credential/response/authenticator_data", in.Credential.Response.AuthenticatorData, 16<<10)
	sig := b64Field(&v, "/credential/response/signature", in.Credential.Response.Signature, 1024)
	var uh []byte
	if in.Credential.Response.UserHandle != "" {
		uh = b64Field(&v, "/credential/response/user_handle", in.Credential.Response.UserHandle, 64)
	}
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	a := authz.ActorFrom(r.Context())
	sess := sessionFrom(r.Context())
	token, exp, err := s.StepUp.FinishAssertion(r.Context(), a.UserID, sess.SID, stepup.AssertionInput{
		ChallengeID: in.ChallengeID, CredentialID: in.Credential.ID, ClientDataJSON: cd, AuthenticatorData: ad, Signature: sig, UserHandle: uh})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: s.stepUpCookieName(), Value: token, Path: "/", HttpOnly: true, Secure: s.Auth.Sessions.Secure,
		SameSite: http.SameSiteStrictMode, MaxAge: int(time.Until(exp).Seconds())})
	writeJSON(w, http.StatusOK, map[string]any{"confirmed_until": exp}, nil)
}

// resetUserPasskeys removes every passkey of another user (they lost their
// authenticator). Admins only; a dangerous action itself.
func (s *Server) resetUserPasskeys(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.UserWrite) {
		return
	}
	id := r.PathValue("id")
	exists := false
	s.Store.View(func(st *model.State) { _, exists = st.Users[id] })
	if !exists {
		s.fail(w, r, apierr.NotFound(apierr.CodeUserNotFound, "No user with that ID."))
		return
	}
	if id == authz.ActorFrom(r.Context()).UserID {
		s.fail(w, r, apierr.Conflict(apierr.CodeLastAdmin, "Manage your own passkeys on your Profile."))
		return
	}
	if !s.stepUp(w, r, stepup.ActUserPasskeysReset) {
		return
	}
	n, err := s.StepUp.DeleteAll(r.Context(), id, "admin_reset")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// A reset answers a compromised account: its SSH keys go and its
	// terminal access closes too, in one change.
	var fps []string
	err = s.Store.Update(func(st *model.State) error {
		fps = fps[:0]
		if u, ok := st.Users[id]; ok && (len(u.SSHKeys) > 0 || !u.TerminalUntil.IsZero() || len(u.SSHCerts) > 0) {
			for _, k := range u.SSHKeys {
				fps = append(fps, k.Fingerprint)
			}
			u.SSHKeys, u.TerminalUntil, u.SSHCerts = nil, time.Time{}, nil // jump certificates too (ADR-0021 5c)
			u.Touch(time.Now().UTC())
		}
		return nil
	})
	ended := s.endJump(id, "passkeys_reset") // whatever the store said: the logins end now
	if err != nil {
		s.Audit.Record(r.Context(), "user.terminal_close", audit.Failure, "user:"+id, map[string]any{"reason": "passkeys_reset", "logins_ended": ended})
		s.fail(w, r, err)
		return
	}
	if ended > 0 || len(fps) > 0 {
		s.Audit.Record(r.Context(), "user.terminal_close", audit.Success, "user:"+id,
			map[string]any{"reason": "passkeys_reset", "logins_ended": ended, "ssh_keys_removed": fps})
	}
	writeJSON(w, http.StatusOK, map[string]int{"removed": n}, nil)
}

// stepUpSettings is the "step_up" member of GET /api/v1/settings.
type stepUpSettings struct {
	AdminsWithoutPasskey []stepup.Person `json:"admins_without_passkey"`
	RecoveryUntil        *time.Time      `json:"recovery_until"`
	RPID                 string          `json:"rp_id"`
}

func (s *Server) stepUpSettings() stepUpSettings {
	v := stepUpSettings{AdminsWithoutPasskey: s.StepUp.AdminsWithoutPasskey()}
	if rec, until := s.StepUp.Recovering(); rec {
		v.RecoveryUntil = &until
	}
	if rp, err := s.StepUp.RP(); err == nil {
		v.RPID = rp.ID
	}
	return v
}
