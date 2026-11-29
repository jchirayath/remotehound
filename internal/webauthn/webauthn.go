// Package webauthn verifies WebAuthn (passkey) registrations and assertions
// with the standard library only (ADR-0009): no attestation trust, no
// third-party library. It implements the relying-party checks of WebAuthn
// Level 3 §7.1 (registration) and §7.2 (authentication) that matter when
// attestation is not verified:
//
//   - clientDataJSON: type, challenge (constant-time), origin equal to the
//     public URL's origin exactly, and crossOrigin not true;
//   - authenticator data: rpIdHash = SHA-256(RP ID), UP and UV set (user
//     verification is always required), sign count;
//   - registration: the attestation object is decoded, its format recorded
//     and its statement ignored (treated as "none");
//   - assertion: the signature over authData ‖ SHA-256(clientDataJSON) with
//     the stored COSE key (ES256, EdDSA or RS256).
//
// The package keeps no state: challenges, credentials and sign counts are the
// caller's (internal/stepup).
package webauthn

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"unicode/utf8"
)

// Failure reasons (stable; they appear in audit records as app.reason).
const (
	ReasonMalformed   = "malformed"
	ReasonType        = "wrong_type"
	ReasonChallenge   = "wrong_challenge"
	ReasonOrigin      = "wrong_origin"
	ReasonCrossOrigin = "cross_origin"
	ReasonRPID        = "wrong_rp_id"
	ReasonPresence    = "user_not_present"
	ReasonVerified    = "user_not_verified"
	ReasonSignature   = "bad_signature"
	ReasonAlgorithm   = "unsupported_algorithm"
	ReasonCredential  = "unknown_credential"
)

// Error is a verification failure with a stable reason.
type Error struct {
	Reason string
	Err    error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return "webauthn: " + e.Reason + ": " + e.Err.Error()
	}
	return "webauthn: " + e.Reason
}

func (e *Error) Unwrap() error { return e.Err }

func fail(reason string, err error) error { return &Error{Reason: reason, Err: err} }

// ReasonOf returns the reason of a verification error ("malformed" otherwise).
func ReasonOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ReasonMalformed
}

// MaxClientDataJSON bounds clientDataJSON (browsers send ~150–250 bytes).
const MaxClientDataJSON = 4 << 10

// RelyingParty is this server as WebAuthn sees it.
type RelyingParty struct {
	ID     string // the public URL's host, e.g. "rh.example.com"
	Origin string // the public URL's origin, e.g. "https://rh.example.com"
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// checkClientData verifies clientDataJSON for ceremony typ.
func (rp RelyingParty) checkClientData(raw []byte, typ string, challenge []byte) error {
	if len(raw) == 0 || len(raw) > MaxClientDataJSON || !utf8.Valid(raw) {
		return fail(ReasonMalformed, errors.New("clientDataJSON size or encoding"))
	}
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fail(ReasonMalformed, err)
	}
	if cd.Type != typ {
		return fail(ReasonType, errors.New("got "+cd.Type))
	}
	got, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil || len(challenge) == 0 || subtle.ConstantTimeCompare(got, challenge) != 1 {
		return fail(ReasonChallenge, nil)
	}
	if rp.Origin == "" || cd.Origin != rp.Origin {
		return fail(ReasonOrigin, errors.New("got "+cd.Origin))
	}
	if cd.CrossOrigin {
		return fail(ReasonCrossOrigin, nil)
	}
	return nil
}

// checkAuthData verifies the RP ID hash and the UP/UV flags.
func (rp RelyingParty) checkAuthData(ad *AuthenticatorData) error {
	want := sha256.Sum256([]byte(rp.ID))
	if rp.ID == "" || subtle.ConstantTimeCompare(ad.RPIDHash[:], want[:]) != 1 {
		return fail(ReasonRPID, nil)
	}
	if !ad.Has(FlagUP) {
		return fail(ReasonPresence, nil)
	}
	if !ad.Has(FlagUV) {
		return fail(ReasonVerified, nil)
	}
	return nil
}

// Credential is a newly registered credential.
type Credential struct {
	ID             []byte
	PublicKey      []byte // COSE_Key bytes; parse with ParseCOSEKey
	Alg            int64
	SignCount      uint32
	AAGUID         [16]byte
	BackupEligible bool
	BackedUp       bool
	Format         string // attestation format as sent; never verified
}

// VerifyRegistration checks a navigator.credentials.create() response for
// challenge and returns the credential to store. Attestation statements are
// not verified: every format is accepted and treated as "none", so the
// AAGUID is self-reported and for display only.
func (rp RelyingParty) VerifyRegistration(challenge, clientDataJSON, attestationObject []byte) (*Credential, error) {
	if err := rp.checkClientData(clientDataJSON, "webauthn.create", challenge); err != nil {
		return nil, err
	}
	v, err := DecodeCBORExact(attestationObject)
	if err != nil {
		return nil, fail(ReasonMalformed, err)
	}
	att, ok := v.(map[any]any)
	if !ok {
		return nil, fail(ReasonMalformed, errors.New("attestationObject is not a map"))
	}
	fmtName, ok := att["fmt"].(string)
	if !ok || fmtName == "" || len(fmtName) > 32 {
		return nil, fail(ReasonMalformed, errors.New("attestationObject.fmt"))
	}
	if _, ok := att["attStmt"].(map[any]any); !ok {
		return nil, fail(ReasonMalformed, errors.New("attestationObject.attStmt"))
	}
	raw, ok := att["authData"].([]byte)
	if !ok {
		return nil, fail(ReasonMalformed, errors.New("attestationObject.authData"))
	}
	ad, err := ParseAuthenticatorData(raw)
	if err != nil {
		if errors.Is(err, ErrKey) {
			return nil, fail(ReasonAlgorithm, err)
		}
		return nil, fail(ReasonMalformed, err)
	}
	if err := rp.checkAuthData(ad); err != nil {
		return nil, err
	}
	if !ad.Has(FlagAT) || ad.PublicKey == nil {
		return nil, fail(ReasonMalformed, errors.New("no attested credential data"))
	}
	if !slices.Contains(SupportedAlgs, ad.PublicKey.Alg) {
		return nil, fail(ReasonAlgorithm, nil)
	}
	return &Credential{ID: ad.CredentialID, PublicKey: ad.PublicKeyRaw, Alg: ad.PublicKey.Alg, SignCount: ad.SignCount,
		AAGUID: ad.AAGUID, BackupEligible: ad.Has(FlagBE), BackedUp: ad.Has(FlagBS), Format: fmtName}, nil
}

// Assertion is a navigator.credentials.get() response.
type Assertion struct {
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte
}

// AssertionResult is what a verified assertion tells the caller.
type AssertionResult struct {
	SignCount uint32
	// CountRegressed: the authenticator reported a counter at or below the
	// stored one while at least one of them is non-zero — a possible clone.
	// Callers warn and audit; they do not block (many platform authenticators
	// always report 0, and synced passkeys may not count at all).
	CountRegressed bool
	BackedUp       bool
}

// VerifyAssertion checks a.Signature with the stored COSE key and the other
// §7.2 conditions. storedCount is the sign count saved for the credential.
// Which credential was used, and whether it belongs to the user, is the
// caller's check.
func (rp RelyingParty) VerifyAssertion(challenge []byte, publicKeyCOSE []byte, storedCount uint32, a Assertion) (*AssertionResult, error) {
	if err := rp.checkClientData(a.ClientDataJSON, "webauthn.get", challenge); err != nil {
		return nil, err
	}
	ad, err := ParseAuthenticatorData(a.AuthenticatorData)
	if err != nil {
		return nil, fail(ReasonMalformed, err)
	}
	if ad.Has(FlagAT) {
		return nil, fail(ReasonMalformed, errors.New("attested credential data in an assertion"))
	}
	if err := rp.checkAuthData(ad); err != nil {
		return nil, err
	}
	key, err := ParseCOSEKey(publicKeyCOSE)
	if err != nil {
		return nil, fail(ReasonAlgorithm, err)
	}
	cdHash := sha256.Sum256(a.ClientDataJSON)
	msg := make([]byte, 0, len(a.AuthenticatorData)+len(cdHash))
	msg = append(append(msg, a.AuthenticatorData...), cdHash[:]...)
	if err := key.Verify(msg, a.Signature); err != nil {
		return nil, fail(ReasonSignature, err)
	}
	res := &AssertionResult{SignCount: ad.SignCount, BackedUp: ad.Has(FlagBS)}
	if (ad.SignCount != 0 || storedCount != 0) && ad.SignCount <= storedCount {
		res.CountRegressed = true
	}
	return res, nil
}
