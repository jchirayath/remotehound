package webauthn

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Authenticator data flags (WebAuthn L3 §6.1).
const (
	FlagUP byte = 0x01 // user present
	FlagUV byte = 0x04 // user verified
	FlagBE byte = 0x08 // backup eligible
	FlagBS byte = 0x10 // backed up
	FlagAT byte = 0x40 // attested credential data included
	FlagED byte = 0x80 // extension data included
)

const (
	authDataMin        = 37   // rpIdHash(32) + flags(1) + signCount(4)
	MaxCredentialIDLen = 1023 // WebAuthn L3 §5.8.3
)

// ErrAuthData wraps every authenticator data problem.
var ErrAuthData = errors.New("authenticator data")

func adErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrAuthData, fmt.Sprintf(format, a...))
}

// AuthenticatorData is parsed authenticator data.
type AuthenticatorData struct {
	RPIDHash  [32]byte
	Flags     byte
	SignCount uint32
	// Attested credential data (only when FlagAT is set).
	AAGUID       [16]byte
	CredentialID []byte
	PublicKeyRaw []byte // the COSE_Key bytes exactly as sent
	PublicKey    *PublicKey
}

// Has reports whether every bit of f is set.
func (a *AuthenticatorData) Has(f byte) bool { return a.Flags&f == f }

// ParseAuthenticatorData parses b. Trailing bytes, a truncated attested
// credential, or extensions that are not one CBOR map are refused.
func ParseAuthenticatorData(b []byte) (*AuthenticatorData, error) {
	if len(b) < authDataMin {
		return nil, adErr("%d bytes is shorter than %d", len(b), authDataMin)
	}
	if len(b) > MaxCBORInput {
		return nil, adErr("too large (%d bytes)", len(b))
	}
	a := &AuthenticatorData{Flags: b[32], SignCount: binary.BigEndian.Uint32(b[33:37])}
	copy(a.RPIDHash[:], b[:32])
	if a.Has(FlagBS) && !a.Has(FlagBE) {
		return nil, adErr("backed up but not backup eligible")
	}
	rest := b[authDataMin:]
	if a.Has(FlagAT) {
		if len(rest) < 18 {
			return nil, adErr("attested credential data truncated")
		}
		copy(a.AAGUID[:], rest[:16])
		n := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if n == 0 || n > MaxCredentialIDLen {
			return nil, adErr("credential ID length %d", n)
		}
		if len(rest) < n {
			return nil, adErr("credential ID truncated")
		}
		a.CredentialID = append([]byte(nil), rest[:n]...)
		rest = rest[n:]
		v, used, err := DecodeCBOR(rest)
		if err != nil {
			return nil, adErr("credential public key: %v", err)
		}
		m, ok := v.(map[any]any)
		if !ok {
			return nil, adErr("credential public key is not a map")
		}
		if a.PublicKey, err = parseCOSEMap(m); err != nil {
			return nil, err
		}
		a.PublicKeyRaw = append([]byte(nil), rest[:used]...)
		rest = rest[used:]
	}
	if a.Has(FlagED) {
		v, err := DecodeCBORExact(rest)
		if err != nil {
			return nil, adErr("extensions: %v", err)
		}
		if _, ok := v.(map[any]any); !ok {
			return nil, adErr("extensions are not a map")
		}
		rest = nil
	}
	if len(rest) != 0 {
		return nil, adErr("%d unexpected trailing bytes", len(rest))
	}
	return a, nil
}
