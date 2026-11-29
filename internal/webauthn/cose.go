package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
)

// COSE algorithm identifiers (IANA "COSE Algorithms") we accept.
const (
	AlgES256 int64 = -7   // ECDSA P-256 with SHA-256
	AlgEdDSA int64 = -8   // Ed25519
	AlgRS256 int64 = -257 // RSASSA-PKCS1-v1_5 with SHA-256 (Windows Hello)
)

// SupportedAlgs is the pubKeyCredParams order we offer (preferred first).
var SupportedAlgs = []int64{AlgES256, AlgEdDSA, AlgRS256}

// COSE key parameters (RFC 9052 §7, RFC 9053 §7).
const (
	coseKty = 1
	coseAlg = 3
	coseCrv = -1 // EC2/OKP curve; RSA n
	coseX   = -2 // EC2/OKP x;     RSA e
	coseY   = -3 // EC2 y

	ktyOKP = 1
	ktyEC2 = 2
	ktyRSA = 3

	crvP256    = 1
	crvEd25519 = 6
)

// ErrKey wraps every COSE key problem; ErrSignature a failed verification.
var (
	ErrKey       = errors.New("cose key")
	ErrSignature = errors.New("signature does not verify")
)

func keyErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrKey, fmt.Sprintf(format, a...))
}

// PublicKey is a parsed credential public key.
type PublicKey struct {
	Alg int64
	key crypto.PublicKey // *ecdsa.PublicKey | ed25519.PublicKey | *rsa.PublicKey
}

// ParseCOSEKey parses an encoded COSE_Key (exactly one CBOR map).
func ParseCOSEKey(b []byte) (*PublicKey, error) {
	v, err := DecodeCBORExact(b)
	if err != nil {
		return nil, keyErr("%v", err)
	}
	m, ok := v.(map[any]any)
	if !ok {
		return nil, keyErr("not a map")
	}
	return parseCOSEMap(m)
}

func parseCOSEMap(m map[any]any) (*PublicKey, error) {
	kty, ok := mapInt(m, coseKty)
	if !ok {
		return nil, keyErr("missing kty")
	}
	alg, ok := mapInt(m, coseAlg)
	if !ok {
		return nil, keyErr("missing alg")
	}
	switch alg {
	case AlgES256:
		if kty != ktyEC2 {
			return nil, keyErr("ES256 needs an EC2 key, got kty %d", kty)
		}
		if crv, ok := mapInt(m, coseCrv); !ok || crv != crvP256 {
			return nil, keyErr("ES256 needs curve P-256")
		}
		x, okx := mapBytes(m, int64(coseX))
		y, oky := mapBytes(m, int64(coseY))
		if !okx || !oky || len(x) != 32 || len(y) != 32 {
			return nil, keyErr("ES256 coordinates must be 32-byte strings")
		}
		pt := append(append([]byte{4}, x...), y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pt) // rejects points off the curve
		if err != nil {
			return nil, keyErr("ES256 point: %v", err)
		}
		return &PublicKey{Alg: alg, key: pub}, nil
	case AlgEdDSA:
		if kty != ktyOKP {
			return nil, keyErr("EdDSA needs an OKP key, got kty %d", kty)
		}
		if crv, ok := mapInt(m, coseCrv); !ok || crv != crvEd25519 {
			return nil, keyErr("EdDSA needs curve Ed25519")
		}
		x, ok := mapBytes(m, int64(coseX))
		if !ok || len(x) != ed25519.PublicKeySize {
			return nil, keyErr("Ed25519 key must be 32 bytes")
		}
		return &PublicKey{Alg: alg, key: ed25519.PublicKey(append([]byte(nil), x...))}, nil
	case AlgRS256:
		if kty != ktyRSA {
			return nil, keyErr("RS256 needs an RSA key, got kty %d", kty)
		}
		n, okn := mapBytes(m, int64(coseCrv))
		e, oke := mapBytes(m, int64(coseX))
		if !okn || !oke {
			return nil, keyErr("RS256 key needs n and e")
		}
		if len(n) > 0 && n[0] == 0 {
			return nil, keyErr("RS256 modulus has a leading zero")
		}
		if bits := new(big.Int).SetBytes(n).BitLen(); bits < 2048 || bits > 4096 {
			return nil, keyErr("RS256 modulus of %d bits (need 2048–4096)", bits)
		}
		if len(e) == 0 || len(e) > 4 {
			return nil, keyErr("RS256 exponent length %d", len(e))
		}
		var ev int64
		for _, c := range e {
			ev = ev<<8 | int64(c)
		}
		if ev < 3 || ev%2 == 0 || ev > 1<<31-1 {
			return nil, keyErr("RS256 exponent %d", ev)
		}
		return &PublicKey{Alg: alg, key: &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(ev)}}, nil
	default:
		return nil, keyErr("algorithm %d is not supported", alg)
	}
}

// Verify checks sig over msg with the key's algorithm.
func (k *PublicKey) Verify(msg, sig []byte) error {
	if len(sig) == 0 || len(sig) > 1024 {
		return ErrSignature
	}
	switch pub := k.key.(type) {
	case *ecdsa.PublicKey:
		d := sha256.Sum256(msg)
		if ecdsa.VerifyASN1(pub, d[:], sig) {
			return nil
		}
	case ed25519.PublicKey:
		if len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, msg, sig) {
			return nil
		}
	case *rsa.PublicKey:
		d := sha256.Sum256(msg)
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, d[:], sig) == nil {
			return nil
		}
	}
	return ErrSignature
}
