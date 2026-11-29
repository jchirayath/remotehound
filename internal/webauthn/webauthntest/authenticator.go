// Package webauthntest is a software WebAuthn authenticator for tests: it
// makes registration and assertion responses the way a browser and a
// platform authenticator would (attestation "none"), with ES256, EdDSA or
// RS256 keys, and lets a test break any part of them. Never import it from
// production code.
package webauthntest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"sort"
)

// COSE algorithms (mirrors internal/webauthn).
const (
	ES256 int64 = -7
	EdDSA int64 = -8
	RS256 int64 = -257
)

// Authenticator holds one credential.
type Authenticator struct {
	Alg       int64
	CredID    []byte
	AAGUID    [16]byte
	SignCount uint32 // incremented before each assertion unless FixedCount
	// FixedCount keeps SignCount as is (platform authenticators that report 0).
	FixedCount bool
	priv       crypto.Signer
}

// New makes an authenticator with a fresh key for alg.
func New(alg int64) *Authenticator {
	a := &Authenticator{Alg: alg, CredID: make([]byte, 32)}
	_, _ = rand.Read(a.CredID)
	copy(a.AAGUID[:], []byte("rh-test-aaguid!!"))
	var err error
	switch alg {
	case ES256:
		a.priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case EdDSA:
		_, a.priv, err = ed25519.GenerateKey(rand.Reader)
	case RS256:
		a.priv, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		panic("webauthntest: unsupported alg")
	}
	if err != nil {
		panic(err)
	}
	return a
}

// Options change what the authenticator and "browser" put in a response.
// The zero value is a correct response.
type Options struct {
	Origin      string // clientData origin (required)
	RPID        string // hashed into authData (required)
	Type        string // clientData type override
	Challenge   []byte // signed challenge
	CrossOrigin bool
	NoUP        bool // clear the user-present flag
	NoUV        bool // clear the user-verified flag
	Format      string
	Extensions  bool // append an extensions map (ED flag)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func clientDataJSON(typ string, o Options) []byte {
	if o.Type != "" {
		typ = o.Type
	}
	m := map[string]any{"type": typ, "challenge": b64(o.Challenge), "origin": o.Origin}
	if o.CrossOrigin {
		m["crossOrigin"] = true
	}
	b, _ := json.Marshal(m)
	return b
}

func (a *Authenticator) flags(o Options, at bool) byte {
	f := byte(0x01 | 0x04) // UP | UV
	if o.NoUP {
		f &^= 0x01
	}
	if o.NoUV {
		f &^= 0x04
	}
	if at {
		f |= 0x40
	}
	if o.Extensions {
		f |= 0x80
	}
	return f
}

// COSEKey returns the credential's public key as a COSE_Key.
func (a *Authenticator) COSEKey() []byte {
	switch pub := a.priv.Public().(type) {
	case *ecdsa.PublicKey:
		raw, _ := pub.Bytes() // 0x04 ‖ X ‖ Y
		return Encode(map[any]any{int64(1): int64(2), int64(3): ES256, int64(-1): int64(1), int64(-2): raw[1:33], int64(-3): raw[33:65]})
	case ed25519.PublicKey:
		return Encode(map[any]any{int64(1): int64(1), int64(3): EdDSA, int64(-1): int64(6), int64(-2): []byte(pub)})
	case *rsa.PublicKey:
		return Encode(map[any]any{int64(1): int64(3), int64(3): RS256, int64(-1): pub.N.Bytes(), int64(-2): big.NewInt(int64(pub.E)).Bytes()})
	}
	return nil
}

func authData(rpID string, flags byte, count uint32, attested []byte, ext bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append([]byte{}, h[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, count)
	out = append(out, attested...)
	if ext {
		out = append(out, Encode(map[any]any{"credProtect": int64(2)})...)
	}
	return out
}

// Create returns (clientDataJSON, attestationObject) for a registration.
func (a *Authenticator) Create(o Options) ([]byte, []byte) {
	cd := clientDataJSON("webauthn.create", o)
	att := append([]byte{}, a.AAGUID[:]...)
	att = binary.BigEndian.AppendUint16(att, uint16(len(a.CredID)))
	att = append(att, a.CredID...)
	att = append(att, a.COSEKey()...)
	ad := authData(o.RPID, a.flags(o, true), a.SignCount, att, o.Extensions)
	f := o.Format
	if f == "" {
		f = "none"
	}
	return cd, Encode(map[any]any{"fmt": f, "attStmt": map[any]any{}, "authData": ad})
}

// Get returns (clientDataJSON, authenticatorData, signature) for an assertion.
func (a *Authenticator) Get(o Options) ([]byte, []byte, []byte) {
	if !a.FixedCount {
		a.SignCount++
	}
	cd := clientDataJSON("webauthn.get", o)
	ad := authData(o.RPID, a.flags(o, false), a.SignCount, nil, o.Extensions)
	return cd, ad, a.Sign(ad, cd)
}

// Sign signs authData ‖ SHA-256(clientDataJSON) as an authenticator does.
func (a *Authenticator) Sign(ad, cd []byte) []byte {
	h := sha256.Sum256(cd)
	msg := append(append([]byte{}, ad...), h[:]...)
	var sig []byte
	var err error
	switch k := a.priv.(type) {
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, msg)
	default:
		d := sha256.Sum256(msg)
		sig, err = a.priv.Sign(rand.Reader, d[:], crypto.SHA256)
	}
	if err != nil {
		panic(err)
	}
	return sig
}

// ---- minimal canonical CBOR encoder --------------------------------------------

// Encode encodes int/int64, []byte, string, bool, nil, []any and map[any]any
// (keys sorted canonically: by encoded length, then bytes).
func Encode(v any) []byte {
	switch x := v.(type) {
	case int:
		return Encode(int64(x))
	case int64:
		if x >= 0 {
			return head(0, uint64(x))
		}
		return head(1, uint64(-1-x))
	case []byte:
		return append(head(2, uint64(len(x))), x...)
	case string:
		return append(head(3, uint64(len(x))), x...)
	case bool:
		if x {
			return []byte{0xf5}
		}
		return []byte{0xf4}
	case nil:
		return []byte{0xf6}
	case []any:
		out := head(4, uint64(len(x)))
		for _, e := range x {
			out = append(out, Encode(e)...)
		}
		return out
	case map[any]any:
		type kv struct{ k, v []byte }
		var kvs []kv
		for k, e := range x {
			kvs = append(kvs, kv{Encode(k), Encode(e)})
		}
		sort.Slice(kvs, func(i, j int) bool {
			if len(kvs[i].k) != len(kvs[j].k) {
				return len(kvs[i].k) < len(kvs[j].k)
			}
			return string(kvs[i].k) < string(kvs[j].k)
		})
		out := head(5, uint64(len(x)))
		for _, p := range kvs {
			out = append(append(out, p.k...), p.v...)
		}
		return out
	}
	panic("webauthntest: cannot encode value")
}

// Head encodes a CBOR initial byte and argument (exported for malformed-input tests).
func Head(major byte, arg uint64) []byte { return head(major, arg) }

func head(major byte, arg uint64) []byte {
	m := major << 5
	switch {
	case arg < 24:
		return []byte{m | byte(arg)}
	case arg <= 0xff:
		return []byte{m | 24, byte(arg)}
	case arg <= 0xffff:
		return binary.BigEndian.AppendUint16([]byte{m | 25}, uint16(arg))
	case arg <= 0xffffffff:
		return binary.BigEndian.AppendUint32([]byte{m | 26}, uint32(arg))
	}
	return binary.BigEndian.AppendUint64([]byte{m | 27}, arg)
}
