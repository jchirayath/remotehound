// @kind:unit
// @feature:passkeys
package webauthn

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"testing"

	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

var rp = RelyingParty{ID: "rh.example.com", Origin: "https://rh.example.com"}

func opts(ch []byte) wt.Options {
	return wt.Options{Origin: rp.Origin, RPID: rp.ID, Challenge: ch}
}

var allAlgs = map[string]int64{"ES256": wt.ES256, "EdDSA": wt.EdDSA, "RS256": wt.RS256}

func register(t *testing.T, a *wt.Authenticator) *Credential {
	t.Helper()
	ch := []byte("registration-challenge-32-bytes!")
	cd, att := a.Create(opts(ch))
	c, err := rp.VerifyRegistration(ch, cd, att)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	return c
}

func TestRegistrationAndAssertionEveryAlgorithm(t *testing.T) {
	for name, alg := range allAlgs {
		t.Run(name, func(t *testing.T) {
			a := wt.New(alg)
			c := register(t, a)
			if c.Alg != alg || string(c.ID) != string(a.CredID) || c.Format != "none" || c.AAGUID != a.AAGUID {
				t.Fatalf("credential %+v", c)
			}
			if _, err := ParseCOSEKey(c.PublicKey); err != nil {
				t.Fatalf("stored key does not parse: %v", err)
			}
			ch := []byte("assertion-challenge-32-bytes!!!!")
			cd, ad, sig := a.Get(opts(ch))
			res, err := rp.VerifyAssertion(ch, c.PublicKey, 0, Assertion{cd, ad, sig})
			if err != nil {
				t.Fatalf("assert: %v", err)
			}
			if res.SignCount != 1 || res.CountRegressed {
				t.Fatalf("result %+v", res)
			}
		})
	}
}

func TestAssertionFailuresHaveStableReasons(t *testing.T) {
	a := wt.New(wt.ES256)
	c := register(t, a)
	ch := []byte("assertion-challenge-32-bytes!!!!")
	other := wt.New(wt.ES256)
	cases := []struct {
		name   string
		mutate func(o *wt.Options)
		post   func(cd, ad, sig []byte) ([]byte, []byte, []byte)
		signer *wt.Authenticator
		reason string
	}{
		{name: "wrong origin", mutate: func(o *wt.Options) { o.Origin = "https://evil.example" }, reason: ReasonOrigin},
		{name: "origin with port", mutate: func(o *wt.Options) { o.Origin = "https://rh.example.com:8443" }, reason: ReasonOrigin},
		{name: "http origin", mutate: func(o *wt.Options) { o.Origin = "http://rh.example.com" }, reason: ReasonOrigin},
		{name: "wrong rp id", mutate: func(o *wt.Options) { o.RPID = "example.com" }, reason: ReasonRPID},
		{name: "wrong type", mutate: func(o *wt.Options) { o.Type = "webauthn.create" }, reason: ReasonType},
		{name: "wrong challenge", mutate: func(o *wt.Options) { o.Challenge = []byte("another-challenge") }, reason: ReasonChallenge},
		{name: "cross origin", mutate: func(o *wt.Options) { o.CrossOrigin = true }, reason: ReasonCrossOrigin},
		{name: "no user presence", mutate: func(o *wt.Options) { o.NoUP = true }, reason: ReasonPresence},
		{name: "no user verification", mutate: func(o *wt.Options) { o.NoUV = true }, reason: ReasonVerified},
		{name: "other key", signer: other, reason: ReasonSignature},
		{name: "flipped signature bit", post: func(cd, ad, sig []byte) ([]byte, []byte, []byte) {
			s := append([]byte{}, sig...)
			s[len(s)-1] ^= 1
			return cd, ad, s
		}, reason: ReasonSignature},
		{name: "authData tampered after signing", post: func(cd, ad, sig []byte) ([]byte, []byte, []byte) {
			d := append([]byte{}, ad...)
			binary.BigEndian.PutUint32(d[33:37], 999)
			return cd, d, sig
		}, reason: ReasonSignature},
		{name: "clientData swapped after signing", post: func(cd, ad, sig []byte) ([]byte, []byte, []byte) {
			return []byte(`{"type":"webauthn.get","challenge":"` + b64(ch) + `","origin":"https://rh.example.com","x":1}`), ad, sig
		}, reason: ReasonSignature},
		{name: "empty signature", post: func(cd, ad, _ []byte) ([]byte, []byte, []byte) { return cd, ad, nil }, reason: ReasonSignature},
		{name: "truncated authData", post: func(cd, ad, sig []byte) ([]byte, []byte, []byte) { return cd, ad[:36], sig }, reason: ReasonMalformed},
		{name: "clientData not JSON", post: func(_, ad, sig []byte) ([]byte, []byte, []byte) { return []byte("{"), ad, sig }, reason: ReasonMalformed},
	}
	for _, c2 := range cases {
		t.Run(c2.name, func(t *testing.T) {
			o := opts(ch)
			if c2.mutate != nil {
				c2.mutate(&o)
			}
			s := a
			if c2.signer != nil {
				s = c2.signer
			}
			cd, ad, sig := s.Get(o)
			if c2.post != nil {
				cd, ad, sig = c2.post(cd, ad, sig)
			}
			_, err := rp.VerifyAssertion(ch, c.PublicKey, 0, Assertion{cd, ad, sig})
			if err == nil {
				t.Fatal("accepted")
			}
			if got := ReasonOf(err); got != c2.reason {
				t.Fatalf("reason %q, want %q (%v)", got, c2.reason, err)
			}
		})
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestRegistrationFailures(t *testing.T) {
	ch := []byte("registration-challenge-32-bytes!")
	a := wt.New(wt.EdDSA)
	cases := map[string]struct {
		o      func(*wt.Options)
		reason string
	}{
		"wrong origin":   {func(o *wt.Options) { o.Origin = "https://rh.example.com.evil.example" }, ReasonOrigin},
		"wrong rp id":    {func(o *wt.Options) { o.RPID = "evil.example" }, ReasonRPID},
		"get not create": {func(o *wt.Options) { o.Type = "webauthn.get" }, ReasonType},
		"no UV":          {func(o *wt.Options) { o.NoUV = true }, ReasonVerified},
		"no UP":          {func(o *wt.Options) { o.NoUP = true }, ReasonPresence},
		"challenge":      {func(o *wt.Options) { o.Challenge = []byte("x") }, ReasonChallenge},
	}
	for name, c := range cases {
		o := opts(ch)
		c.o(&o)
		cd, att := a.Create(o)
		if _, err := rp.VerifyRegistration(ch, cd, att); ReasonOf(err) != c.reason {
			t.Errorf("%s: got %v, want %s", name, err, c.reason)
		}
	}
	// Any attestation format is accepted and recorded, never trusted.
	o := opts(ch)
	o.Format = "packed"
	cd, att := a.Create(o)
	if c, err := rp.VerifyRegistration(ch, cd, att); err != nil || c.Format != "packed" {
		t.Fatalf("packed: %v %+v", err, c)
	}
	// Extensions after the key are parsed and allowed.
	o = opts(ch)
	o.Extensions = true
	cd, att = a.Create(o)
	if _, err := rp.VerifyRegistration(ch, cd, att); err != nil {
		t.Fatalf("extensions: %v", err)
	}
	// Not a map / missing members.
	for name, obj := range map[string]any{
		"array":       []any{int64(1)},
		"no fmt":      map[any]any{"attStmt": map[any]any{}, "authData": []byte{1}},
		"no attStmt":  map[any]any{"fmt": "none", "authData": []byte{1}},
		"no authData": map[any]any{"fmt": "none", "attStmt": map[any]any{}},
		"short auth":  map[any]any{"fmt": "none", "attStmt": map[any]any{}, "authData": []byte{1, 2, 3}},
	} {
		cd, _ := a.Create(opts(ch))
		if _, err := rp.VerifyRegistration(ch, cd, wt.Encode(obj)); ReasonOf(err) != ReasonMalformed {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSignCountRegressionIsReportedNotRefused(t *testing.T) {
	a := wt.New(wt.ES256)
	c := register(t, a)
	ch := []byte("c")
	a.SignCount = 4
	cd, ad, sig := a.Get(opts(ch)) // count 5
	res, err := rp.VerifyAssertion(ch, c.PublicKey, 10, Assertion{cd, ad, sig})
	if err != nil || !res.CountRegressed || res.SignCount != 5 {
		t.Fatalf("regression: %+v %v", res, err)
	}
	// A platform authenticator that always reports 0 is not a regression.
	z := wt.New(wt.ES256)
	z.FixedCount = true
	cz := register(t, z)
	cd, ad, sig = z.Get(opts(ch))
	res, err = rp.VerifyAssertion(ch, cz.PublicKey, 0, Assertion{cd, ad, sig})
	if err != nil || res.CountRegressed {
		t.Fatalf("zero counter: %+v %v", res, err)
	}
}

func TestCOSEKeyValidation(t *testing.T) {
	good := wt.New(wt.ES256).COSEKey()
	if _, err := ParseCOSEKey(good); err != nil {
		t.Fatal(err)
	}
	bad := map[string]map[any]any{
		"ES256 off-curve point": {int64(1): int64(2), int64(3): int64(-7), int64(-1): int64(1), int64(-2): make([]byte, 32), int64(-3): append(make([]byte, 31), 1)},
		"ES256 wrong curve":     {int64(1): int64(2), int64(3): int64(-7), int64(-1): int64(2), int64(-2): make([]byte, 32), int64(-3): make([]byte, 32)},
		"ES256 short x":         {int64(1): int64(2), int64(3): int64(-7), int64(-1): int64(1), int64(-2): make([]byte, 31), int64(-3): make([]byte, 32)},
		"ES256 with OKP kty":    {int64(1): int64(1), int64(3): int64(-7), int64(-1): int64(1), int64(-2): make([]byte, 32), int64(-3): make([]byte, 32)},
		"EdDSA wrong curve":     {int64(1): int64(1), int64(3): int64(-8), int64(-1): int64(4), int64(-2): make([]byte, 32)},
		"EdDSA short key":       {int64(1): int64(1), int64(3): int64(-8), int64(-1): int64(6), int64(-2): make([]byte, 31)},
		"RS256 1024-bit":        {int64(1): int64(3), int64(3): int64(-257), int64(-1): append([]byte{0x80}, make([]byte, 127)...), int64(-2): []byte{1, 0, 1}},
		"RS256 even exponent":   {int64(1): int64(3), int64(3): int64(-257), int64(-1): append([]byte{0x80}, make([]byte, 255)...), int64(-2): []byte{2}},
		"RS256 leading zero":    {int64(1): int64(3), int64(3): int64(-257), int64(-1): make([]byte, 256), int64(-2): []byte{1, 0, 1}},
		"unsupported alg ES384": {int64(1): int64(2), int64(3): int64(-35), int64(-1): int64(2), int64(-2): make([]byte, 48), int64(-3): make([]byte, 48)},
		"missing alg":           {int64(1): int64(2)},
		"missing kty":           {int64(3): int64(-7)},
	}
	for name, m := range bad {
		if _, err := ParseCOSEKey(wt.Encode(m)); !errors.Is(err, ErrKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseCOSEKey(append(good, 0)); err == nil {
		t.Error("trailing byte after COSE key accepted")
	}
	if _, err := ParseCOSEKey(wt.Encode([]any{int64(1)})); err == nil {
		t.Error("array accepted as COSE key")
	}
}

func TestAuthenticatorDataParsing(t *testing.T) {
	a := wt.New(wt.ES256)
	ch := []byte("c")
	_, att := a.Create(opts(ch))
	v, _ := DecodeCBORExact(att)
	raw := v.(map[any]any)["authData"].([]byte)
	ad, err := ParseAuthenticatorData(raw)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte(rp.ID))
	if ad.RPIDHash != h || !ad.Has(FlagUP|FlagUV|FlagAT) || string(ad.CredentialID) != string(a.CredID) {
		t.Fatalf("%+v", ad)
	}
	for name, b := range map[string][]byte{
		"trailing byte":         append(append([]byte{}, raw...), 0),
		"credential truncated":  raw[:37+18+10],
		"key truncated":         raw[:len(raw)-3],
		"cred id length 0":      func() []byte { d := append([]byte{}, raw...); d[37+16], d[37+17] = 0, 0; return d }(),
		"cred id length 1024":   func() []byte { d := append([]byte{}, raw...); d[37+16], d[37+17] = 0x04, 0x00; return d }(),
		"BS without BE":         func() []byte { d := append([]byte{}, raw[:37]...); d[32] = FlagUP | FlagBS; return d }(),
		"AT flag but no data":   func() []byte { d := append([]byte{}, raw[:37]...); d[32] = FlagUP | FlagAT; return d }(),
		"ED flag but no data":   func() []byte { d := append([]byte{}, raw[:37]...); d[32] = FlagUP | FlagED; return d }(),
		"ED with a non-map":     func() []byte { d := append([]byte{}, raw[:37]...); d[32] = FlagUP | FlagED; return append(d, 0x01) }(),
		"no AT but extra bytes": func() []byte { d := append([]byte{}, raw[:37]...); return append(d, 0xa0) }(),
		"36 bytes":              raw[:36],
		"oversize":              make([]byte, MaxCBORInput+1),
		"key is not a map":      func() []byte { return append(append([]byte{}, raw[:37+18+len(a.CredID)]...), 0x01) }(),
		"key with duplicate key": func() []byte {
			return append(append([]byte{}, raw[:37+18+len(a.CredID)]...), 0xa2, 0x01, 0x02, 0x01, 0x02)
		}(),
	} {
		if _, err := ParseAuthenticatorData(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// FuzzParseAuthenticatorData: never panics; anything accepted is internally
// consistent.
func FuzzParseAuthenticatorData(f *testing.F) {
	a := wt.New(wt.EdDSA)
	_, att := a.Create(opts([]byte("c")))
	v, _ := DecodeCBORExact(att)
	f.Add(v.(map[any]any)["authData"].([]byte))
	_, ad, _ := a.Get(opts([]byte("c")))
	f.Add(ad)
	f.Fuzz(func(t *testing.T, b []byte) {
		ad, err := ParseAuthenticatorData(b)
		if err != nil {
			return
		}
		if ad.Has(FlagAT) != (ad.PublicKey != nil) {
			t.Fatal("AT flag and key disagree")
		}
		if ad.PublicKey != nil {
			if _, err := ParseCOSEKey(ad.PublicKeyRaw); err != nil {
				t.Fatalf("accepted key bytes do not re-parse: %v", err)
			}
		}
	})
}

// FuzzVerifyAssertion: arbitrary inputs never panic and never verify.
func FuzzVerifyAssertion(f *testing.F) {
	a := wt.New(wt.ES256)
	key := a.COSEKey()
	ch := []byte("c")
	cd, ad, sig := a.Get(opts(ch))
	f.Add(cd, ad, sig)
	f.Fuzz(func(t *testing.T, cd2, ad2, sig2 []byte) {
		if string(cd2) == string(cd) && string(ad2) == string(ad) && string(sig2) == string(sig) {
			return
		}
		if _, err := rp.VerifyAssertion(ch, key, 0, Assertion{cd2, ad2, sig2}); err == nil {
			t.Fatalf("forged assertion verified: cd=%q", cd2)
		}
	})
}
