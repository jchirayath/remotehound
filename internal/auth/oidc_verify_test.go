package auth

// @feature:users — ID token verification: algorithms, keys and claims.

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/httpx"
)

// verifyIdP serves discovery and a JWKS holding an RSA and an EC signing
// key, an RSA key marked for encryption and an RSA key that is too small.
type verifyIdP struct {
	srv            *httptest.Server
	rs, enc, small *rsa.PrivateKey
	ec, otherEC    *ecdsa.PrivateKey
}

func newVerifyIdP(t *testing.T) *verifyIdP {
	t.Helper()
	gen := func(bits int) *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherEC, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := &verifyIdP{rs: gen(2048), enc: gen(2048), small: gen(1024), ec: ec, otherEC: otherEC}
	mux := http.NewServeMux()
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	iss := f.srv.URL
	rsaJWK := func(kid, use string, k *rsa.PrivateKey) map[string]string {
		return map[string]string{"kty": "RSA", "kid": kid, "use": use, "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": iss, "authorization_endpoint": iss + "/authorize", //nolint:errcheck
			"token_endpoint": iss + "/token", "jwks_uri": iss + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{ //nolint:errcheck
			rsaJWK("rs", "sig", f.rs), rsaJWK("enc", "enc", f.enc), rsaJWK("small", "sig", f.small),
			{"kty": "EC", "kid": "ec", "crv": "P-256", "x": b64(pad32(ec.X)), "y": b64(pad32(ec.Y))},
		}})
	})
	return f
}

func pad32(n *big.Int) []byte { b := make([]byte, 32); return n.FillBytes(b) }

func (f *verifyIdP) provider() *OIDC {
	pool := x509.NewCertPool()
	pool.AddCert(f.srv.Certificate())
	return &OIDC{ProviderID: "oidc", Name: "Test", Kind: "oidc", Issuer: f.srv.URL, ClientID: "client-1",
		HTTP: httpx.New(httpx.Options{AllowPrivate: []string{"127.0.0.1"}, RootCAs: pool})}
}

func (f *verifyIdP) claims() map[string]any {
	now := time.Now()
	return map[string]any{"iss": f.srv.URL, "aud": "client-1", "sub": "user-123", "nonce": "n-1",
		"exp": now.Add(time.Hour).Unix(), "iat": now.Unix()}
}

// token signs cl with key (RSA → RS256 bytes, ECDSA → ES256 bytes) under a
// header naming alg and kid.
func token(t *testing.T, alg, kid string, key crypto.Signer, cl map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	p, _ := json.Marshal(cl)
	in := b64(h) + "." + b64(p)
	d := sha256.Sum256([]byte(in))
	var sig []byte
	switch k := key.(type) {
	case *rsa.PrivateKey:
		s, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = s
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, d[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = append(pad32(r), pad32(s)...)
	}
	return in + "." + b64(sig)
}

func TestOIDCVerify(t *testing.T) {
	f := newVerifyIdP(t)
	with := func(mod func(map[string]any)) map[string]any { c := f.claims(); mod(c); return c }
	future := time.Now().Add(10 * time.Minute).Unix()
	for _, c := range []struct {
		name string
		tok  func() string
		ok   bool
	}{
		{"RS256", func() string { return token(t, "RS256", "rs", f.rs, f.claims()) }, true},
		{"ES256", func() string { return token(t, "ES256", "ec", f.ec, f.claims()) }, true},
		{"ES256 signed by another key", func() string { return token(t, "ES256", "ec", f.otherEC, f.claims()) }, false},
		{"ES256 header on an RSA key", func() string { return token(t, "ES256", "rs", f.ec, f.claims()) }, false},
		{"RS256 header on an EC key", func() string { return token(t, "RS256", "ec", f.rs, f.claims()) }, false},
		{"ES256 signature of the wrong length", func() string {
			tok := token(t, "ES256", "ec", f.ec, f.claims())
			return tok + "AAAA"
		}, false},
		{"azp is this client", func() string {
			return token(t, "RS256", "rs", f.rs, with(func(c map[string]any) { c["azp"] = "client-1" }))
		}, true},
		{"azp is another client", func() string {
			return token(t, "RS256", "rs", f.rs, with(func(c map[string]any) { c["azp"] = "client-2" }))
		}, false},
		{"nbf in the future", func() string {
			return token(t, "RS256", "rs", f.rs, with(func(c map[string]any) { c["nbf"] = future }))
		}, false},
		{"nbf within the clock skew", func() string {
			return token(t, "RS256", "rs", f.rs, with(func(c map[string]any) { c["nbf"] = time.Now().Add(30 * time.Second).Unix() }))
		}, true},
		{"iat in the future", func() string {
			return token(t, "RS256", "rs", f.rs, with(func(c map[string]any) { c["iat"] = future }))
		}, false},
		{"no exp", func() string { return token(t, "RS256", "rs", f.rs, with(func(c map[string]any) { delete(c, "exp") })) }, false},
		{"no sub", func() string { return token(t, "RS256", "rs", f.rs, with(func(c map[string]any) { delete(c, "sub") })) }, false},
		{"empty sub", func() string { return token(t, "RS256", "rs", f.rs, with(func(c map[string]any) { c["sub"] = "" })) }, false},
		{"sub not a string", func() string { return token(t, "RS256", "rs", f.rs, with(func(c map[string]any) { c["sub"] = 42 })) }, false},
		{"aud array holding this client", func() string {
			return token(t, "RS256", "rs", f.rs, with(func(c map[string]any) { c["aud"] = []string{"other", "client-1"} }))
		}, true},
		{"aud array without this client", func() string {
			return token(t, "RS256", "rs", f.rs, with(func(c map[string]any) { c["aud"] = []string{"other", "client-10"} }))
		}, false},
		{"aud empty array", func() string {
			return token(t, "RS256", "rs", f.rs, with(func(c map[string]any) { c["aud"] = []string{} }))
		}, false},
		{"aud not a string", func() string {
			return token(t, "RS256", "rs", f.rs, with(func(c map[string]any) { c["aud"] = []any{1, true} }))
		}, false},
		{"no aud", func() string { return token(t, "RS256", "rs", f.rs, with(func(c map[string]any) { delete(c, "aud") })) }, false},
		{"unknown kid", func() string { return token(t, "RS256", "nope", f.rs, f.claims()) }, false},
		{"no kid", func() string { return token(t, "RS256", "", f.rs, f.claims()) }, false},
		{"key marked use=enc", func() string { return token(t, "RS256", "enc", f.enc, f.claims()) }, false},
		{"RSA key under 2048 bits", func() string { return token(t, "RS256", "small", f.small, f.claims()) }, false},
		{"alg RS512", func() string { return token(t, "RS512", "rs", f.rs, f.claims()) }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cl, err := f.provider().Verify(context.Background(), c.tok(), "n-1")
			if c.ok && (err != nil || cl["sub"] != "user-123") {
				t.Fatalf("refused: %v", err)
			}
			if !c.ok && err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// A JWKS entry that is not a usable signing key is dropped without hiding
// the others.
func TestJWKPublicRefusals(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	n, e := b64(k.N.Bytes()), b64(big.NewInt(int64(k.E)).Bytes())
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	x, y := b64(pad32(ec.X)), b64(pad32(ec.Y))
	if _, err := (jwk{Kty: "RSA", N: n, E: e}).public(); err != nil {
		t.Fatalf("RSA key without use refused: %v", err)
	}
	if _, err := (jwk{Kty: "EC", Use: "sig", Crv: "P-256", X: x, Y: y}).public(); err != nil {
		t.Fatalf("EC signing key refused: %v", err)
	}
	for name, j := range map[string]jwk{
		"use enc":          {Kty: "RSA", Use: "enc", N: n, E: e},
		"RSA 1024":         {Kty: "RSA", Use: "sig", N: b64(small.N.Bytes()), E: e},
		"bad RSA encoding": {Kty: "RSA", N: "!!", E: e},
		"P-384":            {Kty: "EC", Crv: "P-384", X: x, Y: y},
		"point off curve":  {Kty: "EC", Crv: "P-256", X: x, Y: b64(pad32(new(big.Int).Add(ec.Y, big.NewInt(1))))},
		"bad EC encoding":  {Kty: "EC", Crv: "P-256", X: "!!", Y: y},
		"oct":              {Kty: "oct"},
		"OKP":              {Kty: "OKP"},
	} {
		if _, err := j.public(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// An IdP outage after a good discovery keeps sign-ins starting from the last
// good copy for a day, then fails: never a stale copy for ever.
func TestOIDCDiscoveryServesLastGoodCopyOnFailure(t *testing.T) {
	f := newVerifyIdP(t)
	o := f.provider()
	clock := time.Now()
	o.Now = func() time.Time { return clock }
	first, err := o.discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Close() // the IdP goes away
	clock = clock.Add(2 * time.Hour)
	d, err := o.discover(context.Background())
	if err != nil || d != first {
		t.Fatalf("after 2 h with the IdP down: %v %v, want the last good copy", d, err)
	}
	clock = clock.Add(23 * time.Hour)
	if _, err := o.discover(context.Background()); err == nil {
		t.Fatal("a 25 h old copy was still served")
	}
}

// The discovery fetch is shared: a sign-in whose browser hung up (its request
// context cancelled) neither fails it nor leaves a failure for everyone else.
func TestOIDCDiscoveryIgnoresCallerCancel(t *testing.T) {
	f := newVerifyIdP(t)
	o := f.provider()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := o.discover(ctx); err != nil {
		t.Fatalf("a cancelled caller failed the shared fetch: %v", err)
	}
	if _, err := o.discover(context.Background()); err != nil {
		t.Fatalf("the next sign-in: %v", err)
	}
}
