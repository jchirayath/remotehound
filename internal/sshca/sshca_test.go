package sshca

// @feature:devices

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func request(now time.Time) Request {
	return Request{Principal: "dev_test01", KeyID: "rh:usr_ada:gcn_1", NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(3 * time.Minute)}
}

func parseCert(t *testing.T, line string) *ssh.Certificate {
	t.Helper()
	k, comment, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || comment != "" || len(opts) != 0 || len(rest) != 0 {
		t.Fatalf("certificate line %q: %v", line, err)
	}
	c, ok := k.(*ssh.Certificate)
	if !ok {
		t.Fatalf("not a certificate: %s", k.Type())
	}
	return c
}

func TestIssue(t *testing.T) {
	caPEM, caPub, err := NewCA()
	if err != nil {
		t.Fatal(err)
	}
	if f := strings.Fields(caPub); len(f) != 2 || f[0] != "ssh-ed25519" {
		t.Fatalf("CA public line %q", caPub)
	}
	now := time.Now()
	got, err := Issue(caPEM, request(now))
	if err != nil {
		t.Fatal(err)
	}
	c := parseCert(t, got.Certificate)
	if c.CertType != ssh.UserCert || c.KeyId != "rh:usr_ada:gcn_1" || c.Serial != got.Serial || len(c.CriticalOptions) != 0 {
		t.Fatalf("certificate %+v", c)
	}
	if len(c.ValidPrincipals) != 1 || c.ValidPrincipals[0] != "dev_test01" {
		t.Fatalf("principals %v", c.ValidPrincipals)
	}
	if _, pty := c.Extensions["permit-pty"]; !pty || len(c.Extensions) != 1 {
		t.Fatalf("extensions %v: want permit-pty only", c.Extensions)
	}
	if c.ValidBefore-c.ValidAfter != 8*60 {
		t.Fatalf("valid for %d s", c.ValidBefore-c.ValidAfter)
	}
	// The key belongs to the certificate, and the certificate to this CA.
	signer, err := ssh.ParsePrivateKey([]byte(got.PrivateKey))
	if err != nil || ssh.FingerprintSHA256(signer.PublicKey()) != ssh.FingerprintSHA256(c.Key) {
		t.Fatalf("private key does not match the certificate: %v", err)
	}
	if ssh.FingerprintSHA256(c.SignatureKey) != Fingerprint(caPub) {
		t.Fatal("signed by another key")
	}
	check := func(principal string, at time.Time) error {
		cc := ssh.CertChecker{Clock: func() time.Time { return at }}
		return cc.CheckCert(principal, c)
	}
	if err := check("dev_test01", now); err != nil {
		t.Fatalf("valid certificate refused: %v", err)
	}
	for name, err := range map[string]error{
		"another device": check("dev_other1", now),
		"expired":        check("dev_test01", now.Add(4*time.Minute)),
		"not valid yet":  check("dev_test01", now.Add(-6*time.Minute)),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	again, err := Issue(caPEM, request(now))
	if err != nil || again.PrivateKey == got.PrivateKey || again.Serial == got.Serial {
		t.Fatalf("a second certificate reused the key or serial: %v", err)
	}
}

func TestIssueRefuses(t *testing.T) {
	caPEM, _, err := NewCA()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for name, change := range map[string]func(*Request){
		"no principal":  func(r *Request) { r.Principal = "" },
		"no key ID":     func(r *Request) { r.KeyID = "" },
		"ends first":    func(r *Request) { r.NotAfter = r.NotBefore.Add(-time.Second) },
		"too long":      func(r *Request) { r.NotAfter = r.NotBefore.Add(MaxValidity + time.Second) },
		"no start time": func(r *Request) { r.NotBefore = time.Time{} },
	} {
		r := request(now)
		change(&r)
		if _, err := Issue(caPEM, r); err == nil {
			t.Errorf("%s: issued", name)
		}
	}
	if _, err := Issue("not a key", request(now)); err == nil {
		t.Error("issued with a broken CA key")
	}
}

func TestFingerprintOfGarbage(t *testing.T) {
	if f := Fingerprint("not a key"); f != "" {
		t.Fatalf("fingerprint %q", f)
	}
}

// ADR-0021 5c: a jump certificate signs the person's own key, for one
// principal, with no extensions or critical options, within 12 hours.
func TestSignJumpCertificate(t *testing.T) {
	caPEM, caLine, err := NewCA()
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ssh.NewPublicKey(pub)
	now := time.Now()
	line, serial, err := Sign(caPEM, key, Request{Principal: "usr_abc+jump", KeyID: "rh:usr_abc:crt_1", NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(12 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	cert := pk.(*ssh.Certificate)
	ca, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(caLine))
	if cert.Serial != serial || cert.CertType != ssh.UserCert || len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != "usr_abc+jump" ||
		len(cert.Extensions) != 0 || len(cert.CriticalOptions) != 0 || !bytes.Equal(cert.Key.Marshal(), key.Marshal()) ||
		!bytes.Equal(cert.SignatureKey.Marshal(), ca.Marshal()) {
		t.Fatalf("certificate: %+v", cert)
	}
	checker := ssh.CertChecker{IsUserAuthority: func(a ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), ca.Marshal()) }}
	if err := checker.CheckCert("usr_abc+jump", cert); err != nil {
		t.Fatalf("does not verify: %v", err)
	}
	for name, r := range map[string]Request{
		"no principal": {KeyID: "k", NotBefore: now, NotAfter: now.Add(time.Hour)},
		"no key ID":    {Principal: "p", NotBefore: now, NotAfter: now.Add(time.Hour)},
		"too long":     {Principal: "p", KeyID: "k", NotBefore: now, NotAfter: now.Add(13 * time.Hour)},
		"backwards":    {Principal: "p", KeyID: "k", NotBefore: now, NotAfter: now.Add(-time.Minute)},
	} {
		if _, _, err := Sign(caPEM, key, r); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	if _, _, err := Sign(caPEM, cert, Request{Principal: "p", KeyID: "k", NotBefore: now, NotAfter: now.Add(time.Hour)}); err == nil {
		t.Error("signed a certificate again")
	}
}
