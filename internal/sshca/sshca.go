// Package sshca makes the keys for SSH sign-in with short-lived certificates
// (ADR-0012): one certificate authority (CA) per device, and for each
// connection a fresh key with a certificate signed by it. It also signs a
// person's own public key for terminal access (ADR-0021 5c, Sign): the jump
// CA's certificates, which only RemoteHound's own jump login accepts.
//
// Contract:
//   - Pure: no state, no I/O, no logging. Callers seal the CA private key
//     before storing it and never store or log an issued private key.
//   - A certificate names one principal (the device ID), is a user
//     certificate, and carries permit-pty and nothing else: no port, agent or
//     X11 forwarding, no user rc, no critical options.
//   - Every key is ed25519, made from crypto/rand.
//   - A jump certificate (Sign) names one principal, is a user certificate,
//     lasts at most MaxJumpValidity, and carries no extensions and no
//     critical options: the jump login allows only its own channels.
package sshca

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// MaxValidity bounds a certificate's whole life: a caller's mistake must not
// turn into a long-lived credential.
const MaxValidity = 20 * time.Minute

// MaxJumpValidity bounds a jump certificate: a terminal window (12 hours)
// and the few minutes it starts early for clocks that run behind.
const MaxJumpValidity = 12*time.Hour + 10*time.Minute

// NewCA makes a CA key pair: the private key as an OpenSSH PEM (a secret:
// seal it) and the public key as "ssh-ed25519 AAAA…", without a comment.
func NewCA() (privatePEM, publicLine string, err error) {
	priv, pub, err := newKey()
	if err != nil {
		return "", "", err
	}
	return priv, authorizedKey(pub), nil
}

// Request is one certificate to issue.
type Request struct {
	Principal string // the device ID
	KeyID     string // shows in the device's sshd log
	NotBefore time.Time
	NotAfter  time.Time
}

// Issued is a fresh key with its certificate.
type Issued struct {
	PrivateKey  string // OpenSSH PEM (a secret)
	Certificate string // ssh-ed25519-cert-v01@openssh.com AAAA…
	Serial      uint64
}

// Issue makes a new key and signs its certificate with the CA.
func Issue(caPEM string, r Request) (Issued, error) {
	switch life := r.NotAfter.Sub(r.NotBefore); {
	case r.Principal == "":
		return Issued{}, errors.New("sshca: no principal") // an empty list would be valid for every principal
	case r.KeyID == "":
		return Issued{}, errors.New("sshca: no key ID")
	case life <= 0 || life > MaxValidity || r.NotBefore.Unix() <= 0:
		return Issued{}, fmt.Errorf("sshca: validity of %s is out of range", life)
	}
	ca, err := ssh.ParsePrivateKey([]byte(caPEM))
	if err != nil {
		return Issued{}, errors.New("sshca: the CA key does not parse") // the cause could quote key material
	}
	if ca.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return Issued{}, errors.New("sshca: the CA key is not ed25519")
	}
	priv, pub, err := newKey()
	if err != nil {
		return Issued{}, err
	}
	var serial [8]byte
	if _, err := rand.Read(serial[:]); err != nil {
		return Issued{}, err
	}
	cert := &ssh.Certificate{Key: pub, Serial: binary.BigEndian.Uint64(serial[:]), CertType: ssh.UserCert, KeyId: r.KeyID,
		ValidPrincipals: []string{r.Principal}, ValidAfter: uint64(r.NotBefore.Unix()), ValidBefore: uint64(r.NotAfter.Unix()),
		Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}}}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		return Issued{}, fmt.Errorf("sshca: sign: %w", err)
	}
	return Issued{PrivateKey: priv, Certificate: authorizedKey(cert), Serial: cert.Serial}, nil
}

// Sign signs key, a person's own public key, with the CA as a jump
// certificate (ADR-0021 5c). The private key never reaches the server.
func Sign(caPEM string, key ssh.PublicKey, r Request) (certificate string, serial uint64, err error) {
	switch life := r.NotAfter.Sub(r.NotBefore); {
	case key == nil:
		return "", 0, errors.New("sshca: no key")
	case r.Principal == "":
		return "", 0, errors.New("sshca: no principal")
	case r.KeyID == "":
		return "", 0, errors.New("sshca: no key ID")
	case life <= 0 || life > MaxJumpValidity || r.NotBefore.Unix() <= 0:
		return "", 0, fmt.Errorf("sshca: validity of %s is out of range", life)
	}
	if _, isCert := key.(*ssh.Certificate); isCert {
		return "", 0, errors.New("sshca: a certificate cannot be signed again")
	}
	ca, err := ssh.ParsePrivateKey([]byte(caPEM))
	if err != nil {
		return "", 0, errors.New("sshca: the CA key does not parse")
	}
	if ca.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return "", 0, errors.New("sshca: the CA key is not ed25519")
	}
	var sb [8]byte
	if _, err := rand.Read(sb[:]); err != nil {
		return "", 0, err
	}
	cert := &ssh.Certificate{Key: key, Serial: binary.BigEndian.Uint64(sb[:]), CertType: ssh.UserCert, KeyId: r.KeyID,
		ValidPrincipals: []string{r.Principal}, ValidAfter: uint64(r.NotBefore.Unix()), ValidBefore: uint64(r.NotAfter.Unix())}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		return "", 0, fmt.Errorf("sshca: sign: %w", err)
	}
	return authorizedKey(cert), cert.Serial, nil
}

// Fingerprint is the SHA256 fingerprint of a public key line ("" if it does
// not parse).
func Fingerprint(publicLine string) string {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicLine))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(k)
}

func newKey() (string, ssh.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return "", nil, err
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", nil, err
	}
	return string(pem.EncodeToMemory(block)), k, nil
}

func authorizedKey(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}
