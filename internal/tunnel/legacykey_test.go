package tunnel

// Older Macs (OS X 10.9–10.10, Apple's OpenSSH 6.2 without ECC) and what their
// support must not widen: RSA key bounds, the host key size, the signature
// algorithms the protocol layer takes, and the handshake start rate that keeps
// the costlier key exchange from being a cheap way to burn server CPU.
//
// @feature:enroll

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func rsaPub(t *testing.T, bits int) ssh.PublicKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits) // #nosec G403 -- sizes under test, some deliberately weak
	if err != nil {
		t.Fatal(err)
	}
	p, _ := ssh.NewPublicKey(&k.PublicKey)
	return p
}

func TestDeviceKeyAllowedRSABounds(t *testing.T) {
	if DeviceKeyAllowed(rsaPub(t, 2047)) {
		t.Error("2047-bit RSA admitted")
	}
	for _, bits := range []int{2048, 3072} {
		if !DeviceKeyAllowed(rsaPub(t, bits)) {
			t.Errorf("%d-bit RSA refused", bits)
		}
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if p, _ := ssh.NewPublicKey(&ec.PublicKey); DeviceKeyAllowed(p) {
		t.Error("ECDSA P-256 admitted")
	}
}

// A restored or hand-placed RSA host key shorter than minHostRSABits is
// refused at start, not served (older Macs would pin it).
func TestShortRSAHostKeyIsRefused(t *testing.T) {
	dir := t.TempDir()
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	block, err := ssh.MarshalPrivateKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	rsaPath := filepath.Join(dir, "ssh_host_rsa_key")
	if err := os.WriteFile(rsaPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = New(Config{ListenAddr: "127.0.0.1:0", HostKeyPath: filepath.Join(dir, "ssh_host_ed25519_key"), RSAHostKeyPath: rsaPath, Hooks: &fakeHooks{}})
	if err == nil || !strings.Contains(err.Error(), "2048-bit RSA") {
		t.Fatalf("2048-bit host key: %v", err)
	}
}

// The protocol layer takes only the signature algorithms DeviceKeyAllowed can
// admit: a device record still holding an ECDSA key (from a build before this
// policy) cannot log in, even with the matching private key.
func TestECDSASignaturesAreRefused(t *testing.T) {
	srv, _, h := setup(t)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s, _ := ssh.NewSignerFromKey(ec)
	h.mu.Lock()
	h.dev.PublicKey = string(ssh.MarshalAuthorizedKey(s.PublicKey()))
	h.mu.Unlock()
	c, err := ssh.Dial("tcp", srv.Addr().String(), &ssh.ClientConfig{User: "dev_test01", Auth: []ssh.AuthMethod{ssh.PublicKeys(s)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: ssh.FixedHostKey(srv.HostKey()), Timeout: 3 * time.Second})
	if err == nil {
		c.Close()
		t.Fatal("an ECDSA signature logged in")
	}
}

// One client may start handshakeBurst handshakes at once, then
// 1 per handshakeRefillPer; other clients are not affected.
func TestHandshakeStartRateIsLimitedPerClient(t *testing.T) {
	p := newPending(1<<20, 1<<20, 1<<20)
	now := time.Unix(1_800_000_000, 0)
	p.now = func() time.Time { return now }
	admit := func(ip string) bool {
		c, _ := pipeConn(t)
		pc, ok := p.admit(ip, c)
		if ok {
			p.done(pc)
		}
		return ok
	}
	for i := 0; i < handshakeBurst; i++ {
		if !admit("203.0.113.7") {
			t.Fatalf("handshake %d of the burst refused", i+1)
		}
	}
	if admit("203.0.113.7") {
		t.Fatal("a handshake beyond the burst was admitted")
	}
	if !admit("198.51.100.9") {
		t.Fatal("another client was limited by the first one's rate")
	}
	now = now.Add(handshakeRefillPer)
	if !admit("203.0.113.7") || admit("203.0.113.7") {
		t.Fatal("refill: want exactly one more handshake per interval")
	}
	// An idle client's bucket refills to the burst, not beyond.
	now = now.Add(time.Hour)
	n := 0
	for admit("203.0.113.7") {
		n++
	}
	if n != handshakeBurst {
		t.Fatalf("after an hour idle: %d handshakes, want %d", n, handshakeBurst)
	}
}

// Rotating /64s inside one IPv6 /48 does not multiply the start rate.
func TestHandshakeStartRateIsLimitedPerIPv6Net(t *testing.T) {
	p := newPending(1<<20, 1<<20, 1<<20)
	now := time.Unix(1_800_000_000, 0)
	p.now = func() time.Time { return now }
	n := 0
	for i := 0; i < 10*netHandshakeBurst; i++ {
		c, _ := pipeConn(t)
		pc, ok := p.admit(fmt.Sprintf("2001:db8:7:%x::1", i), c)
		if ok {
			p.done(pc)
			n++
		}
	}
	if n != netHandshakeBurst {
		t.Fatalf("one /48 started %d handshakes at once, want %d", n, netHandshakeBurst)
	}
}

// The bucket table never grows past its cap, whoever fills it.
func TestRateTableHasAHardCap(t *testing.T) {
	r := newRateTable(handshakeBurst, handshakeRefillPer, 64)
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < 1000; i++ {
		k := fmt.Sprintf("198.51.100.%d/%d", i%250, i)
		if r.peek(k, now) {
			r.take(k, now) // every bucket stays busy: nothing is idle to prune
		}
	}
	if len(r.m) > 64 {
		t.Fatalf("table grew to %d", len(r.m))
	}
}
