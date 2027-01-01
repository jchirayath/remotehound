package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/agent"

	"github.com/jchirayath/remotehound/client"
)

func noAsk(string) ([]byte, error) { return nil, errors.New("asked for a passphrase") }

func openKey(t *testing.T, path string) *rsa.PrivateKey {
	t.Helper()
	s, err := loadSigner(path, func(string) ([]byte, error) { return []byte(testPass), nil })
	if err != nil {
		t.Fatal(err)
	}
	return s.(*rsa.PrivateKey)
}

// signWith runs client-sign and, if it worked, client-verify with the same key.
func signWith(t *testing.T, pub, spare string, more ...string) error {
	t.Helper()
	out := filepath.Join(t.TempDir(), "client.json")
	var log bytes.Buffer
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(client.BootstrapSH)))
	wsum := fmt.Sprintf("%x", sha256.Sum256([]byte(client.BootstrapPS1)))
	err := clientSign(append([]string{"--key", pub, "--trust", pub, "--trust", spare, "--kind", "release", "--out", out, "--sha256", sum, "--sha256-windows", wsum, "--change-keys"}, more...), &log, noAsk)
	if err != nil {
		if _, e := os.Stat(out); e == nil {
			t.Error("a file was written")
		}
		return err
	}
	return clientVerify([]string{"--trust", pub, out}, &log)
}

func wantErr(t *testing.T, name string, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: error %v, want one about %q", name, err, want)
	}
}

func TestClientSignAgent(t *testing.T) {
	dir := t.TempDir()
	key, pub := keyPair(t, dir, "current", testPass)
	_, spare := keyPair(t, dir, "spare", testPass)
	sockDir, err := os.MkdirTemp("", "rh") // t.TempDir is too long for a socket on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "agent")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	ring := agent.NewKeyring()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _ = agent.ServeAgent(ring, c); _ = c.Close() }()
		}
	}()

	wantErr(t, "key not in the agent", signWith(t, pub, spare, "--agent", sock), "did not sign")
	if err := ring.Add(agent.AddedKey{PrivateKey: openKey(t, key)}); err != nil {
		t.Fatal(err)
	}
	if err := signWith(t, pub, spare, "--agent", sock); err != nil {
		t.Error(err)
	}
	wantErr(t, "no sha256", signWith(t, pub, spare, "--agent", sock, "--sha256", ""), "--sha256 is empty")
	wantErr(t, "first keys not confirmed", signWith(t, pub, spare, "--agent", sock, "--change-keys=false"), "Compare the fingerprints")
	wantErr(t, "unset agent variable", signWith(t, pub, spare, "--agent", ""), "--agent is empty")
	wantErr(t, "another sha256", signWith(t, pub, spare, "--agent", sock, "--sha256", strings.Repeat("0", 64)), "not the reviewed one")
	wantErr(t, "another Windows sha256", signWith(t, pub, spare, "--agent", sock, "--sha256-windows", strings.Repeat("0", 64)), "bootstrap.ps1 is not the reviewed one")
	wantErr(t, "no Windows sha256", signWith(t, pub, spare, "--agent", sock, "--sha256-windows", ""), "--sha256-windows is empty")
	wantErr(t, "no agent", signWith(t, pub, spare, "--agent", sock+"x"), "does not answer")
	wantErr(t, "private key with --agent", signWith(t, key, spare, "--agent", sock), "public key")
	wantErr(t, "agent and vault", signWith(t, pub, spare, "--agent", sock, "--vault-key", "x"), "not both")
}

// A stand-in for az that signs the digest with openssl, as Key Vault's RS256 does.
func TestClientSignVault(t *testing.T) {
	dir := t.TempDir()
	key, pub := keyPair(t, dir, "current", testPass)
	_, spare := keyPair(t, dir, "spare", testPass)
	const id = "https://kv-test.vault.azure.net/keys/remotehound-client-1/0123456789abcdef0123456789abcdef"
	bin := t.TempDir()
	plain := filepath.Join(bin, "plain")
	der := x509.MarshalPKCS1PrivateKey(openKey(t, key))
	if err := os.WriteFile(plain, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	az := func(body string) {
		if err := os.WriteFile(filepath.Join(bin, "az"), []byte("#!/bin/sh\n"+body), 0o700); err != nil { // #nosec G306 -- a program
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	az(`[ "$1 $2 $3 $4 $5 $6 $7 $8" = "keyvault key sign --id ` + id + ` --algorithm RS256 --digest" ] || exit 9
printf '%s\n' "$9" | openssl base64 -d >"$0.digest"
openssl pkeyutl -sign -inkey "` + plain + `" -pkeyopt digest:sha256 -in "$0.digest" | openssl base64 -A; echo
`)
	if err := signWith(t, pub, spare, "--vault-key", id); err != nil {
		t.Error(err)
	}
	wantErr(t, "another key in the vault", signWith(t, spare, pub, "--vault-key", id), "does not verify")
	az("echo 'Forbidden: no sign permission' >&2; exit 1\n")
	wantErr(t, "refused", signWith(t, pub, spare, "--vault-key", id), "no sign permission")
	az("echo 'not base64!'\n")
	wantErr(t, "no signature", signWith(t, pub, spare, "--vault-key", id), "did not return a signature")

	signTimeout = 300 * time.Millisecond
	t.Cleanup(func() { signTimeout = 2 * time.Minute })
	az("sleep 30\necho late\n") // the child keeps the output open after az is killed
	start := time.Now()
	wantErr(t, "az hangs", signWith(t, pub, spare, "--vault-key", id), "did not sign")
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("a hanging az was stopped only after %s", d)
	}

	az("echo called >'" + bin + "/called'\n")
	for _, bad := range []string{
		strings.TrimSuffix(id, "/0123456789abcdef0123456789abcdef"), // no version
		strings.Replace(id, "vault.azure.net", "example.com", 1),
		strings.Replace(id, "https", "http", 1),
		id + " --debug",
	} {
		wantErr(t, bad, signWith(t, pub, spare, "--vault-key", bad), "key identifier")
	}
	if _, err := os.Stat(filepath.Join(bin, "called")); err == nil {
		t.Error("az ran with a bad key identifier")
	}
}
