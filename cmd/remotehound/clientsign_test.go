package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/client"
	"github.com/jchirayath/remotehound/internal/clientsign"
)

const testPass = "throwaway test phrase"

// keyPair writes a key as ssh-keygen would; pass "" leaves it unprotected.
func keyPair(t *testing.T, dir, name, pass string) (priv, pub string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	var b *pem.Block
	if pass == "" {
		b, err = ssh.MarshalPrivateKey(k, name)
	} else {
		b, err = ssh.MarshalPrivateKeyWithPassphrase(k, name, []byte(pass))
	}
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	priv = filepath.Join(dir, name)
	pub = priv + ".pub"
	if err := errors.Join(os.WriteFile(priv, pem.EncodeToMemory(b), 0o600), os.WriteFile(pub, ssh.MarshalAuthorizedKey(pk), 0o600)); err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func TestClientSign(t *testing.T) {
	dir := t.TempDir()
	key, pub := keyPair(t, dir, "current", testPass)
	_, spare := keyPair(t, dir, "spare", testPass)
	open, openPub := keyPair(t, dir, "open", "")
	loose, _ := keyPair(t, dir, "loose", testPass)
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "signed", "client.json")
	ask := func(string) ([]byte, error) { return []byte(testPass), nil }
	args := func(key string, more ...string) []string {
		return append([]string{"--key", key, "--kind", "release", "--out", out}, more...)
	}

	var log bytes.Buffer
	for name, c := range map[string]struct {
		args []string
		ask  func(string) ([]byte, error)
		want string
	}{
		"no spare":         {args(key, "--trust", pub), ask, "at least two"},
		"no key":           {[]string{"--kind", "release"}, ask, "usage"},
		"no passphrase":    {args(open, "--trust", openPub, "--trust", spare), ask, "has no passphrase"},
		"wrong passphrase": {args(key, "--trust", pub, "--trust", spare), func(string) ([]byte, error) { return []byte("no"), nil }, "wrong passphrase"},
		"unknown kind":     {append(args(key, "--trust", pub, "--trust", spare), "--kind", "beta"), ask, "kind must be"},
		"signer not kept":  {args(key, "--trust", spare, "--trust", openPub), ask, "not one of the --trust keys"},
		"open to others":   {args(loose, "--trust", pub, "--trust", spare), ask, "chmod 600"},
		"private as trust": {args(key, "--trust", key, "--trust", spare), ask, "not an OpenSSH public key"},
	} {
		if err := clientSign(c.args, &log, c.ask); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one about %q", name, err, c.want)
		}
		if _, err := os.Stat(out); err == nil {
			t.Fatalf("%s: a file was written", name)
		}
	}

	good := args(key, "--trust", pub, "--trust", spare)
	if err := clientSign(good, &log, ask); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log.String(), testPass) {
		t.Error("the passphrase was printed")
	}
	before, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := clientSign(good, &log, ask); err == nil || !strings.Contains(err.Error(), "signed once") {
		t.Errorf("the same version again: %v", err)
	}
	if after, _ := os.ReadFile(out); !bytes.Equal(before, after) {
		t.Error("the signed file changed")
	}

	// The last signed version had a lower number: the keys may change only on purpose.
	_, third := keyPair(t, dir, "third", testPass)
	lower := strings.Replace(client.BootstrapSH, "\nRH_CLIENT_VERSION=", "\nRH_CLIENT_VERSION=1 # was ", 1)
	keys, err := keyFiles{pub, spare}.load()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := loadSigner(key, ask)
	if err != nil {
		t.Fatal(err)
	}
	f1, err := clientsign.Sign(lower, "release", keys, signer)
	if err != nil {
		t.Fatal(err)
	}
	old, err := f1.Encode()
	if err != nil {
		t.Fatal(err)
	}
	put := func(b []byte) {
		if err := os.WriteFile(out, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(old)
	log.Reset()
	other := args(key, "--trust", pub, "--trust", third)
	if err := clientSign(other, &log, ask); err == nil || !strings.Contains(err.Error(), "--change-keys") ||
		!strings.Contains(log.String(), "NEW") || !strings.Contains(log.String(), "REMOVED") {
		t.Errorf("other keys: %v, %s", err, log.String())
	}
	if err := clientSign(append(other, "--change-keys"), &log, ask); err != nil {
		t.Errorf("other keys on purpose: %v", err)
	}
	put(old)
	if err := clientSign(good, &log, ask); err != nil {
		t.Errorf("the same keys: %v", err)
	}
	for _, b := range []string{"{}", "junk", strings.Replace(string(old), "signed v1", "signed v2", 1)} {
		put([]byte(b))
		if err := clientSign(good, &log, ask); err == nil || !strings.Contains(err.Error(), "not overwritten") {
			t.Errorf("a file it cannot read (%.20s): %v", b, err)
		}
	}
	put(old)
	if err := clientVerify([]string{"--trust", pub, out}, &log); err == nil || !strings.Contains(err.Error(), "NOT the client") {
		t.Errorf("another client: %v", err)
	}
	put(before)

	log.Reset()
	if err := clientVerify([]string{"--trust", pub, out}, &log); err != nil || !strings.Contains(log.String(), "the same client as in this build") ||
		strings.Contains(log.String(), "NOT") {
		t.Errorf("verify: %v, %s", err, log.String())
	}
	if err := clientVerify([]string{"--trust", spare, out}, &log); err == nil {
		t.Error("verified with a key that did not sign it")
	}
}
