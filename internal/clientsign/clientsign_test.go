package clientsign

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/client"
)

func newKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pubs(ks ...*rsa.PrivateKey) (out []*rsa.PublicKey) {
	for _, k := range ks {
		out = append(out, &k.PublicKey)
	}
	return out
}

func TestSignAndVerify(t *testing.T) {
	key, spare, other := newKey(t, 3072), newKey(t, 3072), newKey(t, 3072)
	f, err := Sign(client.BootstrapSH, "release", pubs(key, spare), key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if f, err = Parse(b); err != nil {
		t.Fatal(err)
	}
	m, script, err := f.Verify(pubs(other, key))
	if err != nil {
		t.Fatal(err)
	}
	if script != client.BootstrapSH || m.Version != ScriptVersion(client.BootstrapSH) || m.Version == 0 || m.Kind != "release" ||
		len(m.Keys) != 2 || !m.Keys[1].Equal(&spare.PublicKey) {
		t.Errorf("manifest %+v", m)
	}
	// The spare retires the first key.
	if f2, err := Sign(client.BootstrapSH, "urgent", pubs(spare, other), spare); err != nil {
		t.Error(err)
	} else if _, _, err := f2.Verify(pubs(key, spare)); err != nil {
		t.Error(err)
	}
	changed, err := Sign(client.BootstrapSH+"\n# changed\n", "release", pubs(key), key)
	if err != nil {
		t.Fatal(err)
	}

	for name, c := range map[string]struct {
		change  func(*File)
		trusted []*rsa.PublicKey
		want    string
	}{
		"key not trusted":  {func(*File) {}, pubs(other, spare), "trusted key"},
		"no trusted keys":  {func(*File) {}, nil, "trusted key"},
		"manifest changed": {func(f *File) { f.Manifest = strings.Replace(f.Manifest, "=release", "=urgent", 1) }, pubs(key), "trusted key"},
		"RSA signature changed": {func(f *File) {
			f.SignatureRSA = bytes.Clone(f.SignatureRSA)
			f.SignatureRSA[9] ^= 1
		}, pubs(key), "trusted key"},
		"SSH signature missing": {func(f *File) { f.SignatureSSH = "" }, pubs(key), "SSH signature"},
		"SSH signature by another trusted key": {func(f *File) {
			f.SignatureSSH, _ = signSSH(other, &other.PublicKey, []byte(f.Manifest))
		}, pubs(key, other), "SSH signature"},
		"SSH signature of something else": {func(f *File) { f.SignatureSSH, _ = signSSH(key, &key.PublicKey, []byte("x")) }, pubs(key), "SSH signature"},
		"script cut short":                {func(f *File) { f.Script = f.Script[:len(f.Script)-9] }, pubs(key), "unpacked"},
		"text before the SSH signature":   {func(f *File) { f.SignatureSSH = "x\n" + f.SignatureSSH }, pubs(key), "SSH signature"},
		"text after the SSH signature":    {func(f *File) { f.SignatureSSH += "\n" }, pubs(key), "SSH signature"},
		"bytes after the SSH signature": {func(f *File) {
			p, _ := pem.Decode([]byte(f.SignatureSSH))
			var s sshSig
			if err := ssh.Unmarshal(p.Bytes, &s); err != nil {
				t.Fatal(err)
			}
			s.Signature = append(s.Signature, 0)
			f.SignatureSSH = string(pem.EncodeToMemory(&pem.Block{Type: p.Type, Bytes: ssh.Marshal(s)}))
		}, pubs(key), "SSH signature"},
		"another script": {func(f *File) { f.Script = changed.Script }, pubs(key), "not the one that was signed"},
		"another format": {func(f *File) { f.Format = "remotehound-client-signed v2" }, pubs(key), "format"},
	} {
		g := *f
		c.change(&g)
		if _, _, err := g.Verify(c.trusted); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one about %q", name, err, c.want)
		}
	}
}

func TestSignRefuses(t *testing.T) {
	key, small := newKey(t, 3072), newKey(t, 2048)
	odd := &rsa.PublicKey{N: key.N, E: 1}
	noise := make([]byte, 150000)
	if _, err := rand.Read(noise); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func() (*File, error){
		"small signing key": func() (*File, error) { return Sign(client.BootstrapSH, "release", pubs(key), small) },
		"small trusted key": func() (*File, error) { return Sign(client.BootstrapSH, "release", pubs(key, small), key) },
		"no trusted key":    func() (*File, error) { return Sign(client.BootstrapSH, "release", nil, key) },
		"same key twice":    func() (*File, error) { return Sign(client.BootstrapSH, "release", pubs(key, key), key) },
		"unknown kind":      func() (*File, error) { return Sign(client.BootstrapSH, "beta", pubs(key), key) },
		"exponent 1":        func() (*File, error) { return Sign(client.BootstrapSH, "release", []*rsa.PublicKey{odd}, key) },
		"two versions": func() (*File, error) {
			return Sign(client.BootstrapSH+"\nRH_CLIENT_VERSION=9\n", "release", pubs(key), key)
		},
		"version 7.5":       func() (*File, error) { return Sign("RH_CLIENT_VERSION=7.5\n", "release", pubs(key), key) },
		"does not compress": func() (*File, error) { return Sign("RH_CLIENT_VERSION=7\n"+string(noise), "release", pubs(key), key) },
		"no version":        func() (*File, error) { return Sign("echo hi\n", "release", pubs(key), key) },
		"too large": func() (*File, error) {
			return Sign(client.BootstrapSH+strings.Repeat("#", maxScript), "release", pubs(key), key)
		},
	} {
		if _, err := f(); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}

func TestParseManifestStrict(t *testing.T) {
	key := newKey(t, 3072)
	f, err := Sign(client.BootstrapSH, "build", pubs(key), key)
	if err != nil {
		t.Fatal(err)
	}
	good := f.Manifest
	if _, err := parseManifest(good); err != nil {
		t.Error(err)
	}
	for name, s := range map[string]string{
		"extra line":   good + "x=1\n",
		"no newline":   strings.TrimSuffix(good, "\n"),
		"CRLF":         strings.ReplaceAll(good, "\n", "\r\n"),
		"leading zero": strings.Replace(good, "version=", "version=0", 1),
		"unknown kind": strings.Replace(good, "kind=build", "kind=beta", 1),
		"not a key":    regexp.MustCompile(`key=.*`).ReplaceAllString(good, "key=AAAA"),
		"later format": strings.Replace(good, " v1\n", " v2\n", 1),
	} {
		if _, err := parseManifest(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Devices check with openssl or ssh-keygen, starting from a manifest's key
// line, so this test needs both programs.
func TestDeviceTools(t *testing.T) {
	key, other := newKey(t, 3072), newKey(t, 3072)
	f, err := Sign(client.BootstrapSH, "release", pubs(key, other), key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	man, sig, sshsig := write("manifest", []byte(f.Manifest)), write("sig", f.SignatureRSA), write("sshsig", []byte(f.SignatureSSH))
	var pems []string
	for _, l := range regexp.MustCompile(`(?m)^key=(.*)$`).FindAllStringSubmatch(f.Manifest, -1) {
		der, err := base64.StdEncoding.DecodeString(l[1])
		if err != nil {
			t.Fatal(err)
		}
		pems = append(pems, write("pub"+string(rune('0'+len(pems))), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	}

	openssl := func(pub string) ([]byte, error) {
		return exec.Command("openssl", "dgst", "-sha256", "-verify", pub, "-signature", sig, man).CombinedOutput()
	}
	if o, err := openssl(pems[0]); err != nil {
		t.Errorf("openssl: %v: %s", err, o)
	}
	if _, err := openssl(pems[1]); err == nil {
		t.Error("openssl accepted another key")
	}

	keygen := func(pub, namespace, msg string) ([]byte, error) {
		line, err := exec.Command("ssh-keygen", "-i", "-m", "PKCS8", "-f", pub).Output()
		if err != nil {
			t.Fatalf("ssh-keygen cannot convert the key: %v", err)
		}
		signers := write("signers", append([]byte("remotehound "), line...))
		c := exec.Command("ssh-keygen", "-Y", "verify", "-f", signers, "-I", "remotehound", "-n", namespace, "-s", sshsig)
		c.Stdin = strings.NewReader(msg)
		return c.CombinedOutput()
	}
	if o, err := keygen(pems[0], Namespace, f.Manifest); err != nil {
		t.Errorf("ssh-keygen: %v: %s", err, o)
	}
	for name, a := range map[string][3]string{
		"key":       {pems[1], Namespace, f.Manifest},
		"namespace": {pems[0], "file", f.Manifest},
		"manifest":  {pems[0], Namespace, f.Manifest + "x"},
	} {
		if _, err := keygen(a[0], a[1], a[2]); err == nil {
			t.Errorf("ssh-keygen accepted another %s", name)
		}
	}
}

// The packing is not signed: what devices would refuse is refused here as well.
func TestVerifyPackedScript(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	keys := []*rsa.PublicKey{&k.PublicKey}
	f, err := Sign("#!/bin/sh\nRH_CLIENT_VERSION=8\n", "release", keys, k)
	if err != nil {
		t.Fatal(err)
	}
	var empty bytes.Buffer
	if err := gzip.NewWriter(&empty).Close(); err != nil {
		t.Fatal(err)
	}
	good := f.Script
	for name, tail := range map[string][]byte{"one more member": empty.Bytes(), "other bytes": []byte("x"), "too large for a device": bytes.Repeat(empty.Bytes(), maxPacked/empty.Len())} {
		f.Script = append(slices.Clone(good), tail...)
		if _, _, err := f.Verify(keys); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	f.Script = good
	if _, _, err := f.Verify(keys); err != nil {
		t.Fatal(err)
	}
}
