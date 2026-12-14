// Which signed client version a device is offered (ADR-0013).
//
// @kind:unit
// @feature:tasks @feature:settings
package clientupdate

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/client"
	"github.com/jchirayath/remotehound/internal/clientsign"
	"github.com/jchirayath/remotehound/internal/model"
)

// Three throwaway keys, made once.
var testKeys = sync.OnceValue(func() (out [3]*rsa.PrivateKey) {
	for i := range out {
		k, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			panic(err)
		}
		out[i] = k
	}
	return out
})

func line(k *rsa.PrivateKey) string {
	pk, _ := ssh.NewPublicKey(&k.PublicKey)
	return string(ssh.MarshalAuthorizedKey(pk))
}

func signed(t *testing.T, version int, kind string, by *rsa.PrivateKey) []byte {
	t.Helper()
	k := testKeys()
	f, err := clientsign.Sign(fmt.Sprintf("#!/bin/sh\nRH_CLIENT_VERSION=%d\n", version), kind, []*rsa.PublicKey{&k[0].PublicKey, &k[1].PublicKey}, by)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func own(t *testing.T, ks ...*rsa.PrivateKey) (out []model.ClientUpdateKey) {
	t.Helper()
	for _, k := range ks {
		o, err := ParseKey(line(k))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, o)
	}
	return out
}

func TestOffer(t *testing.T) {
	k := testKeys()
	a, b, c := KeyID(&k[0].PublicKey), KeyID(&k[1].PublicKey), KeyID(&k[2].PublicKey)
	v := func(n int, kind, key string) model.SignedClient {
		return model.SignedClient{ID: fmt.Sprint("sgc_", n), Version: n, Kind: kind, KeyID: key}
	}
	base := model.Settings{ClientUpdatesOffer: true, ClientUpdatesSigner: model.ClientSignerOwn, ClientUpdateKeys: own(t, k[0], k[1]),
		SignedClients: []model.SignedClient{v(8, "release", a), v(10, "build", a), v(9, "urgent", b)}}
	for _, tc := range []struct {
		name  string
		set   func(*model.Settings)
		ver   string
		keys  string
		want  int
		state State
	}{
		{"newest of the default kinds", nil, "7", a + "," + b, 9, Ready},
		{"releases only", func(s *model.Settings) { s.ClientUpdatesKinds = model.ClientKindsReleases }, "7", a + "," + b, 8, Ready},
		{"every version", func(s *model.Settings) { s.ClientUpdatesKinds = model.ClientKindsAll }, "7", a + "," + b, 10, Ready},
		{"an unknown value offers releases only", func(s *model.Settings) { s.ClientUpdatesKinds = "x" }, "7", a, 8, Ready},
		{"only what its key signed", nil, "7", a, 8, Ready},
		{"never the same or an older one", nil, "9", a + "," + b, 0, Current},
		{"the setting is off", func(s *model.Settings) { s.ClientUpdatesOffer = false }, "7", a, 0, NotOffered},
		{"client before v7", nil, "6", a, 0, OldClient},
		{"nothing reported", nil, "7", "", 0, OldClient},
		{"no version reported", nil, "", a, 0, OldClient},
		{"turned off on the device", nil, "7", "off", 0, Off},
		{"no key on the device", nil, "7", "none", 0, NoKey},
		{"other key on the device", nil, "7", c, 0, OtherKey},
		{"its key is no longer in the list", func(s *model.Settings) { s.ClientUpdateKeys = own(t, k[1]) }, "7", a, 0, OtherKey},
		{"project has no version here", func(s *model.Settings) { s.ClientUpdatesSigner = "" }, "7", a, 0, OtherKey},
	} {
		s := base
		if tc.set != nil {
			tc.set(&s)
		}
		got, state, why := Offer(&s, &model.Device{ClientVersion: tc.ver, UpdateKeys: tc.keys})
		n := 0
		if got != nil {
			n = got.Version
		}
		if tc.name == "nothing reported" && strings.Contains(why, "need client") {
			t.Errorf("a v7 client is told it needs v7: %q", why)
		}
		if n != tc.want || state != tc.state || (why == "") != (tc.state == Ready) {
			t.Errorf("%s: v%d %s %q", tc.name, n, state, why)
		}
	}
}

type blobs map[string][]byte

func (b blobs) Get(ns, id string) ([]byte, error) { return b[ns+"/"+id], nil }

func TestCheckAndLoad(t *testing.T) {
	k := testKeys()
	s := model.Settings{ClientUpdatesSigner: model.ClientSignerOwn, ClientUpdateKeys: own(t, k[0], k[1])}
	good := signed(t, 8, "release", k[1])
	v, _, err := Check(good, OwnKeys(&s))
	if err != nil || v.Version != 8 || v.Kind != "release" || v.KeyID != KeyID(&k[1].PublicKey) || len(v.TrustIDs) != 2 || len(v.ManifestSHA256) != 64 {
		t.Fatalf("%+v %v", v, err)
	}
	if _, _, err := Check(signed(t, 8, "release", k[2]), OwnKeys(&s)); err == nil {
		t.Fatal("a file signed with an unknown key was accepted")
	}
	if _, _, err := Check(good, nil); err == nil {
		t.Fatal("accepted without any key")
	}
	v.ID = "sgc_1"
	if f, err := Load(&s, blobs{BlobNS + "/sgc_1": good}, &v); err != nil || !strings.Contains(f.Manifest, "version=8\n") {
		t.Fatal(err)
	}
	for name, b := range map[string]blobs{
		"missing":                      {},
		"damaged":                      {BlobNS + "/sgc_1": good[:len(good)-40]},
		"another version, well signed": {BlobNS + "/sgc_1": signed(t, 9, "release", k[0])},
		"signed with an unknown key":   {BlobNS + "/sgc_1": signed(t, 8, "release", k[2])},
	} {
		if _, err := Load(&s, b, &v); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

func TestParseKey(t *testing.T) {
	k := testKeys()[0]
	got, err := ParseKey(strings.TrimSpace(line(k)) + " ada@example.com\n")
	if err != nil || got.PublicKey != strings.TrimSpace(line(k)) || !strings.HasPrefix(got.Fingerprint, "SHA256:") {
		t.Fatalf("%+v %v", got, err)
	}
	small, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, l := range map[string]string{
		"empty": "", "half": "ssh-rsa", "not base64": "ssh-rsa !!!!", "another type": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGx",
		"options": `command="x" ` + line(k), "two keys": line(k) + line(k), "2048 bits": line(small),
		"a bad line first": "ssh-rsa !!!!\n" + line(k), "type alone first": "ssh-rsa\nAAAA\n" + line(k), "carriage return": "ssh-rsa !!!!\r" + line(k),
		"a PEM block": "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
	} {
		if _, err := ParseKey(l); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// What new devices get is what the client's rh_write_keys takes: base64 of the
// SubjectPublicKeyInfo, 500 to 800 characters, at most 4, separated by spaces.
func TestEnrollKeys(t *testing.T) {
	k := testKeys()
	s := model.Settings{ClientUpdatesSigner: model.ClientSignerOwn, ClientUpdateKeys: own(t, k[0], k[1])}
	got := strings.Split(EnrollKeys(&s), " ") // also while nothing is offered
	if len(got) != 2 {
		t.Fatalf("%d keys", len(got))
	}
	for i, g := range got {
		der, err := base64.StdEncoding.DecodeString(g)
		if err != nil || len(g) < 500 || len(g) > 800 {
			t.Fatalf("key %d: %d characters, %v", i, len(g), err)
		}
		if pk, err := x509.ParsePKIXPublicKey(der); err != nil || !k[i].PublicKey.Equal(pk) {
			t.Fatalf("key %d is not the configured one: %v", i, err)
		}
		if h := sha256.Sum256(der); fmt.Sprintf("%x", h)[:12] != KeyID(&k[i].PublicKey) {
			t.Fatal("the ID is not the one a device reports")
		}
	}
}

func TestProjectFiles(t *testing.T) {
	k := testKeys()
	pub := func(i int) *fstest.MapFile { return &fstest.MapFile{Data: []byte(line(k[i]))} }
	p, err := readProject(fstest.MapFS{"client-1.pub": pub(0), "client-2.pub": pub(1), "client.json": {Data: signed(t, 8, "release", k[0])}})
	if err != nil || len(p.keys) != 2 || p.version == nil || p.version.ID != ProjectID || p.version.Version != 8 {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := readProject(fstest.MapFS{"client-1.pub": pub(1), "client.json": {Data: signed(t, 8, "release", k[0])}}); err == nil {
		t.Fatal("a file that none of the project's keys signed was accepted")
	}

	// Through the settings: the default signer is the project.
	old := builtIn
	t.Cleanup(func() { builtIn = old })
	builtIn = func() (project, error) { return p, nil }
	s := model.Settings{ClientUpdatesOffer: true}
	v, state, _ := Offer(&s, &model.Device{ClientVersion: "7", UpdateKeys: KeyID(&k[1].PublicKey) + "," + KeyID(&k[0].PublicKey)})
	if state != Ready || v.Version != 8 {
		t.Fatalf("%v %v", v, state)
	}
	if f, err := Load(&s, blobs{}, v); err != nil || f != p.file {
		t.Fatal(err)
	}
	if len(strings.Fields(EnrollKeys(&s))) != 2 {
		t.Fatal("new devices do not get the project's keys")
	}
}

// releaseProblem: devices that update trust exactly the keys new devices get. Only
// the key that signed may be missing, when it is being replaced.
func releaseProblem(p project) string {
	ids := []string{}
	for _, k := range p.keys {
		ids = append(ids, KeyID(k))
		if id := KeyID(k); id != p.version.KeyID && !slices.Contains(p.version.TrustIDs, id) {
			return "devices that update would no longer trust key " + id + ", which is in client/signed"
		}
	}
	for _, id := range p.version.TrustIDs {
		if !slices.Contains(ids, id) {
			return "it names key " + id + ", which is not in client/signed"
		}
	}
	if p.version.Kind == "build" {
		return "it is signed as kind build, which servers do not offer by default"
	}
	return ""
}

func TestReleaseProblem(t *testing.T) {
	k := testKeys()
	a, b, c := KeyID(&k[0].PublicKey), KeyID(&k[1].PublicKey), KeyID(&k[2].PublicKey)
	both := []*rsa.PublicKey{&k[0].PublicKey, &k[1].PublicKey}
	for _, tc := range []struct {
		name, kind string
		trust      []string
		ok         bool
	}{
		{"both keys", "release", []string{a, b}, true},
		{"the signing key is dropped", "urgent", []string{b}, true},
		{"the spare is forgotten", "release", []string{a}, false},
		{"a key that is not in the repository", "release", []string{a, b, c}, false},
		{"kind build", "build", []string{a, b}, false},
	} {
		p := project{keys: both, version: &model.SignedClient{Version: 8, Kind: tc.kind, KeyID: a, TrustIDs: tc.trust}}
		if why := releaseProblem(p); (why == "") != tc.ok {
			t.Errorf("%s: %q", tc.name, why)
		}
	}
}

// What is really built in is usable, and a signed version is the script of this
// checkout or an older one: a version number is signed once.
func TestBuiltIn(t *testing.T) {
	p, err := builtIn()
	if err != nil {
		t.Fatal(err)
	}
	if p.version == nil {
		return
	}
	if why := releaseProblem(p); why != "" {
		t.Fatal("client/signed/client.json: " + why)
	}
	cur := clientsign.ScriptVersion(client.BootstrapSH)
	_, script, err := p.file.Verify(p.keys)
	if err != nil || p.version.Version > cur || (p.version.Version == cur && script != client.BootstrapSH) {
		t.Fatalf("client/signed/client.json is v%d and client/bootstrap.sh is v%d, and they differ: raise RH_CLIENT_VERSION (%v)", p.version.Version, cur, err)
	}
}
