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
	// The Windows client the same way (ADR-0024); the release gate (ci/signed-client.sh) wants it there.
	if p.file.Windows == nil {
		return
	}
	wcur := clientsign.WindowsScriptVersion(client.BootstrapPS1)
	_, wscript, err := p.file.VerifyWindows(p.keys)
	if err != nil || p.version.Windows == nil || p.version.Windows.Version > wcur || (p.version.Windows.Version == wcur && wscript != client.BootstrapPS1) {
		t.Fatalf("client/signed/client.json has Windows v%d and client/bootstrap.ps1 is v%d, and they differ: raise $ClientVersion (%v)", p.version.Windows.Version, wcur, err)
	}
	if p.version.Windows.Kind == "build" {
		t.Fatal("client/signed/client.json: its Windows client is signed as kind build, which servers do not offer by default")
	}
}

// signedWin is a file with both clients: the macOS and Linux one at version, the Windows one at win.
func signedWin(t *testing.T, version, win int, kind string, by *rsa.PrivateKey) []byte {
	t.Helper()
	k := testKeys()
	f, err := clientsign.Sign(fmt.Sprintf("#!/bin/sh\nRH_CLIENT_VERSION=%d\n", version), kind, []*rsa.PublicKey{&k[0].PublicKey, &k[1].PublicKey}, by)
	if err != nil {
		t.Fatal(err)
	}
	if err := clientsign.SignWindows(f, fmt.Sprintf("    $ClientVersion = '%d'\n", win), by); err != nil {
		t.Fatal(err)
	}
	b, err := f.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ADR-0024: a Windows device is offered the Windows part, compared with its own
// version; a Mac or Linux device the first part, as before.
func TestOfferByOS(t *testing.T) {
	k := testKeys()
	a, b := KeyID(&k[0].PublicKey), KeyID(&k[1].PublicKey)
	win := func(n int, kind, key string) *model.SignedClientWindows {
		return &model.SignedClientWindows{Version: n, Kind: kind, KeyID: key, ManifestSHA256: fmt.Sprintf("%064d", n)}
	}
	base := model.Settings{ClientUpdatesOffer: true, ClientUpdatesSigner: model.ClientSignerOwn, ClientUpdateKeys: own(t, k[0], k[1]),
		SignedClients: []model.SignedClient{
			{ID: "sgc_17", Version: 17, Kind: "release", KeyID: a, TrustIDs: []string{a, b}, ManifestSHA256: strings.Repeat("a", 64), Windows: win(11, "release", a)},
			{ID: "sgc_18", Version: 18, Kind: "release", KeyID: a, TrustIDs: []string{a, b}, ManifestSHA256: strings.Repeat("b", 64)}, // no Windows client
			{ID: "sgc_19", Version: 19, Kind: "build", KeyID: a, ManifestSHA256: strings.Repeat("c", 64), Windows: win(12, "build", a)},
			{ID: "sgc_16", Version: 16, Kind: "release", KeyID: b, ManifestSHA256: strings.Repeat("d", 64), Windows: win(10, "release", b)},
		}}
	for _, tc := range []struct {
		name, os, ver, keys string
		set                 func(*model.Settings)
		want                int
		id                  string
		state               State
	}{
		{"windows gets its own version", "windows", "10", a + "," + b, nil, 11, "sgc_17", Ready},
		{"mac gets the first part", "macos", "16", a + "," + b, nil, 18, "sgc_18", Ready},
		{"linux, as before", "linux", "7", a, nil, 18, "sgc_18", Ready},
		{"windows compares with its own version", "windows", "11", a, nil, 0, "", Current},
		{"windows: a Mac version number does not count", "windows", "17", a, nil, 0, "", Current},
		{"windows: only what its key signed", "windows", "10", b, nil, 0, "", Current},
		{"windows: every kind", "windows", "10", a, func(s *model.Settings) { s.ClientUpdatesKinds = model.ClientKindsAll }, 12, "sgc_19", Ready},
		{"windows before client 10", "windows", "9", a, nil, 0, "", OldClient},
		{"windows reports nothing", "windows", "10", "", nil, 0, "", OldClient},
		{"windows turned off", "windows", "10", "off", nil, 0, "", Off},
		{"windows without a key", "windows", "10", "none", nil, 0, "", NoKey},
		{"windows, offer off", "windows", "10", a, func(s *model.Settings) { s.ClientUpdatesOffer = false }, 0, "", NotOffered},
		{"windows: the highest Windows version, not the first file by Mac/Linux number", "windows", "10", a + "," + b, func(s *model.Settings) {
			s.SignedClients = append(slices.Clone(s.SignedClients),
				model.SignedClient{ID: "sgc_17w", Version: 17, Kind: "release", KeyID: a, ManifestSHA256: strings.Repeat("a", 64), Windows: win(13, "release", a)})
		}, 13, "sgc_17w", Ready},
	} {
		s := base
		if tc.set != nil {
			tc.set(&s)
		}
		got, state, why := Offer(&s, &model.Device{OS: tc.os, ClientVersion: tc.ver, UpdateKeys: tc.keys})
		n, id := 0, ""
		if got != nil {
			n, id = got.Version, got.ID
			if (got.OS == "windows") != (tc.os == "windows") || got.Windows != nil {
				t.Errorf("%s: offered the part for OS %q", tc.name, got.OS)
			}
		}
		if n != tc.want || id != tc.id || state != tc.state || (why == "") != (tc.state == Ready) {
			t.Errorf("%s: v%d %s %s %q", tc.name, n, id, state, why)
		}
		if tc.os == "windows" && state == Off && !strings.Contains(why, "remotehound-tasks.ps1 updates on") {
			t.Errorf("%s: %q", tc.name, why)
		}
	}
	if w := base.SignedClients[0].ForWindows(); w.ManifestSHA256 != base.SignedClients[0].Windows.ManifestSHA256 || w.Version != 11 || base.SignedClients[0].Version != 17 {
		t.Errorf("ForWindows changed the version it came from or kept the wrong hash: %+v", w)
	}
}

func TestCheckAndLoadWindows(t *testing.T) {
	k := testKeys()
	s := model.Settings{ClientUpdatesOffer: true, ClientUpdatesSigner: model.ClientSignerOwn, ClientUpdateKeys: own(t, k[0], k[1])}
	good := signedWin(t, 17, 11, "release", k[1])
	v, f, err := Check(good, OwnKeys(&s))
	if err != nil || v.Version != 17 || v.Windows == nil || v.Windows.Version != 11 || v.Windows.KeyID != KeyID(&k[1].PublicKey) ||
		len(v.Windows.ManifestSHA256) != 64 || v.Windows.ManifestSHA256 == v.ManifestSHA256 || f.Windows == nil {
		t.Fatalf("%+v %v", v, err)
	}
	// Only the Windows part was signed with an unknown key: the whole file is refused.
	bad, err := clientsign.Parse(signed(t, 17, "release", k[1]))
	if err != nil {
		t.Fatal(err)
	}
	if err := clientsign.SignWindows(bad, "    $ClientVersion = '11'\n", k[2]); err != nil {
		t.Fatal(err)
	}
	bb, _ := bad.Encode()
	if _, _, err := Check(bb, OwnKeys(&s)); err == nil {
		t.Error("a Windows client signed with an unknown key was accepted")
	}
	// A Windows manifest that names other keys than the first one: refused.
	other, err := clientsign.Parse(signed(t, 17, "release", k[0]))
	if err != nil {
		t.Fatal(err)
	}
	keys3, err := clientsign.Sign("#!/bin/sh\nRH_CLIENT_VERSION=1\n", "release", []*rsa.PublicKey{&k[0].PublicKey}, k[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := clientsign.SignWindows(keys3, "    $ClientVersion = '11'\n", k[0]); err != nil {
		t.Fatal(err)
	}
	other.Windows = keys3.Windows
	ob, _ := other.Encode()
	if _, _, err := Check(ob, OwnKeys(&s)); err == nil || !strings.Contains(err.Error(), "other keys") {
		t.Errorf("a Windows client with another key list: %v", err)
	}

	v.ID = "sgc_1"
	s.SignedClients = []model.SignedClient{v}
	store := blobs{BlobNS + "/sgc_1": good}
	o, state, _ := Offer(&s, &model.Device{OS: "windows", ClientVersion: "10", UpdateKeys: KeyID(&k[1].PublicKey)})
	if state != Ready || o.OS != "windows" || o.Version != 11 {
		t.Fatalf("%+v %s", o, state)
	}
	lf, err := Load(&s, store, o)
	if err != nil || lf.Windows == nil || !strings.Contains(lf.Windows.Manifest, "version=11\n") {
		t.Fatal(err)
	}
	if _, err := Load(&s, store, &v); err != nil { // the macOS and Linux part of the same file
		t.Fatal(err)
	}
	// A stored file whose Windows part is not the one that was uploaded.
	if _, err := Load(&s, blobs{BlobNS + "/sgc_1": signedWin(t, 17, 12, "release", k[1])}, o); err == nil {
		t.Error("loaded another Windows client")
	}
	// A file without a Windows part cannot be loaded as one.
	if _, err := Load(&s, blobs{BlobNS + "/sgc_1": signed(t, 17, "release", k[1])}, o); err == nil {
		t.Error("loaded a Windows client from a file without one")
	}
}
