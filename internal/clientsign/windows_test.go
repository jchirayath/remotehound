package clientsign

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jchirayath/remotehound/client"
)

// The Windows client is a second manifest in the same file (ADR-0024). The
// first manifest, its two signatures and its script stay exactly what Sign
// alone writes, so a device or a server that knows only v1 is not affected.
func TestSignWindows(t *testing.T) {
	key, spare, other := newKey(t, 3072), newKey(t, 3072), newKey(t, 3072)
	alone, err := Sign(client.BootstrapSH, "release", pubs(key, spare), key)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Sign(client.BootstrapSH, "release", pubs(key, spare), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignWindows(f, client.BootstrapPS1, key); err != nil {
		t.Fatal(err)
	}
	m, script, err := f.VerifyWindows(pubs(spare, key))
	if err != nil || script != client.BootstrapPS1 || m.Version != WindowsScriptVersion(client.BootstrapPS1) || m.Version < 10 ||
		m.Kind != "release" || len(m.Keys) != 2 || !m.Keys[0].Equal(&key.PublicKey) || !m.Keys[1].Equal(&spare.PublicKey) {
		t.Fatalf("%+v %v", m, err)
	}
	if !strings.HasPrefix(f.Windows.Manifest, "remotehound-client-update-windows v1\nversion=") {
		t.Errorf("Windows manifest %.60q", f.Windows.Manifest)
	}

	// The v1 part is byte for byte what a v1-only signer writes (RSA PKCS #1 v1.5 is deterministic).
	if f.Manifest != alone.Manifest || !bytes.Equal(f.SignatureRSA, alone.SignatureRSA) || f.SignatureSSH != alone.SignatureSSH || !bytes.Equal(f.Script, alone.Script) {
		t.Fatal("adding the Windows client changed the v1 part")
	}
	if v1, s1, err := f.Verify(pubs(key)); err != nil || s1 != client.BootstrapSH || v1.Version != ScriptVersion(client.BootstrapSH) {
		t.Fatalf("the v1 part no longer verifies: %v", err)
	}
	// A verifier that knows only v1: the same fields, read with the v1 struct, check as before.
	b, err := f.Encode()
	if err != nil {
		t.Fatal(err)
	}
	var v1only struct {
		Format       string `json:"format"`
		Manifest     string `json:"manifest"`
		SignatureRSA []byte `json:"signature_rsa"`
		SignatureSSH string `json:"signature_ssh"`
		Script       []byte `json:"script_gz"`
	}
	if err := json.Unmarshal(b, &v1only); err != nil {
		t.Fatal(err)
	}
	old := File{Format: v1only.Format, Manifest: v1only.Manifest, SignatureRSA: v1only.SignatureRSA, SignatureSSH: v1only.SignatureSSH, Script: v1only.Script}
	ob, _ := old.Encode()
	ab, _ := alone.Encode()
	if !bytes.Equal(ob, ab) {
		t.Fatal("the v1 fields of a two-manifest file are not the v1 file")
	}
	if _, _, err := old.Verify(pubs(key)); err != nil {
		t.Fatal(err)
	}

	// Round trip, and nothing unknown inside the Windows part.
	g, err := Parse(b)
	if err != nil || g.Windows == nil || g.Windows.Manifest != f.Windows.Manifest {
		t.Fatalf("parse: %v", err)
	}
	if _, err := Parse(bytes.Replace(b, []byte(`"windows": {`), []byte(`"windows": {"x": 1, `), 1)); err == nil {
		t.Error("an unknown field in the Windows part was accepted")
	}
	if _, _, err := alone.VerifyWindows(pubs(key)); err == nil {
		t.Error("a file without a Windows client verified as one")
	}

	// What a device refuses is refused here as well.
	good := *f.Windows
	for name, change := range map[string]func(w *Windows){
		"unknown key": func(w *Windows) {
			_ = SignWindows(f, client.BootstrapPS1, other) // signed by a key the device does not trust
			*w = *f.Windows
		},
		"bad signature":        func(w *Windows) { w.SignatureRSA = append([]byte{w.SignatureRSA[0] ^ 1}, w.SignatureRSA[1:]...) },
		"changed manifest":     func(w *Windows) { w.Manifest = strings.Replace(w.Manifest, "kind=release", "kind=urgent", 1) },
		"v1 head":              func(w *Windows) { w.Manifest = f.Manifest; w.SignatureRSA = f.SignatureRSA },
		"another script":       func(w *Windows) { w.Script = alone.Script },
		"no signature":         func(w *Windows) { w.SignatureRSA = nil },
		"signature of v1 part": func(w *Windows) { w.SignatureRSA = f.SignatureRSA },
	} {
		f.Windows = &Windows{Manifest: good.Manifest, SignatureRSA: good.SignatureRSA, Script: good.Script}
		change(f.Windows)
		if _, _, err := f.VerifyWindows(pubs(key, spare)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	f.Windows = &good
	if _, _, err := f.VerifyWindows(pubs(key)); err != nil {
		t.Fatal(err)
	}
}

func TestSignWindowsRefuses(t *testing.T) {
	key := newKey(t, 3072)
	f, err := Sign("#!/bin/sh\nRH_CLIENT_VERSION=8\n", "release", pubs(key), key)
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{
		"no version":       "Write-Host hi\n",
		"two versions":     "$ClientVersion = '10'\n$ClientVersion = '11'\n",
		"leading zero":     "    $ClientVersion = '010'\n",
		"not ASCII":        "    $ClientVersion = '10'\n# caf\u00e9\n",
		"a control byte":   "    $ClientVersion = '10'\n\x00\n",
		"a version string": "    $ClientVersion = 'ten'\n",
	} {
		if err := SignWindows(f, s, key); err == nil {
			t.Errorf("%s: signed", name)
		}
		if f.Windows != nil {
			t.Fatalf("%s: a Windows part was left", name)
		}
	}
	small := newKey(t, 2048)
	if err := SignWindows(f, "    $ClientVersion = '10'\n", small); err == nil {
		t.Error("signed with a small key")
	}
	if err := SignWindows(f, "    $ClientVersion = '10'\n", key); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsScriptVersion(t *testing.T) {
	if v := WindowsScriptVersion(client.BootstrapPS1); v != 10 {
		t.Errorf("client/bootstrap.ps1 is v%d, want 10 (ADR-0024)", v)
	}
	for s, want := range map[string]int{
		"    $ClientVersion = '12'    # 12: a note\n": 12,
		"$ClientVersion = '7'\n":                      7,
		"$ClientVersion = \"7\"\n":                    0,
		"$x = 1\n":                                    0,
	} {
		if got := WindowsScriptVersion(s); got != want {
			t.Errorf("%q: %d, want %d", s, got, want)
		}
	}
}

func TestParseWindowsManifestStrict(t *testing.T) {
	key := newKey(t, 3072)
	f, err := Sign("#!/bin/sh\nRH_CLIENT_VERSION=8\n", "build", pubs(key), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignWindows(f, "    $ClientVersion = '10'\n", key); err != nil {
		t.Fatal(err)
	}
	good := f.Windows.Manifest
	if _, err := f.ClaimedWindows(); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{
		"extra line":    good + "x=1\n",
		"CRLF":          strings.ReplaceAll(good, "\n", "\r\n"),
		"the v1 head":   strings.Replace(good, "-windows v1", " v1", 1),
		"later format":  strings.Replace(good, "-windows v1\n", "-windows v2\n", 1),
		"unknown kind":  strings.Replace(good, "kind=build", "kind=beta", 1),
		"no keys":       good[:strings.Index(good, "key=")],
		"leading space": " " + good,
	} {
		if _, err := parseWith(s, windowsHead, windowsRe); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
