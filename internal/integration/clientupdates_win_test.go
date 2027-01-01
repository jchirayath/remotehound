// Signed client updates for Windows (ADR-0024): one file holds both clients; a
// Windows device at catalog is offered only the signed Windows client, compared
// with its own version, and a Mac or Linux device only the first one. The
// device's own check is in client/test/updates_ps1.ps1.
//
// @kind:integration
// @feature:settings @feature:tasks
package integration

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/jchirayath/remotehound/internal/clientsign"
	"github.com/jchirayath/remotehound/internal/clientupdate"
)

func signedBoth(t *testing.T, version, win int, by *rsa.PrivateKey) (json.RawMessage, *clientsign.File) {
	t.Helper()
	f, err := clientsign.Sign(fmt.Sprintf("#!/bin/sh\nRH_CLIENT_VERSION=%d\necho update\n", version), "release", []*rsa.PublicKey{&by.PublicKey}, by)
	if err != nil {
		t.Fatal(err)
	}
	if err := clientsign.SignWindows(f, fmt.Sprintf("    $ClientVersion = '%d'\nWrite-Host update\n", win), by); err != nil {
		t.Fatal(err)
	}
	b, _ := f.Encode()
	return b, f
}

type signedPayload struct {
	Task         string
	ScriptSHA256 string `json:"script_sha256"`
	ScriptB64    []byte `json:"script_b64"`
	ManifestB64  []byte `json:"manifest_b64"`
	RSA          []byte `json:"signature_rsa_b64"`
	SSH          []byte `json:"signature_ssh_b64"`
}

func TestSignedClientUpdateByOS(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	key, line := signKey(t)
	id := clientupdate.KeyID(&key.PublicKey)
	putKeys(t, h, 200, line)
	patchSettings(t, h, map[string]any{"client_updates_offer": true, "client_updates_signer": "own"}, 200)

	b17, f17 := signedBoth(t, 17, 11, key)
	h.do("POST", "/api/v1/client-updates/versions", b17, 201, nil)
	lin := enrollTaskDevice(t, h, grp, "ada-linux", "agent v2 os=linux ver=16 tasks=catalog updates="+id)
	win := enrollTaskDevice(t, h, grp, "ada-windows", "agent v2 os=windows ver=10 tasks=catalog updates="+id)
	// A Windows device that says custom is held at catalog by the server: it too gets only the signed client.
	winc := enrollTaskDevice(t, h, grp, "bob-windows", "agent v2 os=windows ver=10 tasks=custom updates="+id)
	old := enrollTaskDevice(t, h, grp, "old-windows", "agent v2 os=windows ver=9 tasks=catalog")

	want := map[string]struct {
		state string
		offer int
	}{lin.id: {"ready", 17}, win.id: {"ready", 11}, winc.id: {"ready", 11}, old.id: {"old_client", 0}}
	var card struct {
		Data struct {
			MinWindows int `json:"min_client_windows"`
			Versions   []struct {
				ID      string
				Version int
				Windows *struct{ Version int }
			}
			Devices []struct {
				ID           string
				OS           string
				State        string
				Reason       string
				OfferVersion int `json:"offer_version"`
			}
		}
	}
	h.do("GET", "/api/v1/client-updates", nil, 200, &card)
	if card.Data.MinWindows != clientupdate.MinWindowsClient {
		t.Errorf("min_client_windows %d", card.Data.MinWindows)
	}
	shown := false
	for _, v := range card.Data.Versions {
		shown = shown || v.Version == 17 && v.Windows != nil && v.Windows.Version == 11
	}
	if !shown {
		t.Errorf("the version list does not show the Windows client: %+v", card.Data.Versions)
	}
	if len(card.Data.Devices) != len(want) {
		t.Fatalf("devices on the card: %+v", card.Data.Devices)
	}
	for _, d := range card.Data.Devices {
		if w := want[d.ID]; d.State != w.state || d.OfferVersion != w.offer {
			t.Errorf("%s (%s): %s v%d %q, want %s v%d", d.ID, d.OS, d.State, d.OfferVersion, d.Reason, w.state, w.offer)
		}
	}

	fetch := func(d *taskDevice) signedPayload {
		t.Helper()
		h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "client.update", "params": map[string]string{}, "target": map[string]any{"device_ids": []string{d.id}}}, 201, nil)
		out, stderr, err := d.taskCmd(h, "task-fetch v1 "+d.nextTask(t), "")
		if err != nil {
			t.Fatalf("fetch: %v %s", err, stderr)
		}
		var p signedPayload
		if err := json.Unmarshal([]byte(out), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Linux: the first manifest, both signatures and bootstrap.sh, exactly as before.
	if p := fetch(lin); p.Task != "client.signed" || string(p.ManifestB64) != f17.Manifest || !bytes.Equal(p.RSA, f17.SignatureRSA) ||
		string(p.SSH) != f17.SignatureSSH || !bytes.Equal(p.ScriptB64, f17.Script) || p.ScriptSHA256 != "" {
		t.Fatalf("linux payload: %s %.80q", p.Task, p.ManifestB64)
	}
	// Windows: its own manifest, its RSA signature and bootstrap.ps1, nothing of the other one.
	for _, d := range []*taskDevice{win, winc} {
		p := fetch(d)
		if p.Task != "client.signed" || string(p.ManifestB64) != f17.Windows.Manifest || !bytes.Equal(p.RSA, f17.Windows.SignatureRSA) ||
			len(p.SSH) != 0 || !bytes.Equal(p.ScriptB64, f17.Windows.Script) || p.ScriptSHA256 != "" {
			t.Fatalf("windows payload: %s %.80q", p.Task, p.ManifestB64)
		}
	}
	var aud struct {
		Data []struct {
			Attrs map[string]any `json:"attrs"`
		}
	}
	h.do("GET", "/api/v1/audit?page_size=200&event=task.run_fetch", nil, 200, &aud)
	sum := sha256.Sum256([]byte(f17.Windows.Manifest))
	n := 0
	for _, e := range aud.Data {
		if e.Attrs["device_id"] == win.id && e.Attrs["client_version"] == float64(11) && e.Attrs["manifest"] == "SHA256:"+base64.RawStdEncoding.EncodeToString(sum[:]) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("the Windows fetch does not name the Windows version: %+v", aud.Data)
	}

	// A newer file without a Windows client: Linux is offered it, Windows is not, and
	// a Windows device that has the Windows client of the older file is current.
	b18, _ := signedClient(t, 18, "release", key)
	h.do("POST", "/api/v1/client-updates/versions", b18, 201, nil)
	win11 := enrollTaskDevice(t, h, grp, "cy-windows", "agent v2 os=windows ver=11 tasks=catalog updates="+id)
	lin17 := enrollTaskDevice(t, h, grp, "cy-linux", "agent v2 os=linux ver=17 tasks=catalog updates="+id)
	h.do("GET", "/api/v1/client-updates", nil, 200, &card)
	for _, d := range card.Data.Devices {
		switch d.ID {
		case win11.id:
			if d.State != "current" || d.OfferVersion != 0 || !strings.Contains(d.Reason, "Windows") {
				t.Errorf("windows v11: %+v", d)
			}
		case lin17.id:
			if d.State != "ready" || d.OfferVersion != 18 {
				t.Errorf("linux v17: %+v", d)
			}
		case old.id:
			if d.State != "old_client" || !strings.Contains(d.Reason, "Windows client v10") {
				t.Errorf("windows v9: %+v", d)
			}
		}
	}
	var pv struct {
		Data struct {
			Eligible []struct {
				DeviceID string `json:"device_id"`
			}
		}
	}
	h.do("POST", "/api/v1/tasks/preview", map[string]any{"task": "client.update", "target": map[string]any{"device_ids": []string{win11.id, old.id, lin17.id}}}, 200, &pv)
	if len(pv.Data.Eligible) != 1 || pv.Data.Eligible[0].DeviceID != lin17.id {
		t.Fatalf("eligible: %+v", pv.Data.Eligible)
	}
	if p := fetch(win); string(p.ManifestB64) != f17.Windows.Manifest { // v10 still gets the Windows v11 of the older file
		t.Fatalf("windows v10 after the upload: %.80q", p.ManifestB64)
	}
}

// The two clients are released on their own: a file whose Mac/Linux part is
// one already here, kept byte for byte by client-sign, is taken for its new
// Windows part (and the other way round); the same number with other bytes is
// still refused for either part, and so is a file with nothing new. A Windows
// device is offered the highest Windows version, whatever the Mac/Linux
// numbers of the files it is in.
func TestSignedClientPartsReleasedOnTheirOwn(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	key, line := signKey(t)
	id := clientupdate.KeyID(&key.PublicKey)
	putKeys(t, h, 200, line)
	patchSettings(t, h, map[string]any{"client_updates_offer": true, "client_updates_signer": "own"}, 200)
	withWindows := func(f *clientsign.File, win int) json.RawMessage {
		t.Helper()
		if err := clientsign.SignWindows(f, fmt.Sprintf("    $ClientVersion = '%d'\nWrite-Host update %d\n", win, win), key); err != nil {
			t.Fatal(err)
		}
		b, _ := f.Encode()
		return b
	}
	b17, f17 := signedBoth(t, 17, 11, key)
	h.do("POST", "/api/v1/client-updates/versions", b17, 201, nil)
	b18, f18 := signedClient(t, 18, "release", key)
	h.do("POST", "/api/v1/client-updates/versions", b18, 201, nil)
	h.do("POST", "/api/v1/client-updates/versions", b18, 409, nil)                  // nothing new
	h.do("POST", "/api/v1/client-updates/versions", withWindows(f18, 12), 201, nil) // Windows 12 next to the same Mac/Linux 18
	other, _ := signedClient(t, 18, "urgent", key)
	h.do("POST", "/api/v1/client-updates/versions", withWindows(mustParse(t, other), 14), 409, nil) // 18 again, other bytes
	f17b := mustParse(t, b17)
	f17b.Windows = nil
	h.do("POST", "/api/v1/client-updates/versions", withWindows(f17b, 11), 409, nil) // Windows 11 again, other bytes
	h.do("POST", "/api/v1/client-updates/versions", withWindows(f17b, 13), 201, nil) // a higher Windows client in a file with the lower Mac/Linux one
	_ = f17

	win := enrollTaskDevice(t, h, grp, "ada-windows", "agent v2 os=windows ver=11 tasks=catalog updates="+id)
	lin := enrollTaskDevice(t, h, grp, "ada-linux", "agent v2 os=linux ver=17 tasks=catalog updates="+id)
	var card struct {
		Data struct {
			Devices []struct {
				ID           string
				State        string
				OfferVersion int `json:"offer_version"`
			}
		}
	}
	h.do("GET", "/api/v1/client-updates", nil, 200, &card)
	got := map[string]int{}
	for _, d := range card.Data.Devices {
		got[d.ID] = d.OfferVersion
	}
	if got[win.id] != 13 || got[lin.id] != 18 {
		t.Fatalf("offers: windows %d (want 13), linux %d (want 18)", got[win.id], got[lin.id])
	}
}

func mustParse(t *testing.T, b []byte) *clientsign.File {
	t.Helper()
	f, err := clientsign.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return f
}
