package enroll

// @feature:enroll

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jchirayath/remotehound/client"
	"github.com/jchirayath/remotehound/internal/firewall"
)

func TestInstallCommand(t *testing.T) {
	ec := installCommand("rh.example.com", 2222, "dev_abc123", "ssh-rsa")
	for _, want := range []string{
		"ssh -i ~/.remotehound/rh.example.com-2222/id_rsa -o IdentitiesOnly=yes -o HostKeyAlgorithms=ssh-rsa ",
		"-p 2222 dev_abc123+install@rh.example.com install v1 | sudo sh",
	} {
		if !strings.Contains(ec, want) {
			t.Errorf("rsa install command lacks %q: %s", want, ec)
		}
	}
	if ed := installCommand("rh.example.com", 2222, "dev_abc123", "ssh-ed25519"); !strings.Contains(ed, "/id_ed25519 ") || !strings.Contains(ed, "HostKeyAlgorithms=ssh-ed25519 ") {
		t.Errorf("ed25519 install command: %s", ed)
	}
	if bad := installCommand("rh.example.com;id", 2222, "dev_abc123", "ssh-ed25519"); bad != "" {
		t.Errorf("built from a bad host: %s", bad)
	}
	if bad := installCommand("rh.example.com", 2222, "dev_ABC;x", "ssh-ed25519"); bad != "" {
		t.Errorf("built from a bad device id: %s", bad)
	}
}

// The install script is bootstrap.sh in adopt mode: every __RH_ADOPT_*__ value
// filled from allow-listed input, the code placeholder left as is.
func TestRenderInstallScript(t *testing.T) {
	in := adoptValues{BaseURL: "https://rh.example.com", DeviceID: "dev_abc123", Host: "rh.example.com", Port: 2222,
		KnownHosts: khLegacy, Forwards: []int{22, 5900}, KeyFile: "id_rsa"}
	s, ok := renderInstallScript(in)
	if !ok {
		t.Fatal("valid input refused")
	}
	for _, want := range []string{
		"RH_ADOPT_ID='dev_abc123'", "RH_ADOPT_HOST='rh.example.com'", "RH_ADOPT_PORT='2222'",
		"RH_ADOPT_KH='" + khLegacy + "'", "RH_ADOPT_FWD='22:localhost:22 5900:localhost:5900'", "RH_ADOPT_KEY='id_rsa'",
		"RH_BASE_URL='https://rh.example.com'", "RH_CODE='__RH_CODE__'",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("install script lacks %q", want)
		}
	}
	if strings.Contains(s, "__RH_ADOPT_") {
		t.Error("an adopt placeholder was left in the install script")
	}
	for name, bad := range map[string]adoptValues{
		"device id": func() adoptValues { v := in; v.DeviceID = "dev_x';id;'"; return v }(),
		"host":      func() adoptValues { v := in; v.Host = "rh.example.com$(id)"; return v }(),
		"port":      func() adoptValues { v := in; v.Port = 0; return v }(),
		"pin":       func() adoptValues { v := in; v.KnownHosts = khLegacy + "'"; return v }(),
		"key file":  func() adoptValues { v := in; v.KeyFile = "../id_rsa"; return v }(),
		"forward":   func() adoptValues { v := in; v.Forwards = []int{70000}; return v }(),
		"base url":  func() adoptValues { v := in; v.BaseURL = "https://x/'; id; '"; return v }(),
	} {
		if _, ok := renderInstallScript(bad); ok {
			t.Errorf("%s: rendered from a bad value", name)
		}
	}
}

// Auto-knock: the install script carries the device's knock credential, every
// value allow-listed; without one the knock values are empty (no knocking).
func TestRenderInstallScriptKnock(t *testing.T) {
	in := adoptValues{BaseURL: "https://rh.example.com", DeviceID: "dev_abc123", Host: "rh.example.com", Port: 2222,
		KnownHosts: khLegacy, Forwards: []int{22, 5900}, KeyFile: "id_rsa"}
	s, ok := renderInstallScript(in)
	if !ok || !strings.Contains(s, "RH_KNOCK_ID=''") || !strings.Contains(s, "RH_KNOCK_SECRET=''") || strings.Contains(s, "__RH_KNOCK_") {
		t.Fatal("without a credential the knock values must be empty")
	}
	k := firewall.DeviceKnock{ID: "kn_abcdefgh12", Secret: strings.Repeat("0f", 32), Base: 40000, Range: 1024, Host: "rh.example.com"}
	in.Knock = &k
	if s, ok = renderInstallScript(in); !ok {
		t.Fatal("valid credential refused")
	}
	for _, want := range []string{"RH_KNOCK_ID='kn_abcdefgh12'", "RH_KNOCK_SECRET='" + k.Secret + "'", "RH_KNOCK_BASE='40000'",
		"RH_KNOCK_RANGE='1024'", "RH_KNOCK_HOST='rh.example.com'"} {
		if !strings.Contains(s, want) {
			t.Errorf("install script lacks %q", want)
		}
	}
	for name, mut := range map[string]func(*firewall.DeviceKnock){
		"id":          func(k *firewall.DeviceKnock) { k.ID = "kn_x';id;'" },
		"secret":      func(k *firewall.DeviceKnock) { k.Secret = "';id;'" + strings.Repeat("0", 58) },
		"range":       func(k *firewall.DeviceKnock) { k.Range = 1 },
		"other host":  func(k *firewall.DeviceKnock) { k.Host = "evil.example.com" },
		"host quotes": func(k *firewall.DeviceKnock) { k.Host = "rh.example.com'" },
	} {
		bad := k
		mut(&bad)
		v := in
		v.Knock = &bad
		if _, ok := renderInstallScript(v); ok {
			t.Errorf("%s: rendered from a bad knock value", name)
		}
	}
}

// The downloaded script never carries a credential (it comes in the redeem answer).
func TestFillScriptEmptiesKnockPlaceholders(t *testing.T) {
	s := fillScript("A='__RH_KNOCK_ID__' B='__RH_KNOCK_SECRET__' C='__RH_KNOCK_BASE__' D='__RH_KNOCK_RANGE__' E='__RH_KNOCK_HOST__'", "https://x", "k7q2mx", "", scriptDiag{})
	if s != "A='' B='' C='' D='' E=''" {
		t.Fatalf("filled: %q", s)
	}
}

func TestKnockCapable(t *testing.T) {
	for v, want := range map[string]bool{"2": true, "3": true, "10": true, "1": false, "": false, "2a": false, "-2": false, " 2": false} {
		if knockCapable(v) != want {
			t.Errorf("knockCapable(%q) = %v", v, !want)
		}
	}
}

// The update a device gets is bootstrap.sh compressed behind the unpacking script; a real sh must run the exact bytes.
func TestPackUpdate(t *testing.T) {
	out, err := packUpdate(client.BootstrapSH)
	if err != nil {
		t.Fatal(err)
	}
	// An early warning, not the limit: devices refuse a client.update over maxUpdateScript, so
	// growth past 90% of it needs a plan before it becomes a wall.
	// Raised from 50% to 60% for client v10 (security.posture), owner's decision 2026-12-07, and for
	// client v18 (security.scan) to 80%, 85% (owner's decisions 2027-01-01) and then 90% (2027-01-02).
	if len(out) > maxUpdateScript*90/100 {
		t.Errorf("the packed update is %d bytes: more than 90%% of what devices take (%d)", len(out), maxUpdateScript)
	}
	head, data, ok := strings.Cut(string(out), "\n#DATA\n")
	if !ok || head+"\n#DATA\n" != client.UpdateUnpackSH {
		t.Fatal("the packed update does not start with update-unpack.sh")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(data, "\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(z); err != nil || string(got) != client.BootstrapSH {
		t.Fatalf("unpacks to %d bytes, want %d (%v)", len(got), len(client.BootstrapSH), err)
	}

	run := func(b []byte) (string, error) {
		f := filepath.Join(t.TempDir(), "a folder", "script.sh")
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
		o, err := exec.Command("/bin/sh", f).CombinedOutput()
		if left, _ := filepath.Glob(f + ".*"); len(left) > 0 {
			t.Errorf("left behind: %v", left)
		}
		return string(o), err
	}
	small, err := packUpdate("echo ran; exit 7\n")
	if err != nil {
		t.Fatal(err)
	}
	var ee *exec.ExitError
	if o, err := run(small); o != "ran\n" || !errors.As(err, &ee) || ee.ExitCode() != 7 {
		t.Errorf("output %q, error %v: want the script's own output and exit code 7", o, err)
	}
	for name, b := range map[string][]byte{
		"cut short": out[:len(out)-2000],
		"no data":   []byte(client.UpdateUnpackSH),
		"no gzip trailer": append([]byte(client.UpdateUnpackSH),
			base64.StdEncoding.EncodeToString(raw[:len(raw)-8])+"\n"...), // all of the script, without its checksum and length
	} {
		if o, err := run(b); !errors.As(err, &ee) || ee.ExitCode() != 1 || !strings.Contains(o, "could not be unpacked; nothing changed") {
			t.Errorf("%s: output %q, error %v", name, o, err)
		}
	}
}

func TestPackUpdateTooLarge(t *testing.T) {
	b := make([]byte, maxUpdateScript)
	_, _ = rand.Read(b) // does not compress
	if _, err := packUpdate(string(b)); err == nil {
		t.Fatal("a script that devices would refuse was packed without an error")
	}
}
