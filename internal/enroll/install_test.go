package enroll

// @feature:enroll

import (
	"strings"
	"testing"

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
	s := fillScript("A='__RH_KNOCK_ID__' B='__RH_KNOCK_SECRET__' C='__RH_KNOCK_BASE__' D='__RH_KNOCK_RANGE__' E='__RH_KNOCK_HOST__'", "https://x", "k7q2mx", scriptDiag{})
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
