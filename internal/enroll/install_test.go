package enroll

// @feature:enroll

import (
	"strings"
	"testing"
)

func TestInstallCommand(t *testing.T) {
	ec := installCommand("rh.example.com", 2222, "dev_abc123", "ecdsa-sha2-nistp256")
	for _, want := range []string{
		"ssh -i ~/.remotehound/rh.example.com-2222/id_ecdsa -o IdentitiesOnly=yes -o HostKeyAlgorithms=ecdsa-sha2-nistp256 ",
		"-p 2222 dev_abc123+install@rh.example.com install v1 | sudo sh",
	} {
		if !strings.Contains(ec, want) {
			t.Errorf("ecdsa install command lacks %q: %s", want, ec)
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
		KnownHosts: khLegacy, Forwards: []int{22, 5900}, KeyFile: "id_ecdsa"}
	s, ok := renderInstallScript(in)
	if !ok {
		t.Fatal("valid input refused")
	}
	for _, want := range []string{
		"RH_ADOPT_ID='dev_abc123'", "RH_ADOPT_HOST='rh.example.com'", "RH_ADOPT_PORT='2222'",
		"RH_ADOPT_KH='" + khLegacy + "'", "RH_ADOPT_FWD='22:localhost:22 5900:localhost:5900'", "RH_ADOPT_KEY='id_ecdsa'",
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
