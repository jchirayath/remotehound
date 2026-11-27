package enroll

// @feature:enroll

import (
	"regexp"
	"strings"
	"testing"

	"github.com/jchirayath/remotehound/internal/model"
)

const kh = "[rh.example.com]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE5Z6XZ4Y29FxwVcImb/o6NP1H9yqtvlEwxwnO0GQ2ec"

// khLegacy is the ECDSA P-256 pin the older-Mac command uses (OpenSSH < 6.5).
const khLegacy = "[rh.example.com]:2222 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBOY3sZmZ9n3xfmUVSRE/QbIqOl9/OgquhSaKq4IZEJm6jLq2HoGuOq9ziEuqD82CNgB6o9Mg2F33ecC3Y6E+3Tc="

// The commands are pasted into a shell: every value is allow-listed, and the
// builder fails closed rather than escaping.
func TestBuildSSHCommandsFailsClosed(t *testing.T) {
	for name, c := range map[string]struct {
		host, known, code string
		port              int
	}{
		"host with $":       {"rh.example.com$(id)", kh, "k7q2mx", 2222},
		"host with space":   {"rh example.com", kh, "k7q2mx", 2222},
		"empty host":        {"", kh, "k7q2mx", 2222},
		"port 0":            {"rh.example.com", kh, "k7q2mx", 0},
		"bad code":          {"rh.example.com", kh, "K7Q2M'", 2222},
		"quote in key line": {"rh.example.com", kh + "'", "k7q2mx", 2222},
		"rsa host key":      {"rh.example.com", "[rh.example.com]:2222 ssh-rsa AAAAB3", "k7q2mx", 2222},
		"key not base64":    {"rh.example.com", "[rh.example.com]:2222 ssh-ed25519 AAAA&calc", "k7q2mx", 2222},
	} {
		if _, ok := BuildSSHCommands(c.host, c.port, c.known, khLegacy, c.code, "", ""); ok {
			t.Errorf("%s: built a command", name)
		}
	}
}

func TestBuildSSHCommandsShape(t *testing.T) {
	att, ok := BuildSSHCommands("rh.example.com", 2222, kh, khLegacy, "k7q2mx", model.EnrollModeAttended, "")
	if !ok {
		t.Fatal("valid input refused")
	}
	// cmd: the key line is echoed inside parentheses, so a trailing digit is
	// never read as a redirection handle ("…c1>file").
	if !strings.Contains(att.Windows, "(echo "+kh+")>") || !strings.Contains(att.Windows, "-R 3389:localhost:3389") ||
		!strings.Contains(att.Windows, "host=%COMPUTERNAME%") || strings.Contains(att.Windows, "ssh-keygen") {
		t.Fatalf("windows attended: %s", att.Windows)
	}
	if !strings.Contains(att.Unix, "echo '"+kh+"'") || !strings.Contains(att.Unix, "os=$(uname -s)") ||
		!strings.Contains(att.Unix, " k7q2mx@rh.example.com hello v1") || strings.Contains(att.Unix, "-i ~") {
		t.Fatalf("unix attended: %s", att.Unix)
	}
	if !strings.HasPrefix(att.HostKeyFingerprint, "SHA256:") {
		t.Fatal(att.HostKeyFingerprint)
	}
	per, _ := BuildSSHCommands("rh.example.com", 2222, kh, khLegacy, "k7q2mx", model.EnrollModePersistent, "linux")
	// One folder per server, so a second RemoteHound server cannot overwrite this one's key or pin.
	if !strings.Contains(per.Unix, "ssh-keygen -q -t ed25519 -N ''") || !strings.Contains(per.Unix, "-i ~/.remotehound/rh.example.com-2222/id_ed25519 -o IdentitiesOnly=yes") ||
		!strings.Contains(per.Unix, "UserKnownHostsFile=~/.remotehound/rh.example.com-2222/known_hosts") ||
		!strings.Contains(per.Unix, "-R 22:localhost:22 -R 3389:localhost:3389 k7q2mx") || !strings.Contains(per.Unix, `host="$(hostname)"`) ||
		!strings.Contains(per.Windows, `ssh-keygen -q -t ed25519 -N "" -C remotehound -f "%USERPROFILE%\.remotehound\rh.example.com-2222\id_ed25519"`) {
		t.Fatalf("persistent: %s\n%s", per.Unix, per.Windows)
	}
	if r := reconnectCommand("rh.example.com", 2222, "dev_abc123", "windows", "ssh-ed25519", nil); !strings.Contains(r, "-i ~/.remotehound/rh.example.com-2222/id_ed25519") ||
		!strings.Contains(r, "-R 3389:localhost:3389 -R 22:localhost:22 dev_abc123@rh.example.com hello v1") {
		t.Fatalf("reconnect: %s", r)
	}
	if r := reconnectCommand("rh.example.com;id", 2222, "dev_abc123", "", "ssh-ed25519", nil); r != "" {
		t.Fatalf("reconnect built from a bad host: %s", r)
	}
}

// The older-Mac command (OS X 10.9–10.10, OpenSSH 6.2): ECDSA pin and key,
// host key algorithm forced to match the pin, caffeinate, and the Mac facts.
func TestOlderMacCommand(t *testing.T) {
	per, ok := BuildSSHCommands("rh.example.com", 2222, kh, khLegacy, "k7q2mx", model.EnrollModePersistent, "macos")
	if !ok {
		t.Fatal("valid input refused")
	}
	m := per.MacLegacy
	for _, want := range []string{
		"echo '" + khLegacy + "' > ~/.remotehound/rh.example.com-2222/known_hosts",
		"ssh-keygen -q -t ecdsa -b 256 -N '' -C remotehound -f ~/.remotehound/rh.example.com-2222/id_ecdsa",
		"caffeinate -is ssh -i ~/.remotehound/rh.example.com-2222/id_ecdsa -o IdentitiesOnly=yes",
		"-o HostKeyAlgorithms=ecdsa-sha2-nistp256",
		"-R 22:localhost:22 -R 5900:localhost:5900 k7q2mx@rh.example.com hello v1 os=macos",
		"model=$(sysctl -n hw.model) user=$(stat -f%Su /dev/console) osver=$(sw_vers -productVersion)",
	} {
		if !strings.Contains(m, want) {
			t.Errorf("older-Mac command lacks %q:\n%s", want, m)
		}
	}
	if !strings.HasPrefix(per.MacLegacyHostKeyFingerprint, "SHA256:") || per.MacLegacyHostKeyFingerprint == per.HostKeyFingerprint {
		t.Errorf("older-Mac fingerprint %q", per.MacLegacyHostKeyFingerprint)
	}
	// OpenSSH 6.2 prints MD5 fingerprints (aa:bb:…): the page shows that form too.
	if !regexp.MustCompile(`^([0-9a-f]{2}:){15}[0-9a-f]{2}$`).MatchString(per.MacLegacyHostKeyFingerprintMD5) {
		t.Errorf("older-Mac MD5 fingerprint %q", per.MacLegacyHostKeyFingerprintMD5)
	}
	if strings.Contains(m, "ed25519") {
		t.Errorf("older-Mac command mentions ed25519: %s", m)
	}
	att, _ := BuildSSHCommands("rh.example.com", 2222, kh, khLegacy, "k7q2mx", model.EnrollModeAttended, "")
	if att.MacLegacy == "" || strings.Contains(att.MacLegacy, "ssh-keygen") || strings.Contains(att.MacLegacy, "-i ~") {
		t.Errorf("attended older-Mac command: %s", att.MacLegacy)
	}
	// Not offered for a code made for another OS, nor without a valid ECDSA pin.
	if lin, _ := BuildSSHCommands("rh.example.com", 2222, kh, khLegacy, "k7q2mx", "", "linux"); lin.MacLegacy != "" {
		t.Errorf("older-Mac command offered for a Linux code")
	}
	for _, bad := range []string{"", kh, khLegacy + "'", "[rh.example.com]:2222 ecdsa-sha2-nistp384 AAAA"} {
		c, ok := BuildSSHCommands("rh.example.com", 2222, kh, bad, "k7q2mx", "", "")
		if !ok || c.MacLegacy != "" {
			t.Errorf("legacy pin %q: ok=%v mac_legacy=%q", bad, ok, c.MacLegacy)
		}
	}
	// A device enrolled with an ECDSA key reconnects with it, awake.
	r := reconnectCommand("rh.example.com", 2222, "dev_abc123", "macos", "ecdsa-sha2-nistp256", nil)
	if !strings.HasPrefix(r, "caffeinate -is ssh -i ~/.remotehound/rh.example.com-2222/id_ecdsa ") ||
		!strings.Contains(r, "-o HostKeyAlgorithms=ecdsa-sha2-nistp256") || !strings.Contains(r, "dev_abc123@rh.example.com hello v1") {
		t.Errorf("ecdsa reconnect: %s", r)
	}
}

// The server offers ed25519 and ECDSA host keys. OpenSSH prefers the pinned
// type only when no HostKeyAlgorithms is configured, so every command names
// the one type it pins (security review: "+ssh-rsa" in a user's ssh config).
func TestEveryCommandNamesItsPinnedHostKeyType(t *testing.T) {
	for _, mode := range []string{model.EnrollModeAttended, model.EnrollModePersistent} {
		c, _ := BuildSSHCommands("rh.example.com", 2222, kh, khLegacy, "k7q2mx", mode, "")
		for name, cmd := range map[string]string{"unix": c.Unix, "windows": c.Windows} {
			if !strings.Contains(cmd, "-o HostKeyAlgorithms=ssh-ed25519 ") || strings.Count(cmd, "HostKeyAlgorithms") != 1 {
				t.Errorf("%s %s: %s", mode, name, cmd)
			}
		}
		if strings.Count(c.MacLegacy, "-o HostKeyAlgorithms=ecdsa-sha2-nistp256 ") != 1 || strings.Count(c.MacLegacy, "HostKeyAlgorithms") != 1 {
			t.Errorf("%s older-Mac: %s", mode, c.MacLegacy)
		}
	}
	for keyType, want := range map[string]string{"ssh-ed25519": "HostKeyAlgorithms=ssh-ed25519 ", "ecdsa-sha2-nistp256": "HostKeyAlgorithms=ecdsa-sha2-nistp256 "} {
		if r := reconnectCommand("rh.example.com", 2222, "dev_abc123", "linux", keyType, nil); !strings.Contains(r, want) {
			t.Errorf("reconnect %s: %s", keyType, r)
		}
	}
}

func TestClientBannerIsCleaned(t *testing.T) {
	if got := clientBanner("SSH-2.0-OpenSSH_for_Windows_9.5"); got != "OpenSSH_for_Windows_9.5" {
		t.Fatal(got)
	}
	if got := clientBanner("SSH-2.0-x\x1b[31m<script>" + strings.Repeat("a", 100)); strings.ContainsAny(got, "\x1b<>[") || len(got) > 64 {
		t.Fatalf("%q", got)
	}
}
