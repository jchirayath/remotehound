package integration

// The typed commands, run by the real OpenSSH client. No shell is involved
// (ci/guards.sh, SEC-2): the test takes the exact command text the server
// built, does its setup steps itself (pin file, key via ssh-keygen) and runs
// `ssh` with the command's own arguments, so a change that breaks the text for
// real clients fails here — e.g. a host key option a client rejects, or a pin
// that does not match what is served. Needs ssh and ssh-keygen on PATH (every
// CI runner and Mac has them).
//
// @kind:integration
// @feature:enroll

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// shellFacts are the $(…) values a person's shell would expand.
var shellFacts = strings.NewReplacer(
	`host="$(hostname)"`, "host=realssh-test",
	"os=$(uname -s)", "os=Darwin",
	"model=$(sysctl -n hw.model)", "model=MacBookPro11,1",
	"user=$(stat -f%Su /dev/console)", "user=ada",
	"osver=$(sw_vers -productVersion)", "osver=10.9.5",
)

// appleOpenSSH62 limits a modern ssh to what OS X 10.9–10.10's OpenSSH 6.2
// offers: Apple builds it without ECC (no ECDH, curve25519, ECDSA or
// ed25519), it predates rsa-sha2-* (RSA signs as ssh-rsa, SHA-1), and its
// aes-gcm is broken. The command's own HostKeyAlgorithms (ssh-rsa) stays.
var appleOpenSSH62 = []string{
	"-o", "KexAlgorithms=diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
	"-o", "Ciphers=aes128-ctr,aes192-ctr,aes256-ctr,aes128-cbc",
	"-o", "MACs=hmac-sha2-256,hmac-sha2-256-etm@openssh.com,hmac-sha1",
	"-o", "PubkeyAcceptedAlgorithms=ssh-rsa",
}

var (
	keygenRe = regexp.MustCompile(`ssh-keygen -q -t (ed25519|rsa -b 3072 -m PEM) -N '' -C remotehound -f (\S+)`)
	pinRe    = regexp.MustCompile(`echo '([^']+)' > (\S+)`)
)

// runTyped performs cmd (a unix typed command) against the test server with
// the real ssh, its ~ being home, and returns what the server wrote. extra
// are ssh options put first (e.g. an older client's algorithm set).
func runTyped(t *testing.T, home, cmd string, extra ...string) string {
	t.Helper()
	cmd = strings.ReplaceAll(cmd, "~/.remotehound", filepath.Join(home, ".remotehound"))
	m := pinRe.FindStringSubmatch(cmd)
	if m == nil {
		t.Fatalf("no pin step in %q", cmd)
	}
	if err := os.MkdirAll(filepath.Dir(m[2]), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m[2], []byte(m[1]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if k := keygenRe.FindStringSubmatch(cmd); k != nil {
		args := append([]string{"-q", "-t"}, strings.Fields(k[1])...)
		args = append(args, "-N", "", "-C", "remotehound", "-f", k[2])
		if out, err := exec.Command("ssh-keygen", args...).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v %s", err, out)
		}
	}
	// The ssh step is the last && segment; caffeinate is macOS-only and not under test.
	segs := strings.Split(cmd, " && ")
	sshPart := strings.TrimPrefix(segs[len(segs)-1], "caffeinate -is ")
	fields := strings.Fields(shellFacts.Replace(sshPart))
	if len(fields) == 0 || fields[0] != "ssh" {
		t.Fatalf("not an ssh step: %q", sshPart)
	}
	args := append(append([]string{"-F", "/dev/null", "-o", "BatchMode=yes"}, extra...), fields[1:]...)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "ssh", args...)
	c.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
	stdout, _ := c.StdoutPipe()
	var stderr strings.Builder
	c.Stderr = &stderr
	if err := c.Start(); err != nil {
		t.Fatalf("ssh: %v", err)
	}
	defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
	var b strings.Builder
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		b.WriteString(sc.Text() + "\n")
		if strings.Contains(sc.Text(), "Keep this window open") || strings.Contains(sc.Text(), "could not") {
			break
		}
	}
	if !strings.Contains(b.String(), "connected as") {
		t.Logf("ssh stderr: %s", stderr.String())
	}
	return b.String()
}

func TestTypedCommandsWithRealOpenSSH(t *testing.T) {
	for _, tool := range []string{"ssh", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is needed on PATH for this test: %v", tool, err)
		}
	}
	h := start(t)
	sshReady(t, h)
	for _, tc := range []struct {
		name, os, field string
		extra           []string
	}{
		{"unix command (ed25519 pin, server offers both host keys)", "", "unix", nil},
		{"older-Mac command (RSA pin and key)", "macos", "mac_legacy", nil},
		{"older-Mac command, Apple's OpenSSH 6.2 algorithms only", "macos", "mac_legacy", appleOpenSSH62},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var r struct {
				Data struct {
					ID  string            `json:"id"`
					SSH map[string]string `json:"ssh"`
				}
			}
			h.do("POST", "/api/v1/enrollments", map[string]any{"name": "real-" + tc.field, "expected_os": tc.os}, 201, &r)
			out := runTyped(t, t.TempDir(), r.Data.SSH[tc.field], tc.extra...)
			if !strings.Contains(out, "connected as") {
				t.Fatalf("not connected:\n%s", out)
			}
			if tc.field == "mac_legacy" {
				d := deviceOf(t, h, getCode(t, h, r.Data.ID).Device)
				if !strings.HasPrefix(d.PublicKey, "ssh-rsa ") || d.Model != "MacBookPro11,1" || d.OSVersion != "10.9.5" {
					t.Fatalf("device %+v", d)
				}
			}
		})
	}
}

// The device page's install command, run by the real ssh with the key and
// pin the typed command made: it gets the install script over SSH.
func TestInstallCommandWithRealOpenSSH(t *testing.T) {
	h := start(t)
	sshReady(t, h)
	var r struct {
		Data struct {
			ID  string            `json:"id"`
			SSH map[string]string `json:"ssh"`
		}
	}
	h.do("POST", "/api/v1/enrollments", map[string]any{"name": "real-install", "expected_os": "macos"}, 201, &r)
	home := t.TempDir()
	if out := runTyped(t, home, r.Data.SSH["mac_legacy"], appleOpenSSH62...); !strings.Contains(out, "connected as") {
		t.Fatalf("typed enrollment: %s", out)
	}
	devID := getCode(t, h, r.Data.ID).Device
	var view struct {
		Data struct {
			InstallCommand string `json:"install_command"`
		}
	}
	h.do("GET", "/api/v1/devices/"+devID, nil, 200, &view)
	cmd, _, ok := strings.Cut(view.Data.InstallCommand, " | sudo sh")
	if !ok {
		t.Fatalf("install command: %q", view.Data.InstallCommand)
	}
	fields := strings.Fields(strings.ReplaceAll(cmd, "~/.remotehound", filepath.Join(home, ".remotehound")))
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	args := append(append([]string{"-F", "/dev/null", "-o", "BatchMode=yes"}, appleOpenSSH62...), fields[1:]...)
	c := exec.CommandContext(ctx, "ssh", args...)
	c.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
	out, err := c.Output()
	if err != nil || !strings.HasPrefix(string(out), "#!/bin/sh") || !strings.Contains(string(out), "RH_ADOPT_ID='"+devID+"'") {
		t.Fatalf("install fetch: %v, %.200q", err, out)
	}
}
