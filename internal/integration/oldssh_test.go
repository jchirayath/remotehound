//go:build oldssh

package integration

// A real pre-6.5 OpenSSH client — no ed25519 and (by its ssh_config) no ECDH
// or aes-gcm, like OS X 10.9/10.10's 6.2 — runs the older-Mac command and the
// install command against this server.
// Built only with `-tags oldssh` (ci.yml job "oldssh"), after
// `docker build -t rh-oldssh:6.0 client/test/oldssh`. The command runs as
// the person would paste it, in a throwaway container: that text is what is
// under test.
//
// @kind:integration
// @feature:enroll

import (
	"context"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// oldSSHHost is how the container reaches this test server: the runner's
// loopback with host networking on Linux, Docker Desktop's name elsewhere.
func oldSSHHost() (string, []string) {
	if runtime.GOOS == "linux" {
		return "127.0.0.1", []string{"--network", "host"}
	}
	return "host.docker.internal", nil
}

// mountDir is a temp dir for the container's ~/.remotehound. The container
// runs as root, so on Linux (no Docker Desktop ownership mapping) what it
// writes there is root-owned and the test could not delete it: hand it back
// to this user before t.TempDir's own cleanup (cleanups run last-in first-out).
func mountDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	t.Cleanup(func() {
		owner := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
		_ = exec.Command("docker", "run", "--rm", "-v", d+":/m", "rh-oldssh:6.0", "chown", "-R", owner, "/m").Run()
	})
	return d
}

func inOldSSH(t *testing.T, netArgs []string, mount, cmd string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := append([]string{"run", "--rm", "-v", mount + ":/root/.remotehound"}, netArgs...)
	args = append(args, "rh-oldssh:6.0", "sh", "-c", cmd)
	out, _ := exec.CommandContext(ctx, "docker", args...).CombinedOutput() // nosemgrep: std.go.shell-exec -- the typed command exactly as a person pastes it, run in a throwaway container: that text is what is tested
	return string(out)
}

func TestOlderMacCommandsWithOpenSSH60(t *testing.T) {
	h := start(t)
	host, netArgs := oldSSHHost()
	var st struct {
		Data struct {
			ETag string `json:"etag"`
		}
	}
	h.do("GET", "/api/v1/settings", nil, 200, &st)
	h.do("PATCH", "/api/v1/settings", map[string]any{"ssh_public_host": host,
		"ssh_public_port": h.app.Tunnel.Addr().(*net.TCPAddr).Port}, 200, nil, "If-Match", st.Data.ETag)
	var r struct {
		Data struct {
			ID  string            `json:"id"`
			SSH map[string]string `json:"ssh"`
		}
	}
	h.do("POST", "/api/v1/enrollments", map[string]any{"name": "old-ssh", "expected_os": "macos"}, 201, &r)
	if v := inOldSSH(t, netArgs, mountDir(t), "ssh -V"); !strings.Contains(v, "OpenSSH_6.") {
		t.Fatalf("not an OpenSSH 6 client: %s", v)
	}
	mount := mountDir(t)
	// The typed window stays open: end it once the server has answered.
	out := inOldSSH(t, netArgs, mount, strings.Replace(r.Data.SSH["mac_legacy"], "caffeinate -is ssh", "timeout 8 ssh", 1))
	if !strings.Contains(out, "connected as") || strings.Contains(out, "Permanently added") {
		t.Fatalf("older-Mac command with OpenSSH 6.0:\n%s", out)
	}
	if d := deviceOf(t, h, getCode(t, h, r.Data.ID).Device); !strings.HasPrefix(d.PublicKey, "ssh-rsa ") {
		t.Fatalf("device key: %s", d.PublicKey)
	}
	var install string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "+install@") {
			install = strings.TrimSpace(l)
		}
	}
	// The install command, through the real script in test mode (no service
	// manager in a container): it fetches the script, makes its own key —
	// RSA, as this ssh-keygen has no ed25519 — and binds it over SSH. Its
	// folder has a space in it, as "/Library/Application Support" does: ssh
	// splits an unquoted UserKnownHostsFile value there.
	devID := getCode(t, h, r.Data.ID).Device
	typedFpr := deviceOf(t, h, devID).KeyFingerprint
	got := inOldSSH(t, netArgs, mount, strings.Replace(install, "| sudo sh",
		"| env RH_TEST_MODE=1 RH_TEST_DIR='/tmp/rh support' RH_TEST_ADOPT_HOME=/root sh", 1))
	// (This image has neither curl nor wget: adopt mode must not need them.)
	if !strings.Contains(got, "New rsa key") || !strings.Contains(got, "The server now knows only this new key") {
		t.Fatalf("install with OpenSSH 6.0:\n%s", got)
	}
	if d := deviceOf(t, h, devID); d.InstallRekeyedAt == nil || d.KeyFingerprint == typedFpr || !strings.HasPrefix(d.PublicKey, "ssh-rsa ") {
		t.Fatalf("after the install: %+v", d)
	}
	// Why the older-Mac command exists: the regular one cannot work here.
	h.do("POST", "/api/v1/enrollments", map[string]any{"name": "old-ssh-modern", "expected_os": "macos"}, 201, &r)
	if out := inOldSSH(t, netArgs, mountDir(t), r.Data.SSH["unix"]); !strings.Contains(out, "unknown key type ed25519") {
		t.Fatalf("regular command on OpenSSH 6.0 did not fail as expected:\n%s", out)
	}
}
