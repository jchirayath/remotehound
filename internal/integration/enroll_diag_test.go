package integration

// The public IP in the bootstrap's diagnostics block: the server puts the
// address that fetched the script (and that redeemed the code) into the script
// and the redeem answer. X-Forwarded-For counts only from RH_TRUSTED_PROXIES,
// and only an IP literal can ever reach the script.
//
// @kind:integration
// @feature:enroll

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

var seenIPRe = regexp.MustCompile(`(?m)^RH_SEEN_IP='([^']*)'$`)
var psSeenIPRe = regexp.MustCompile(`(?m)^\s*\$SeenIp = '([^']*)'$`)

// scriptSeenIP fetches /e/{code} with the given X-Forwarded-For and returns
// the value in RH_SEEN_IP (sh) or $SeenIp (PowerShell).
func scriptSeenIP(t *testing.T, h *harness, code, xff string, ps bool) string {
	t.Helper()
	req, _ := http.NewRequest("GET", h.srv.URL+"/e/"+code, nil)
	ua, re := "curl/8.6.0", seenIPRe
	if ps {
		ua, re = "Mozilla/5.0 (Windows NT 10.0) WindowsPowerShell/5.1", psSeenIPRe
	}
	req.Header.Set("User-Agent", ua)
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	s := string(b)
	m := re.FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("no public IP literal in the script (xff %q, ps %v)", xff, ps)
	}
	if strings.Contains(s, "__RH_SEEN_IP__") || strings.Contains(s, "__RH_SSH_ADDR__") {
		t.Fatal("a diagnostics placeholder was left in the script")
	}
	return m[1]
}

func TestScriptPublicIPIgnoresForwardedForFromUntrustedPeer(t *testing.T) {
	h := start(t) // no RH_TRUSTED_PROXIES: the peer (127.0.0.1) is the client
	code := newCode(t, h)
	for _, ps := range []bool{false, true} {
		for _, xff := range []string{"", "203.0.113.9", "1.2.3.4';touch /tmp/rh-pwned;'", "$(id)", "203.0.113.9, 198.51.100.1"} {
			if got := scriptSeenIP(t, h, code, xff, ps); got != "127.0.0.1" {
				t.Errorf("ps=%v xff=%q: RH_SEEN_IP=%q, want the peer 127.0.0.1", ps, xff, got)
			}
		}
	}
}

func TestScriptPublicIPFromTrustedProxyIsALiteralOnly(t *testing.T) {
	h := startWith(t, map[string]string{"RH_TRUSTED_PROXIES": "127.0.0.1/32"})
	code := newCode(t, h)
	for xff, want := range map[string]string{
		"203.0.113.9":                    "203.0.113.9",
		"198.51.100.1, 203.0.113.9":      "203.0.113.9", // rightmost untrusted hop
		"::ffff:203.0.113.9":             "203.0.113.9",
		"2001:db8::9":                    "2001:db8::9",
		"1.2.3.4';touch /tmp/rh-pwned;'": "127.0.0.1", // not an address: the peer is used
		"$(id)":                          "127.0.0.1",
		"203.0.113.9\u2019":              "127.0.0.1",
	} {
		for _, ps := range []bool{false, true} {
			if got := scriptSeenIP(t, h, code, xff, ps); got != want {
				t.Errorf("ps=%v xff=%q: RH_SEEN_IP=%q, want %q", ps, xff, got, want)
			}
		}
	}
	// The code was never consumed by these fetches; the redeem answer carries the
	// address it came from, by the same rule.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	var res struct {
		Data struct {
			ClientIP string `json:"client_ip"`
		} `json:"data"`
	}
	h.do("POST", "/api/v1/enroll", map[string]any{"code": code, "public_key": string(ssh.MarshalAuthorizedKey(sshPub)), "hostname": "ada-laptop",
		"os": "linux", "client_version": "1", "services": []map[string]any{{"kind": "ssh", "remote_port": 22}}}, 201, &res,
		"X-Forwarded-For", "203.0.113.9")
	if res.Data.ClientIP != "203.0.113.9" {
		t.Fatalf("redeem client_ip = %q, want 203.0.113.9", res.Data.ClientIP)
	}
}

// A refused code still gets the diagnostics block, with the public IP.
func TestRefusedCodeScriptShowsDiagnostics(t *testing.T) {
	h := start(t)
	for ua, want := range map[string]string{"curl/8.6.0": "#!/bin/sh", "WindowsPowerShell/5.1": "Write-Host"} {
		s := getScript(t, h.srv.URL+"/e/zzzzzz", ua)
		for _, w := range []string{want, "checking the code failed", "Fix:", "Diagnostics (read these out", "Public IP:   127.0.0.1 (as the server sees it)", "Server:      http://127.0.0.1", "Client:      RemoteHound script v1"} {
			if !strings.Contains(s, w) {
				t.Errorf("%s: refused-code script lacks %q:\n%s", ua, w, s)
			}
		}
	}
}
