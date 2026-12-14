package logx

// @feature:logs

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestRedactScrubsSecretsAndKeepsFingerprints(t *testing.T) {
	cases := map[string]string{
		"Authorization: Bearer abcdefghijklmnop.qrstuvwx":                              "abcdefghijklmnop",
		"jwt eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlc2lnbmF0dXJl here":  "eyJhbGciOiJSUzI1NiJ9", // gitleaks:allow (redaction fixture)
		"key 4c0b569e4c96df157eee1b65dd0e4d41ffff":                                     "4c0b569e4c96df157eee1b65dd0e4d41",
		"/guacamole/?data=QUJDREVGR0g%3D#/client/x":                                    "QUJDREVGR0g",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----": "AAAA",
	}
	for in, secret := range cases {
		if out := Redact(in); strings.Contains(out, secret) {
			t.Errorf("Redact(%q) = %q still contains %q", in, out, secret)
		}
	}
	fp := "fingerprint SHA256:2fGkWq3vO0aN1Zr7yq9g0u6E1lCq3mDh5ZtQ7xYcVbA"
	if out := Redact(fp); out != fp {
		t.Errorf("fingerprint mangled: %q", out)
	}
}

// An enrollment code in a request path (/e/<code>) is a live credential until
// it is used or expires: it must never reach a log line (THREAT_MODEL S5).
func TestRedactEnrollmentCodesInPaths(t *testing.T) {
	for _, in := range []string{"/e/k7q2mx", "//e/k7q2mx", "GET /e/k7q2mx HTTP/1.1", "https://rh.example.com/e/K7Q2MX?x=1", "https://rh.example.com//e/k7q2mx"} {
		if out := Redact(in); strings.Contains(strings.ToLower(out), "k7q2mx") {
			t.Errorf("Redact(%q) = %q still contains the code", in, out)
		}
	}
	if out := Redact("/ui/e/app.js"); out != "/ui/e/app.js" {
		t.Errorf("an asset path was mangled: %q", out)
	}
}

// A provisioning code (ADR-0011) is reusable for months: it must never reach a
// log line, in a path or anywhere else (client logs, error text, task output).
//
// @feature:provisioning
func TestRedactProvisioningCodes(t *testing.T) {
	code := "rhp_k7q2mxk7q2mxk7q2mxk7q2mxk7q2mxab"
	for _, in := range []string{"/e/" + code, "GET /e/" + code + " HTTP/1.1", "https://rh.example.com/e/" + code + ".ps1",
		"X-RemoteHound-Code: " + code, `{"code":"` + code + `"}`, "code=" + strings.ToUpper(code)} {
		if out := Redact(in); strings.Contains(strings.ToLower(out), code[4:12]) {
			t.Errorf("Redact(%q) = %q still contains the code", in, out)
		}
		if out := RedactText("line\n" + in); strings.Contains(strings.ToLower(out), code[4:12]) {
			t.Errorf("RedactText(%q) = %q still contains the code", in, out)
		}
	}
}

func TestRedactStripsControlCharacters(t *testing.T) {
	if out := Redact("line1\r\nfake INFO entry\x1b[31m"); strings.ContainsAny(out, "\r\n\x1b") {
		t.Fatalf("control chars survived: %q", out)
	}
}

// Device task output: the result lines come last and are read line by line,
// so RedactText keeps line breaks and the whole text, and still scrubs secrets.
func TestRedactTextKeepsLinesAndLengthButScrubs(t *testing.T) {
	long := strings.Repeat("choco output line\r\n", 1000) + "token=abcdefghijklmnop\ninstalled: chrome git\x1b[31m\n"
	out := RedactText(long)
	if !strings.HasSuffix(out, "installed: chrome git [31m\n") {
		t.Errorf("the last line was lost or mangled: %q", out[len(out)-60:])
	}
	if strings.Contains(out, "abcdefghijklmnop") || strings.ContainsAny(out, "\r\x1b") {
		t.Errorf("secret or control characters survived")
	}
	if n := strings.Count(out, "\n"); n != 1002 {
		t.Errorf("want 1002 line breaks, got %d", n)
	}
	// Many fingerprints come back in order, each where it was (restored in one pass).
	fp1, fp2 := "SHA256:"+strings.Repeat("Q", 43), "SHA256:"+strings.Repeat("Z", 43) // not hex (longHex runs first)
	many := strings.Repeat(fp1+" x\n"+fp2+" y\n", 5000)
	if got := RedactText(many); got != many {
		t.Errorf("fingerprints not restored in order")
	}
	key := "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"
	if strings.Contains(RedactText(key), "AAAA") {
		t.Errorf("a private key survived")
	}
}

func TestHandlerEmitsOTelShapeAndRedactsSensitiveKeys(t *testing.T) {
	var buf bytes.Buffer
	log := Init(&buf, Resource{ServiceName: "remotehound", ServiceVersion: "test", Environment: "test"}, "INFO")
	ctx := WithScope(context.Background(), Scope{RequestID: "req-12345678", TraceID: strings.Repeat("a", 32)})
	log.InfoContext(ctx, "Thing happened", Event("thing.happen"), slog.String("password", "hunter2"), slog.String("app.device.id", "dev_abc"))
	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("not JSON: %v: %s", err, buf.String())
	}
	for k, want := range map[string]any{"severity_text": "INFO", "severity_number": float64(9), "event.name": "thing.happen",
		"service.name": "remotehound", "app.request.id": "req-12345678", "password": "[REDACTED]", "app.device.id": "dev_abc"} {
		if rec[k] != want {
			t.Errorf("%s = %v, want %v", k, rec[k], want)
		}
	}
}

func TestLevelIsSwitchableAtRuntimeAndScopeDebugOverrides(t *testing.T) {
	var buf bytes.Buffer
	log := Init(&buf, Resource{}, "INFO")
	log.Debug("hidden")
	if buf.Len() != 0 {
		t.Fatal("debug emitted at INFO")
	}
	log.DebugContext(WithScope(context.Background(), Scope{Debug: true}), "per-device debug")
	if !strings.Contains(buf.String(), "per-device debug") {
		t.Fatal("scope debug flag ignored")
	}
	buf.Reset()
	SetLevel("DEBUG")
	log.Debug("now visible")
	if !strings.Contains(buf.String(), "now visible") || Level() != "DEBUG" {
		t.Fatal("runtime level change ignored")
	}
	SetLevel("INFO")
}

func TestRingFiltersAndKeepsNewest(t *testing.T) {
	r := NewRing(3)
	for i, sev := range []string{"INFO", "WARN", "ERROR", "INFO"} {
		r.Add(&Record{Severity: sev, Body: "m" + string(rune('0'+i)), Source: "server", Attributes: map[string]any{}})
	}
	all := r.Query(Filter{})
	if len(all) != 3 || all[0].Body != "m1" || all[2].Body != "m3" {
		t.Fatalf("ring order wrong: %+v", all)
	}
	if got := r.Query(Filter{MinLevel: "WARN"}); len(got) != 2 {
		t.Fatalf("level filter: got %d", len(got))
	}
}

// @feature:services
func TestRedactSecretPairsInFreeText(t *testing.T) {
	for in, leak := range map[string]string{
		"upstream said password=hunter2":         "hunter2",
		`{"client_secret":"s3cr3t-value","x":1}`: "s3cr3t-value",
		"connect token: abcdefg123 failed":       "abcdefg123",
		"API_KEY='k-123' rejected":               "k-123",
		"guacd: pwd=topsecret&user=admin":        "topsecret",
	} {
		if out := Redact(in); strings.Contains(out, leak) {
			t.Errorf("Redact(%q) = %q still leaks %q", in, out, leak)
		}
	}
	if out := Redact("token rejected for user admin"); out != "token rejected for user admin" {
		t.Errorf("plain prose changed: %q", out)
	}
}
