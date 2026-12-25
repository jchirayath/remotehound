package setup

// @feature:setup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jchirayath/remotehound/deploy"
)

func resolves(addrs ...string) func(context.Context, string) ([]string, error) {
	return func(context.Context, string) ([]string, error) {
		if len(addrs) == 0 {
			return nil, errors.New("no such host")
		}
		return addrs, nil
	}
}

func runWith(t *testing.T, dir, input string, o Options) (string, error) {
	t.Helper()
	var out bytes.Buffer
	o.Dir, o.In, o.Out = dir, strings.NewReader(input), &out
	if o.LookupHost == nil {
		o.LookupHost = resolves("203.0.113.10")
	}
	err := Run(context.Background(), o)
	return out.String(), err
}

func readEnv(t *testing.T, dir string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	return ParseEnv(string(b))
}

// A newcomer answers a handful of questions and gets a bundle the server
// accepts: .env (0600, fresh secrets, the image's version pinned) and every
// compose file, with the redirect URI to register shown before the client ID
// is asked for. Wrong answers are asked again; the secret is read with echo off.
func TestInteractiveSetupWritesAWorkingBundle(t *testing.T) {
	dir := t.TempDir()
	hidden := 0
	input := strings.Join([]string{
		"https://Remote.Example.com/", // scheme and case are forgiven
		"not-an-email", "Ada@Example.com",
		"9", "1", // a wrong choice, then Google
		"1234.apps.googleusercontent.com", "s3cret-value",
		"", // SSH port: default 2222
		"", // no e-mail alerts
	}, "\n") + "\n"
	out, err := runWith(t, dir, input, Options{Version: "v1.4.2", HideInput: func() (func(), error) { hidden++; return func() {}, nil }})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	env := readEnv(t, dir)
	want := map[string]string{"RH_DOMAIN": "remote.example.com", "RH_PUBLIC_URL": "https://remote.example.com",
		"RH_AUTH_MODE": "oauth", "RH_AUTH_PROVIDERS": "google", "RH_BOOTSTRAP_ADMIN": "ada@example.com",
		"RH_AUTH_GOOGLE_CLIENT_ID": "1234.apps.googleusercontent.com", "RH_AUTH_GOOGLE_CLIENT_SECRET": "s3cret-value",
		"RH_SSH_PUBLISH": "2222", "RH_SSH_PUBLIC_PORT": "2222", "REMOTEHOUND_VERSION": "1.4.2"}
	for k, v := range want {
		if env[k] != v {
			t.Errorf("%s = %q, want %q", k, env[k], v)
		}
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(env["RH_SECRET_KEY"]) || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(env["RH_GUAC_JSON_SECRET"]) {
		t.Errorf("secrets not generated: %q %q", env["RH_SECRET_KEY"], env["RH_GUAC_JSON_SECRET"])
	}
	if _, ok := env["RH_SMTP_HOST"]; ok {
		t.Error("skipped e-mail alerts still set RH_SMTP_HOST")
	}
	if fi, _ := os.Stat(filepath.Join(dir, ".env")); fi.Mode().Perm() != 0o600 {
		t.Errorf(".env mode %v, want 0600", fi.Mode().Perm())
	}
	for _, f := range deploy.BundleFiles {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("bundle file %s: %v", f, err)
		}
	}
	if hidden != 1 {
		t.Errorf("echo turned off %d times, want once (the client secret)", hidden)
	}
	for _, s := range []string{"https://remote.example.com/auth/callback/google", "must be an e-mail address", "pick a number", "resolves to 203.0.113.10", "docker compose up -d --wait"} {
		if !strings.Contains(out, s) {
			t.Errorf("output lacks %q:\n%s", s, out)
		}
	}
	if strings.Contains(out, "s3cret-value") || strings.Contains(out, env["RH_SECRET_KEY"]) {
		t.Error("a secret was printed")
	}
	if err := Validate(string(mustRead(t, filepath.Join(dir, ".env")))); err != nil {
		t.Errorf("the written .env does not pass the server's check: %v", err)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Entra on one tenant trusts its directory e-mails; a generic OIDC issuer gets
// its issuer and button name; e-mail alerts fill the SMTP keys.
func TestProvidersAndEmailAlerts(t *testing.T) {
	t.Run("entra", func(t *testing.T) {
		dir := t.TempDir()
		input := "rh.example.org\nit@example.org\n2\n72f988bf-86f1-41af-91ab-2d7cd011db47\nmaybe\nyes\napp-id\nsecret\n2200\nmail.example.org\n465\nrh@example.org\np@ss$word #1\n\n"
		if out, err := runWith(t, dir, input, Options{}); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		env := readEnv(t, dir)
		if env["RH_AUTH_ENTRA_TENANT"] != "72f988bf-86f1-41af-91ab-2d7cd011db47" || env["RH_AUTH_ENTRA_TRUST_EMAIL"] != "true" ||
			env["RH_SSH_PUBLISH"] != "2200" || env["RH_SMTP_HOST"] != "mail.example.org" || env["RH_SMTP_PORT"] != "465" ||
			env["RH_SMTP_FROM"] != "RemoteHound <rh@example.org>" || env["REMOTEHOUND_VERSION"] != "latest" ||
			env["RH_SMTP_PASSWORD"] != "p@ss$word #1" {
			t.Fatalf("env: %v", env)
		}
	})
	t.Run("oidc", func(t *testing.T) {
		dir := t.TempDir()
		input := "rh.example.org\nit@example.org\noidc\nhttp://id.example.org\nhttps://id.example.org/realms/main/\nAcme SSO\nrh\nsecret\n\n\n"
		out, err := runWith(t, dir, input, Options{})
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		env := readEnv(t, dir)
		if env["RH_AUTH_OIDC_ISSUER"] != "https://id.example.org/realms/main" || env["RH_AUTH_OIDC_NAME"] != "Acme SSO" || !strings.Contains(out, "must be an https:// URL") {
			t.Fatalf("env: %v\n%s", env, out)
		}
	})
}

// A name that does not resolve, or resolves privately, is a warning (DNS may
// be set up next), not a failure.
func TestDNSIsCheckedButNotRequired(t *testing.T) {
	input := "rh.example.org\nit@example.org\n3\nid\nsecret\n\n\n"
	out, err := runWith(t, t.TempDir(), input, Options{LookupHost: resolves()})
	if err != nil || !strings.Contains(out, "does not resolve yet") {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err = runWith(t, t.TempDir(), input, Options{LookupHost: resolves("192.168.1.20")})
	if err != nil || !strings.Contains(out, "not a public address") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// Non-interactive runs (automation, CI) take every answer from Options and
// fail on a missing or wrong one without writing anything.
func TestNonInteractive(t *testing.T) {
	a := Answers{Domain: "rh.example.org", Admin: "it@example.org", Provider: "github", ClientID: "id", ClientSecret: "secret"}
	dir := t.TempDir()
	if out, err := runWith(t, dir, "", Options{NonInteractive: true, Answers: a}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if env := readEnv(t, dir); env["RH_AUTH_PROVIDERS"] != "github" || env["RH_SSH_PUBLISH"] != "2222" {
		t.Fatalf("env: %v", env)
	}
	for name, b := range map[string]Answers{
		"missing secret":  {Domain: a.Domain, Admin: a.Admin, Provider: "github", ClientID: "id"},
		"bad domain":      {Domain: "rh.example.org:8443", Admin: a.Admin, Provider: "github", ClientID: "id", ClientSecret: "s"},
		"entra no tenant": {Domain: a.Domain, Admin: a.Admin, Provider: "entra", ClientID: "id", ClientSecret: "s"},
		// the env file would read RH_BOOTSTRAP_ADMIN='o'brien@...' back as "o": no first admin could sign in
		"quote in admin": {Domain: a.Domain, Admin: "o'brien@example.org", Provider: "github", ClientID: "id", ClientSecret: "s"},
	} {
		dir := t.TempDir()
		if _, err := runWith(t, dir, "", Options{NonInteractive: true, Answers: b}); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(filepath.Join(dir, ".env")); err == nil {
			t.Errorf("%s: wrote .env anyway", name)
		}
	}
}

// Running setup again (an upgrade) keeps .env, adds missing bundle files, and
// never overwrites a file the operator edited: the new version lands beside it.
func TestRerunKeepsEnvAndEditedFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("RH_DOMAIN=mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Caddyfile"), []byte("# my proxy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := runWith(t, dir, "", Options{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if string(mustRead(t, filepath.Join(dir, ".env"))) != "RH_DOMAIN=mine\n" || string(mustRead(t, filepath.Join(dir, "Caddyfile"))) != "# my proxy\n" {
		t.Fatal("an existing file was replaced")
	}
	want, _ := deploy.Bundle.ReadFile("Caddyfile")
	if !bytes.Equal(mustRead(t, filepath.Join(dir, "Caddyfile.new")), want) || !strings.Contains(out, "Caddyfile.new") {
		t.Fatalf("no Caddyfile.new:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "compose.yml")); err != nil {
		t.Fatal("a missing bundle file was not written")
	}
}

func TestRenderFillsTheTemplate(t *testing.T) {
	tmpl := "# head\nRH_DOMAIN=rh.example.com                 # Caddy name\n# RH_SMTP_HOST=mail.example.com\n# set by compose.yml: RH_HTTP_ADDR=:8080\n"
	got := Render(tmpl, map[string]string{"RH_DOMAIN": "a.example", "RH_SMTP_HOST": "m.example", "RH_HTTP_ADDR": "x", "ZZ_NEW": "1"})
	for _, s := range []string{"RH_DOMAIN=a.example   # Caddy name\n", "\nRH_SMTP_HOST=m.example\n", "# set by compose.yml: RH_HTTP_ADDR=:8080\n", "# ---- added by remotehound setup ----\nRH_HTTP_ADDR=x\nZZ_NEW=1\n"} {
		if !strings.Contains(got, s) {
			t.Errorf("render lacks %q:\n%s", s, got)
		}
	}
}

// Validation uses the environment compose.yml really gives the container, so
// it is read from the embedded compose file, not copied.
func TestComposeEnvComesFromTheBundle(t *testing.T) {
	b, _ := deploy.Bundle.ReadFile("compose.yml")
	env := ComposeEnv(string(b), map[string]string{})
	if env["RH_HTTP_ADDR"] != ":8080" || env["RH_DATA_DIR"] != "/data" || env["RH_TRUSTED_PROXIES"] != "172.29.0.0/24" || env["RH_TUNNEL_BIND"] != "172.30.0.10" {
		t.Fatalf("compose env: %v", env)
	}
	if _, leaked := env["GUACD_HOSTNAME"]; leaked {
		t.Fatal("another service's environment was read")
	}
	if got := ComposeEnv(string(b), map[string]string{"RH_TRUSTED_PROXIES": "10.0.0.0/8"}); got["RH_TRUSTED_PROXIES"] != "10.0.0.0/8" {
		t.Fatalf("override not applied: %v", got["RH_TRUSTED_PROXIES"])
	}
	if err := Validate("RH_DOMAIN=x.example\n"); err == nil {
		t.Fatal("an .env without secrets passed validation")
	}
}

// compose expands $ and cuts at " #" in bare values and reads a leading quote
// as quoting: such values are single-quoted, a single quote is refused, and
// what Validate reads is what compose will.
func TestValuesReachComposeUnchanged(t *testing.T) {
	for _, v := range []string{"plain-Value.1", "pa$word", "a #b", `"lead`, "sp ace", "RemoteHound <rh@example.org>"} {
		got := ParseEnv(Render("# K=x\n", map[string]string{"K": v}))["K"]
		if got != v {
			t.Errorf("%q came back as %q", v, got)
		}
	}
	if Render("K=\n", map[string]string{"K": "pa$word"}) != "K='pa$word'\n" {
		t.Error("a value with $ is not single-quoted")
	}
	if Render("K=\n", map[string]string{"K": "plain"}) != "K=plain\n" {
		t.Error("a plain value was quoted")
	}
	if _, err := required("it's"); err == nil {
		t.Error("a single quote was accepted")
	}
	a := Answers{Domain: "rh.example.org", Admin: "it@example.org", Provider: "github", ClientID: "id", ClientSecret: "se'cret"}
	dir := t.TempDir()
	if _, err := runWith(t, dir, "", Options{NonInteractive: true, Answers: a}); err == nil {
		t.Fatal("a secret with a single quote was accepted")
	}
}

// Entra: trusting the tenant's e-mails is a decision, never assumed; without
// an answer, an unattended run refuses.
func TestEntraTrustIsAsked(t *testing.T) {
	a := Answers{Domain: "rh.example.org", Admin: "it@example.org", Provider: "entra", Tenant: "72f988bf-86f1-41af-91ab-2d7cd011db47", ClientID: "id", ClientSecret: "s"}
	if _, err := runWith(t, t.TempDir(), "", Options{NonInteractive: true, Answers: a}); err == nil {
		t.Fatal("unattended Entra setup without a trust answer was accepted")
	}
	a.TrustEmail = "no"
	dir := t.TempDir()
	if out, err := runWith(t, dir, "", Options{NonInteractive: true, Answers: a}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, set := readEnv(t, dir)["RH_AUTH_ENTRA_TRUST_EMAIL"]; set {
		t.Fatal("trust set although the answer was no")
	}
}

// A bundle directory, .env or compose.yml that another user can change would
// hand them the configuration and, through compose, the host: refused.
func TestBundleDirectoryMustBeTheCallers(t *testing.T) {
	a := Answers{Domain: "rh.example.org", Admin: "it@example.org", Provider: "github", ClientID: "id", ClientSecret: "s"}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := runWith(t, dir, "", Options{NonInteractive: true, Answers: a}); err == nil || !strings.Contains(err.Error(), "other users") {
		t.Fatalf("a world-writable directory was accepted: %v", err)
	}
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("RH_DOMAIN=x\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, ".env"), 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := runWith(t, dir, "", Options{}); err == nil {
		t.Fatal("a writable-by-others .env was reused")
	}
}
