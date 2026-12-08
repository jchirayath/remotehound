package main

// @feature:setup

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// `remotehound setup --yes` takes every answer from flags (the client secret
// from a file, never the command line) and writes a bundle; a missing answer
// fails without writing .env.
func TestSetupCommandFromFlags(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("ghs7x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := runSetup([]string{"--yes", "--dir", dir, "--domain", "rh.example.org", "--admin", "it@example.org",
		"--provider", "github", "--client-id", "Iv1.abc", "--client-secret-file", secret}, strings.NewReader(""), &out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	env, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\nRH_AUTH_GITHUB_CLIENT_SECRET=ghs7x\n", "\nRH_AUTH_PROVIDERS=github", "\nRH_SSH_PUBLISH=2222"} {
		if !strings.Contains(string(env), want) {
			t.Errorf(".env lacks %q", want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "compose.yml")); err != nil {
		t.Error("compose.yml not written")
	}

	dir2 := t.TempDir()
	if err := runSetup([]string{"--yes", "--dir", dir2, "--domain", "rh.example.org"}, strings.NewReader(""), &out); err == nil {
		t.Fatal("missing answers accepted")
	}
	if _, err := os.Stat(filepath.Join(dir2, ".env")); err == nil {
		t.Fatal(".env written for a failed setup")
	}
}
