package enroll

// @feature:enroll

import (
	"regexp"
	"strings"
	"testing"

	"github.com/jchirayath/remotehound/client"
)

// Only an IP literal, in canonical form, can become the script's public IP.
func TestScriptIPAllowsOnlyIPLiterals(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":         "203.0.113.7",
		" 203.0.113.7 ":       "203.0.113.7",
		"::ffff:203.0.113.7":  "203.0.113.7", // IPv4-mapped: shown as IPv4
		"2001:DB8::1":         "2001:db8::1",
		"fe80::1%eth0":        "fe80::1", // the zone is local to the server: dropped
		"":                    "",
		"unknown":             "",
		"203.0.113.7:4242":    "",
		"203.0.113.7';id;'":   "",
		"203.0.113.7\nx":      "",
		"$(id)":               "",
		"1.2.3.4, 5.6.7.8":    "",
		"2001:db8::1%'$(id)'": "2001:db8::1", // a zone may hold anything: it is never kept
	} {
		got := scriptIP(in)
		if got != want {
			t.Errorf("scriptIP(%q) = %q, want %q", in, got, want)
		}
		if got != "" && !regexp.MustCompile(`^[0-9a-f.:]+$`).MatchString(got) {
			t.Errorf("scriptIP(%q) = %q: characters outside [0-9a-f.:]", in, got)
		}
	}
}

func TestSSHAddrFailsClosed(t *testing.T) {
	if got := sshAddr("rh.example.com", 2222); got != "rh.example.com:2222" {
		t.Errorf("good: %q", got)
	}
	for _, c := range []struct {
		host string
		port int
	}{{"rh.example.com'", 2222}, {"rh.example.com", 0}, {"rh.example.com", 70000}, {"", 2222}, {"a b", 22}} {
		if got := sshAddr(c.host, c.port); got != "" {
			t.Errorf("sshAddr(%q, %d) = %q, want empty", c.host, c.port, got)
		}
	}
}

// The served script carries the diagnostics values in their single-quoted
// literals, in both script languages, and nothing is left unfilled.
func TestFillScriptPlacesDiagnosticsValues(t *testing.T) {
	d := scriptDiag{BaseURL: "https://rh.example.com", IP: scriptIP("2001:db8::7"), SSHAddr: sshAddr("rh.example.com", 2222)}
	sh := fillScript(client.BootstrapSH, d.BaseURL, "k7q2mx", "", d)
	for _, want := range []string{"RH_SEEN_IP='2001:db8::7'", "RH_SSH_ADDR='rh.example.com:2222'", "RH_BASE_URL='https://rh.example.com'", "RH_CODE='k7q2mx'"} {
		if !strings.Contains(sh, want) {
			t.Errorf("sh script lacks %q", want)
		}
	}
	ps := fillScript(client.BootstrapPS1, d.BaseURL, "k7q2mx", "", d)
	for _, want := range []string{"$SeenIp = '2001:db8::7'", "$SshAddr = 'rh.example.com:2222'"} {
		if !strings.Contains(ps, want) {
			t.Errorf("ps1 script lacks %q", want)
		}
	}
	for name, s := range map[string]string{"sh": sh, "ps1": ps} {
		for _, p := range []string{"__RH_BASE_URL__", "__RH_CODE__", "__RH_SEEN_IP__", "__RH_SSH_ADDR__"} {
			if strings.Contains(s, p) {
				t.Errorf("%s: %s left in the script", name, p)
			}
		}
	}
	// The keys that may sign client versions reach both scripts (Windows from client 10, ADR-0024).
	if ps := fillScript(client.BootstrapPS1, d.BaseURL, "k7q2mx", "AAAA BBBB", d); !strings.Contains(ps, "$UpdateKeys = 'AAAA BBBB'") || strings.Contains(ps, "__RH_UPDATE_KEYS__") {
		t.Error("ps1 script lacks the update keys")
	}
	// Unknown values become empty literals, which the scripts show as "not known".
	empty := fillScript(client.BootstrapSH, d.BaseURL, "k7q2mx", "", scriptDiag{BaseURL: d.BaseURL})
	if !strings.Contains(empty, "RH_SEEN_IP=''") || !strings.Contains(empty, "RH_SSH_ADDR=''") {
		t.Error("unknown diagnostics values are not empty literals")
	}
}

// The script for a refused code prints the reason and the diagnostics block;
// its only server values are pre-validated ones, and it exits non-zero.
func TestFailScriptCarriesDiagnostics(t *testing.T) {
	d := scriptDiag{BaseURL: "https://rh.example.com", IP: "203.0.113.7", SSHAddr: "rh.example.com:2222"}
	for _, msg := range []string{invalidDetail, expiredDetail, usedDetail, settingsDetail, busyDetail, attendedDetail} {
		if strings.ContainsAny(msg, "'\n") {
			t.Errorf("message would break out of its literal: %q", msg)
		}
	}
	sh := failScript(usedDetail, false, d)
	for _, want := range []string{"#!/bin/sh", "echo '" + usedDetail + "'", "Diagnostics (read these out",
		"Public IP:   203.0.113.7 (as the server sees it)", "Server:      https://rh.example.com",
		"SSH tunnel:  rh.example.com:2222", "} >&2\nexit 1\n"} {
		if !strings.Contains(sh, want) {
			t.Errorf("sh fail script lacks %q:\n%s", want, sh)
		}
	}
	ps := failScript(expiredDetail, true, d)
	for _, want := range []string{"Write-Host '" + expiredDetail + "'", "Public IP:   203.0.113.7", "$global:LASTEXITCODE = 1"} {
		if !strings.Contains(ps, want) {
			t.Errorf("ps fail script lacks %q:\n%s", want, ps)
		}
	}
	if strings.Contains(ps, "exit") {
		t.Error("the PowerShell fail script must not call exit (it would close the window under iex)")
	}
	none := failScript(invalidDetail, false, scriptDiag{})
	if !strings.Contains(none, "Public IP:   not known") || !strings.Contains(none, "Server:      not set up correctly") {
		t.Errorf("unknown values: %s", none)
	}
}
