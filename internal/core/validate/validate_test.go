package validate

// @feature:devices

import (
	"strings"
	"testing"

	"github.com/jchirayath/remotehound/internal/core/apierr"
)

func TestCollectsAllErrors(t *testing.T) {
	var c Collector
	c.Name("/name", "")
	c.Email("/email", "not-an-email")
	c.Range("/ttl", 2, 5, 10)
	c.Tags("/tags", []string{"Bad Tag"})
	err := c.Err()
	e := apierr.As(err)
	if e.Code != apierr.CodeValidation || len(e.Fields) != 4 {
		t.Fatalf("got %+v", e)
	}
}

func TestNameRules(t *testing.T) {
	for name, ok := range map[string]bool{"laptop1": true, "Ada's Mac (work)": true, "<script>": false, strings.Repeat("a", 65): false, " lead": false} {
		var c Collector
		if got := c.Name("/n", name); got != ok {
			t.Errorf("%q: got %v", name, got)
		}
	}
}

// badPublicURLs are values that must never reach a bootstrap script or a
// copy-paste one-liner: PowerShell treats ‘ ’ ‚ ‛ as single quotes and “ ” „
// as double quotes, so any of them can close the quoted $BaseUrl string.
var badPublicURLs = []string{
	"https://rh.example.com/‘", "https://rh.example.com/’", "https://rh.example.com/‚", "https://rh.example.com/‛",
	"https://rh.example.com/“", "https://rh.example.com/”", "https://rh.example.com/„",
	"https://rh.example.com/'; iex x; '", `https://rh.example.com/"`, "https://rh.example.com/a b", "https://rh.ex ample.com",
	"https://rh.exämple.com", "https://rh.example.com/é", "https://rh.example.com/‮", "https://rh.example.com/$(id)",
	"https://rh.example.com/`id`", "https://rh.example.com/?q=1", "https://rh.example.com/#f", "https://u:p@rh.example.com",
	"https://rh.example.com:123456", "https://rh.example.com/%27", "https://rh.example.com\n", "ftp://rh.example.com",
	"rh.example.com", "https://", "http://rh.example.com",
}

func TestPublicURL(t *testing.T) {
	for _, u := range badPublicURLs {
		if PublicURL(u, false) {
			t.Errorf("accepted %q", u)
		}
		var c Collector
		if c.PublicURL("/public_url", u, false) || c.Err() == nil {
			t.Errorf("collector accepted %q", u)
		}
	}
	for _, u := range []string{"https://rh.example.com", "https://rh.example.com/", "https://rh.example.com:8443/remote-hound/x_y.z~",
		"https://127.0.0.1"} {
		if !PublicURL(u, false) {
			t.Errorf("rejected %q", u)
		}
	}
	if !PublicURL("http://127.0.0.1:8080", true) || PublicURL("http://127.0.0.1:8080", false) {
		t.Error("http must need allowHTTP")
	}
}

func TestCertFingerprint(t *testing.T) {
	want := "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99"
	run := strings.ReplaceAll(want, ":", "")
	for _, in := range []string{want, strings.ToUpper(want), strings.ReplaceAll(strings.ToUpper(want), ":", "-"), run, "  " + run + "\n"} {
		if got, ok := CertFingerprint(in); !ok || got != want {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
	mixed := "aa-" + want[3:]
	for _, in := range []string{"", run[:62], run + "aa", "sha256:" + want, mixed, strings.ReplaceAll(want, ":", " "),
		strings.Replace(run, "a", "g", 1), want[:94] + "g"} {
		if got, ok := CertFingerprint(in); ok {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestServiceTargetRefusesHexLabels(t *testing.T) {
	for _, h := range []string{"0x8.0x8.0x8.0x8", "0x08080808", "nas.0xa", "0X7f.1"} {
		if ServiceTarget(h) {
			t.Errorf("%q passed: inet_aton reads it as a public address", h)
		}
	}
	if !ServiceTarget("x0.lan") {
		t.Error("an ordinary name was refused")
	}
}

func TestServiceTarget(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "192.168.1.20": true, "10.0.0.1": true, "172.16.0.9": true, "172.31.255.254": true,
		"169.254.1.1": true, "nas": true, "nas.lan": true, "printer-2.home.arpa": true,
		"127.0.0.1": false, // the client writes loopback as localhost
		"8.8.8.8":   false, "172.32.0.1": false, "172.15.0.1": false, "0.0.0.0": false, "255.255.255.255": false,
		"192.168.1": false, "192.168.1.256": false, "010.0.0.1": false, "fd00::1": false, "::1": false,
		"": false, "-nas": false, "nas-": false, "nas..lan": false, "nas_lan": false, "nas lan": false,
		"1.2.3.4.example":       true, // a name; the device checks what it resolves to
		strings.Repeat("a", 64): false, strings.Repeat("a", 63): true,
	} {
		if got := ServiceTarget(host); got != want {
			t.Errorf("ServiceTarget(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestWebServiceTargetRefusesLinkLocal(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "192.168.1.20": true, "nas.lan": true,
		"169.254.169.254": false, "169.254.1.1": false, "8.8.8.8": false, "0x8.0x8.0x8.0x8": false,
	} {
		if got := WebServiceTarget(host); got != want {
			t.Errorf("WebServiceTarget(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestServiceDomainSeparate(t *testing.T) {
	for _, tc := range []struct {
		domain, console string
		want            bool
	}{
		{"rh-services.net", "rh.example.com", true},
		{"svc.other.org", "rh.example.com", true},
		{"rh.example.com", "rh.example.com", false},      // the console itself
		{"svc.rh.example.com", "rh.example.com", false},  // under the console
		{"example.com", "rh.example.com", false},         // its parent
		{"svc.example.com", "rh.example.com", false},     // under its parent
		{"b.example.com", "rh.a.example.com", false},     // same registrable domain
		{"svc.example.co.uk", "rh.example.co.uk", false}, // under the parent, country code
		{"other.co.uk", "rh.example.co.uk", true},        // another site under co.uk
		{"RH-Services.NET.", "rh.example.com", true},     // case and a trailing dot
		{"localhost", "rh.example.com", false},           // one label
		{"10.0.0.1", "rh.example.com", false},            // an address
		{"bad..name", "rh.example.com", false},
		{"svc.example.com", "127.0.0.1", true},  // development console on an address
		{"svc.abc.de", "rh.corp.abc.de", false}, // abc.de is one site: not a public second level
		{"rh-svc.de", "rh.abc.de", true},
	} {
		if got := ServiceDomainSeparate(tc.domain, tc.console); got != tc.want {
			t.Errorf("ServiceDomainSeparate(%q, %q) = %v, want %v", tc.domain, tc.console, got, tc.want)
		}
	}
}
