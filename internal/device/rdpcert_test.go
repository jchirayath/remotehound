package device

// @feature:devices

import (
	"strings"
	"testing"

	"github.com/jchirayath/remotehound/internal/model"
)

const fpTest = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99"

// ignore (the default) accepts any certificate; verify turns checking on,
// pins the fingerprint in FreeRDP's format, and never leaves room for plain
// RDP security, which has no certificate to check (security review finding).
func TestRDPCertParams(t *testing.T) {
	p := map[string]string{"cert-tofu": "true", "cert-fingerprints": "sha256:00", "security": "rdp"}
	if err := rdpCertParams(p, model.RDPCertIgnore, fpTest); err != nil || p["ignore-cert"] != "true" || p["cert-tofu"] != "" || p["cert-fingerprints"] != "" {
		t.Fatalf("ignore: %v %v", p, err)
	}
	for _, sec := range []string{"", "any", "ANY", " Any "} {
		p := map[string]string{}
		if sec != "" {
			p["security"] = sec
		}
		if err := rdpCertParams(p, model.RDPCertVerify, fpTest); err != nil {
			t.Fatalf("verify, security %q: %v", sec, err)
		}
		if p["ignore-cert"] != "false" || p["security"] != "nla" || p["cert-fingerprints"] != "sha256:"+fpTest {
			t.Fatalf("verify, security %q: %v", sec, p)
		}
	}
	for _, sec := range []string{"rdp", "RDP", " Rdp", "bogus"} {
		p := map[string]string{"security": sec}
		if err := rdpCertParams(p, model.RDPCertVerify, fpTest); err == nil || !strings.Contains(err.Error(), "RDP_CERT_UNVERIFIABLE") {
			t.Fatalf("verify with security %q not refused: %v %v", sec, p, err)
		}
	}
	for _, sec := range []string{"nla", "NLA", "nla-ext", "tls", "vmconnect"} {
		p := map[string]string{"security": sec}
		if err := rdpCertParams(p, model.RDPCertVerify, ""); err != nil || p["security"] != strings.ToLower(sec) || p["ignore-cert"] != "false" {
			t.Fatalf("verify with security %q: %v %v", sec, p, err)
		}
		if _, ok := p["cert-fingerprints"]; ok {
			t.Fatalf("no pin, yet cert-fingerprints sent: %v", p)
		}
	}
	// A stored value that is not a well-formed fingerprint is never sent
	// (FreeRDP 2.11 loops forever on an entry it cannot parse).
	p = map[string]string{"security": "tls"}
	if err := rdpCertParams(p, model.RDPCertVerify, "sha512:zz"); err != nil || p["cert-fingerprints"] != "" {
		t.Fatalf("malformed pin passed through: %v %v", p, err)
	}
}

func TestEffectiveRDPCertMode(t *testing.T) {
	for _, c := range []struct{ server, device, want string }{
		{"", "", "ignore"}, {"ignore", "", "ignore"}, {"verify", "", "verify"},
		{"verify", "ignore", "ignore"}, {"ignore", "verify", "verify"}, {"", "verify", "verify"}, {"verify", "bogus", "verify"},
	} {
		got := model.Settings{RDPCertMode: c.server}.RDPCertsFor(&model.Service{CertMode: c.device})
		if got != c.want {
			t.Errorf("server %q device %q: %q, want %q", c.server, c.device, got, c.want)
		}
	}
	v := certView(&model.Service{Kind: "rdp", CertFingerprint: fpTest}, "verify")
	if v.Mode != "inherit" || v.Effective != "verify" || v.Server != "verify" || v.Fingerprint != fpTest {
		t.Fatalf("view %+v", v)
	}
}

// Operators may edit services but never certificate checking, nor a security
// value guacd would read differently.
func TestServiceOptionsCannotTouchCertificates(t *testing.T) {
	for _, k := range []string{"ignore-cert", "cert-tofu", "cert-fingerprints"} {
		if err := CheckServiceInput("rdp", ServiceInput{Options: map[string]string{k: "true"}}); err == nil {
			t.Errorf("option %s accepted", k)
		}
	}
	for _, sec := range []string{"RDP", "Any", "rdp ", "none"} {
		if err := CheckServiceInput("rdp", ServiceInput{Options: map[string]string{"security": sec}}); err == nil {
			t.Errorf("security %q accepted", sec)
		}
	}
	if err := CheckServiceInput("rdp", ServiceInput{Options: map[string]string{"security": "nla"}}); err != nil {
		t.Errorf("security nla refused: %v", err)
	}
}
