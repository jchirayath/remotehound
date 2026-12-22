package tunnel

// @feature:devices

import (
	"fmt"
	"strings"
	"testing"
)

// svc= (CLIENT_PROTOCOL §14.2): agent v2 only; every entry checked on its own;
// bad entries dropped, good ones kept; svc=none is an empty report; a line
// without svc= reports nothing (an older client changes nothing).
func TestParseExtraServices(t *testing.T) {
	f, err := ParseAgentCommand("agent v2 os=linux svc=10000:rdp:192.168.1.20:3389,10001:ssh:localhost:2222,10002:vnc:nas.lan:5900")
	if err != nil || !f.ExtraReported || len(f.Extra) != 3 {
		t.Fatalf("%+v %v", f, err)
	}
	if e := f.Extra[0]; e.RemotePort != 10000 || e.Kind != "rdp" || e.TargetHost != "192.168.1.20" || e.TargetPort != 3389 {
		t.Fatalf("%+v", e)
	}
	if f, _ := ParseAgentCommand("agent v2 os=linux svc=none"); !f.ExtraReported || len(f.Extra) != 0 {
		t.Fatalf("none: %+v", f)
	}
	if f, _ := ParseAgentCommand("agent v2 os=linux"); f.ExtraReported {
		t.Fatal("no svc= must report nothing")
	}
	if f, _ := ParseAgentCommand("agent v1 os=linux svc=10000:rdp:localhost:3389"); f.ExtraReported || len(f.Extra) != 0 {
		t.Fatal("agent v1 must not report extra services")
	}
	if f, _ := ParseAgentCommand("hello v1 os=linux svc=10000:rdp:localhost:3389"); f.ExtraReported {
		t.Fatal("hello must not report extra services")
	}
	for _, bad := range []string{
		"9999:rdp:localhost:3389", "11000:rdp:localhost:3389", "10000:ftp:localhost:21", "10000:rdp:8.8.8.8:3389",
		"10000:http:169.254.169.254:80", "10000:https:169.254.1.1:443", "10000:HTTP:localhost:80",
		"10000:rdp:localhost:0", "10000:rdp:localhost:65536", "10000:rdp:localhost", "10000:rdp:fd00::1:3389",
		"10000:rdp:127.0.0.1:3389", "10000:rdp:$(reboot):1", "x:rdp:localhost:1", "10000:rdp:-nas:1",
	} {
		f, _ := ParseAgentCommand("agent v2 os=linux svc=" + bad + ",10005:ssh:localhost:22")
		if !f.ExtraReported || len(f.Extra) != 1 || f.Extra[0].RemotePort != 10005 {
			t.Errorf("%q: %+v", bad, f.Extra)
		}
	}
	// Web kinds (ADR-0020 §2): accepted, but never at a link-local address,
	// which other kinds may still name.
	f, _ = ParseAgentCommand("agent v2 os=linux svc=10000:http:localhost:8123,10001:https:192.168.1.1:443,10002:ssh:169.254.1.1:22")
	if len(f.Extra) != 3 || f.Extra[0].Kind != "http" || f.Extra[1].Kind != "https" || f.Extra[2].TargetHost != "169.254.1.1" {
		t.Fatalf("web kinds: %+v", f.Extra)
	}
	// ":public" (client v15, ADR-0020 §5): consent on web kinds only; any
	// other fifth field drops the entry.
	f, _ = ParseAgentCommand("agent v2 os=linux svc=10000:http:localhost:8123:public,10001:ssh:localhost:22:public,10002:https:nas.lan:443,10003:http:localhost:80:yes,10004:http:localhost:81:public:x")
	if len(f.Extra) != 3 || !f.Extra[0].Public || f.Extra[1].Public || f.Extra[1].Kind != "ssh" || f.Extra[2].Public || f.Extra[2].RemotePort != 10002 {
		t.Fatalf("public: %+v", f.Extra)
	}
	// An identity twice: the first one counts.
	f, _ = ParseAgentCommand("agent v2 os=linux svc=10000:rdp:localhost:3389,10000:ssh:localhost:22")
	if len(f.Extra) != 1 || f.Extra[0].Kind != "rdp" {
		t.Fatalf("duplicate identity: %+v", f.Extra)
	}
	// At most 16.
	var es []string
	for i := 0; i < 20; i++ {
		es = append(es, fmt.Sprintf("%d:ssh:localhost:%d", 10000+i, 2200+i))
	}
	f, err = ParseAgentCommand("agent v2 os=linux svc=" + strings.Join(es, ","))
	if err != nil || len(f.Extra) != 16 {
		t.Fatalf("cap: %d %v", len(f.Extra), err)
	}
}

// A full v13 line with 16 long entries fits: the agent line limit is 2048.
func TestAgentLineWithSixteenServicesFits(t *testing.T) {
	var es []string
	for i := 0; i < 16; i++ {
		es = append(es, fmt.Sprintf("%d:https:%s:%d:public", 10000+i, strings.Repeat("n", 63), 65000+i)) // the longest kind, shared (v15)
	}
	line := "agent v2 os=linux ver=15 host=" + strings.Repeat("h", 63) + " services=ssh:22,rdp:3389,vnc:5900 tasks=catalog svc=" + strings.Join(es, ",")
	f, err := ParseAgentCommand(line)
	if err != nil || len(f.Extra) != 16 || !f.Extra[15].Public {
		t.Fatalf("%d %v (len %d)", len(f.Extra), err, len(line))
	}
	if _, err := ParseAgentCommand(line + " pad=" + strings.Repeat("x", 2048)); err == nil {
		t.Fatal("a line over 2048 bytes must be refused")
	}
}
