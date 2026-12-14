// Device knocking end to end in-process (ADR-0006): the real helper listening
// on a real UDP port range, the API creating a credential, the generated bash
// one-liner sending the knock over loopback, RemoteHound verifying it and the
// helper applying the opening.
//
// @kind:integration
// @feature:firewall
package integration

import (
	"context"
	"net"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/firewall/firewalltest"
)

// freeUDPRange finds 64 consecutive free UDP ports.
func freeUDPRange(t *testing.T) int {
	t.Helper()
	for base := 52000; base < 60000; base += 97 {
		ok := true
		var held []net.PacketConn
		for p := base; p < base+64; p++ {
			c, err := net.ListenPacket("udp", ":"+strconv.Itoa(p))
			if err != nil {
				ok = false
				break
			}
			held = append(held, c)
		}
		for _, c := range held {
			c.Close()
		}
		if ok {
			return base
		}
	}
	t.Fatal("no free UDP range")
	return 0
}

func startWithKnocks(t *testing.T) (*harness, *firewalltest.NFT, int) {
	t.Helper()
	nft := firewalltest.New()
	ps, _ := firewall.ParseProfiles("tunnel=tcp/2222")
	base := freeUDPRange(t)
	kl := &firewall.KnockLog{Base: base, Range: 64}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go kl.Listen(ctx) //nolint:errcheck // a bind failure shows as no datagrams below
	helper := &firewall.Helper{Spec: firewall.TableSpec{Profiles: ps, Mode: firewall.ModeEnforce}, NFT: nft, Token: []byte(fwToken), Knocks: kl}
	srv := httptest.NewServer(helper.Handler())
	t.Cleanup(srv.Close)
	h := startWith(t, map[string]string{"RH_FIREWALL_URL": srv.URL, "RH_FIREWALL_TOKEN": fwToken})
	var st struct {
		Data struct {
			ETag string `json:"etag"`
		}
	}
	h.do("GET", "/api/v1/settings", nil, 200, &st)
	h.do("PATCH", "/api/v1/settings", map[string]any{"ssh_public_host": "127.0.0.1"}, 200, nil, "If-Match", st.Data.ETag)
	time.Sleep(200 * time.Millisecond) // listener up
	return h, nft, base
}

// psVarClash returns "$a/$A" when a PowerShell command spells one variable
// two ways (PowerShell treats them as the same variable), else "".
func psVarClash(cmd string) string {
	seen := map[string]string{}
	for _, m := range regexp.MustCompile(`\$([A-Za-z][A-Za-z0-9]*)`).FindAllStringSubmatch(cmd, -1) {
		low := strings.ToLower(m[1])
		if prev, ok := seen[low]; ok && prev != m[1] {
			return "$" + prev + "/$" + m[1]
		}
		seen[low] = m[1]
	}
	return ""
}

type knockCreated struct {
	Data struct {
		ID       string
		Commands *struct{ Unix, Windows, Key string }
	}
}

func TestKnockEndToEndWithTheShellOneLiner(t *testing.T) {
	h, nft, base := startWithKnocks(t)
	var st struct {
		Data struct {
			Knocking   bool
			KnockPorts string `json:"knock_ports"`
		}
	}
	h.do("GET", "/api/v1/firewall", nil, 200, &st)
	if !st.Data.Knocking || st.Data.KnockPorts != "udp/"+strconv.Itoa(base)+"-"+strconv.Itoa(base+63) {
		t.Fatalf("status: %+v", st.Data)
	}
	var kc knockCreated
	h.do("POST", "/api/v1/firewall/knocks", map[string]any{"label": "Ada laptop", "profiles": []string{"tunnel"}, "open_seconds": 3600}, 201, &kc)
	if kc.Data.Commands == nil || !strings.Contains(kc.Data.Commands.Unix, "openssl dgst -sha256 -binary") || !strings.Contains(kc.Data.Commands.Windows, "HMACSHA256") {
		t.Fatalf("commands: %+v", kc.Data.Commands)
	}
	// The secret is only in the here-document (stdin), never in bash's
	// arguments, where `ps` would show it to every local user.
	bashArgs, heredoc, ok := strings.Cut(kc.Data.Commands.Unix, "<<'RH_KNOCK_KEY'")
	if !ok || strings.Contains(bashArgs, "-hmac") || !strings.Contains(heredoc, "\n") {
		t.Fatalf("unix command shape: %s", kc.Data.Commands.Unix)
	}
	secretLine := strings.Split(heredoc, "\n")[1]
	if len(secretLine) != 64 || strings.Contains(bashArgs, secretLine) {
		t.Fatalf("the secret is in the command line, not only in the here-document")
	}
	// PowerShell variable names are case-insensitive: $h and $H are one variable.
	// The hash once overwrote the host, so the knock went to a "host" made of
	// the hash bytes (found by e2e/azure on Windows 11).
	if clash := psVarClash(kc.Data.Commands.Windows); clash != "" {
		t.Fatalf("PowerShell command reuses a variable under another case: %s", clash)
	}
	// The Windows command carries no secret (PowerShell keeps typed commands in
	// its history file and Script Block Logging records them); it asks for the
	// key, which the answer gives apart.
	if kc.Data.Commands.Key != secretLine || strings.Contains(kc.Data.Commands.Windows, secretLine) || !strings.Contains(kc.Data.Commands.Windows, "-AsSecureString") {
		t.Fatalf("windows command shape: key=%q %s", kc.Data.Commands.Key, kc.Data.Commands.Windows)
	}
	// The secret is never returned again.
	var list struct {
		Data []struct {
			ID       string
			Commands any
		}
	}
	h.do("GET", "/api/v1/firewall/knocks", nil, 200, &list)
	if len(list.Data) != 1 || list.Data[0].Commands != nil {
		t.Fatalf("list leaks commands: %+v", list.Data)
	}

	// The job's first poll only takes the helper's cursor (it never processes
	// a backlog it cannot check for replays); in production it ran long ago.
	if err := h.app.Firewall.PollKnocks(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Run the command exactly as a person pastes it.
	out, err := exec.Command("sh", "-c", kc.Data.Commands.Unix).CombinedOutput() // nosemgrep: std.go.shell-exec -- the generated one-liner is what is under test
	if err != nil || !strings.Contains(string(out), "knocked 127.0.0.1") {
		t.Fatalf("one-liner: %v %s", err, out)
	}
	time.Sleep(200 * time.Millisecond)
	if err := h.app.Firewall.PollKnocks(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := nft.Set("kn_tunnel_v4")
	if len(got) != 1 || !strings.HasPrefix(got[0], "127.0.0.1 timeout ") {
		t.Fatalf("knocked set = %v", got)
	}
	if !auditHas(t, h, "firewall.knock_open", "success") || !auditHas(t, h, "firewall.knock_create", "success") {
		t.Fatal("knock not audited")
	}
	var ops struct{ Data []struct{ ID, Addr string } }
	h.do("GET", "/api/v1/firewall/openings", nil, 200, &ops)
	if len(ops.Data) != 1 || ops.Data[0].Addr != "127.0.0.1" {
		t.Fatalf("openings: %+v", ops.Data)
	}

	// Closing the opening (or deleting the credential) removes it from the host.
	h.do("DELETE", "/api/v1/firewall/openings/"+ops.Data[0].ID, nil, 204, nil)
	if got := nft.Set("kn_tunnel_v4"); len(got) != 0 {
		t.Fatalf("closed opening still applied: %v", got)
	}
	h.do("DELETE", "/api/v1/firewall/knocks/"+kc.Data.ID, nil, 204, nil)
}

func TestKnockWithAWrongSecretOpensNothing(t *testing.T) {
	h, nft, _ := startWithKnocks(t)
	var kc knockCreated
	h.do("POST", "/api/v1/firewall/knocks", map[string]any{"label": "Ada laptop", "profiles": []string{"tunnel"}}, 201, &kc)
	if err := h.app.Firewall.PollKnocks(context.Background()); err != nil { // seed the cursor
		t.Fatal(err)
	}
	// A different (wrong) key in the here-document.
	parts := strings.Split(kc.Data.Commands.Unix, "\n")
	parts[1] = strings.Repeat("ab", 32)
	forged := strings.Join(parts, "\n")
	exec.Command("sh", "-c", forged).Run() //nolint:errcheck // nosemgrep: std.go.shell-exec -- forged copy of the one-liner under test
	time.Sleep(200 * time.Millisecond)
	if err := h.app.Firewall.PollKnocks(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := nft.Set("kn_tunnel_v4"); len(got) != 0 {
		t.Fatalf("a wrong secret opened %v", got)
	}
}

// Country rules on knocks (ADR-0014). The knock comes from 127.0.0.1, which
// has no country, so the rule's answer is stubbed here (internal/geoblock
// tests the answer itself): refused, a correct knock opens nothing and is
// recorded as knock_refused; let in by knock bypass, the opening's record
// carries the country.
func TestKnockFromABlockedCountry(t *testing.T) {
	h, nft, _ := startWithKnocks(t)
	var refused, bypassed knockCreated
	h.do("POST", "/api/v1/firewall/knocks", map[string]any{"label": "Ada laptop", "profiles": []string{"tunnel"}}, 201, &refused)
	h.do("POST", "/api/v1/firewall/knocks", map[string]any{"label": "Ada phone", "profiles": []string{"tunnel"}}, 201, &bypassed)
	if err := h.app.Firewall.PollKnocks(context.Background()); err != nil { // seed the cursor
		t.Fatal(err)
	}
	knock := func(kc knockCreated) {
		t.Helper()
		if out, err := exec.Command("sh", "-c", kc.Data.Commands.Unix).CombinedOutput(); err != nil { // nosemgrep: std.go.shell-exec -- the generated one-liner is what is under test
			t.Fatalf("one-liner: %v %s", err, out)
		}
		time.Sleep(200 * time.Millisecond)
		if err := h.app.Firewall.PollKnocks(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	h.app.Firewall.KnockGeo = func(string) (string, bool) { return "CN", true }
	knock(refused)
	if got := nft.Set("kn_tunnel_v4"); len(got) != 0 {
		t.Fatalf("a refused knock opened %v", got)
	}
	var aud struct {
		Data []struct{ Attrs map[string]any }
	}
	h.do("GET", "/api/v1/audit?page_size=5&event=firewall.knock_refused", nil, 200, &aud)
	if len(aud.Data) != 1 || aud.Data[0].Attrs["reason"] != "country_blocked" {
		t.Fatalf("refusal records: %+v", aud.Data)
	}

	h.app.Firewall.KnockGeo = func(string) (string, bool) { return "CN", false }
	knock(bypassed)
	if got := nft.Set("kn_tunnel_v4"); len(got) != 1 {
		t.Fatalf("bypass: knocked set = %v", got)
	}
	h.do("GET", "/api/v1/audit?page_size=5&event=firewall.knock_open", nil, 200, &aud)
	if len(aud.Data) != 1 || aud.Data[0].Attrs["country"] != "CN" || aud.Data[0].Attrs["geo_blocked"] != true {
		t.Fatalf("open record: %+v", aud.Data)
	}
	// Every knock is recorded; the record says whether the address is new (only
	// then is it e-mailed). Another knock command from the same place is not.
	if aud.Data[0].Attrs["known_addr"] != false {
		t.Fatalf("the first knock from an address: %+v", aud.Data[0].Attrs)
	}
	var third knockCreated
	h.do("POST", "/api/v1/firewall/knocks", map[string]any{"label": "Ada tablet", "profiles": []string{"tunnel"}}, 201, &third)
	knock(third)
	h.do("GET", "/api/v1/audit?page_size=5&event=firewall.knock_open", nil, 200, &aud)
	if len(aud.Data) != 2 || aud.Data[0].Attrs["known_addr"] != true {
		t.Fatalf("open records: %+v", aud.Data)
	}
}

func TestKnockDeniedPaths(t *testing.T) {
	h, _, _ := startWithKnocks(t)
	var grp struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Ops"}, 201, &grp)
	var named knockCreated
	h.do("POST", "/api/v1/firewall/knocks", map[string]any{"label": "admin laptop", "profiles": []string{"tunnel"}}, 201, &named)
	var op struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{grp.Data.ID}}, 201, &op)
	opH := h.as(op.Data.ID)
	var list struct{ Data []any }
	opH.do("GET", "/api/v1/firewall/knocks", nil, 200, &list)
	if len(list.Data) != 0 {
		t.Fatalf("operator sees a named credential: %v", list.Data)
	}
	opH.do("POST", "/api/v1/firewall/knocks", map[string]any{"label": "x", "profiles": []string{"tunnel"}}, 403, nil)
	opH.do("DELETE", "/api/v1/firewall/knocks/"+named.Data.ID, nil, 403, nil)
	h.do("POST", "/api/v1/firewall/knocks", map[string]any{"label": "x", "profiles": []string{"tunnel"}, "open_seconds": 10}, 400, nil)
	h.do("POST", "/api/v1/firewall/knocks", map[string]any{"label": "x", "profiles": []string{"nope"}}, 400, nil)
}

// The Windows command, run by PowerShell as a person would (the key given
// when it asks, here on stdin), opens the address; a wrong key is refused
// before anything is sent. Skipped where pwsh is not installed.
func TestKnockWithTheWindowsCommand(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	h, nft, _ := startWithKnocks(t)
	var kc knockCreated
	h.do("POST", "/api/v1/firewall/knocks", map[string]any{"label": "Ada PC", "profiles": []string{"tunnel"}}, 201, &kc)
	if err := h.app.Firewall.PollKnocks(context.Background()); err != nil { // seed the cursor
		t.Fatal(err)
	}
	run := func(key string) string {
		t.Helper()
		c := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", kc.Data.Commands.Windows) // nosemgrep: std.go.shell-exec -- the generated one-liner is what is under test
		c.Stdin = strings.NewReader(key + "\n")
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("windows one-liner: %v %s", err, out)
		}
		time.Sleep(200 * time.Millisecond)
		if err := h.app.Firewall.PollKnocks(context.Background()); err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	if out := run("not-the-key"); !strings.Contains(out, "not this knock key") {
		t.Fatalf("a malformed key was not refused: %s", out)
	}
	if got := nft.Set("kn_tunnel_v4"); len(got) != 0 {
		t.Fatalf("a refused key opened %v", got)
	}
	if out := run(kc.Data.Commands.Key); !strings.Contains(out, "knocked 127.0.0.1") {
		t.Fatalf("windows one-liner: %s", out)
	}
	if got := nft.Set("kn_tunnel_v4"); len(got) != 1 || !strings.HasPrefix(got[0], "127.0.0.1 timeout ") {
		t.Fatalf("knocked set = %v", got)
	}
}
