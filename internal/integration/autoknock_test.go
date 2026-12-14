// Auto-knock end to end (ADR-0006 §Knocking, CLIENT_PROTOCOL §11): enrollment
// gives the device its own knock credential, and the watchdog's knock.sh (the
// exact script bootstrap.sh installs) opens the device's address through the
// real helper listener. Denied paths: old clients, knocking off, other groups.
//
// @kind:integration
// @feature:firewall @feature:enroll

package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/client"
)

type knockAnswer struct {
	ID     string `json:"id"`
	Secret string `json:"secret"`
	Base   int    `json:"base"`
	Range  int    `json:"range"`
	Host   string `json:"host"`
}

type redeemAnswer struct {
	Data struct {
		DeviceID string       `json:"device_id"`
		SSHHost  string       `json:"ssh_host"`
		Knock    *knockAnswer `json:"knock"`
	} `json:"data"`
}

// redeemAs redeems a fresh code with the given client_version.
func redeemAs(t *testing.T, h *harness, clientVersion string) (redeemAnswer, string) {
	t.Helper()
	code := newCode(t, h)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	var res redeemAnswer
	hdr := h.do("POST", "/api/v1/enroll", map[string]any{"code": code, "public_key": string(ssh.MarshalAuthorizedKey(sshPub)), "hostname": "ada-laptop",
		"os": "linux", "client_version": clientVersion, "services": []map[string]any{{"kind": "ssh", "remote_port": 22}}}, 201, &res)
	return res, hdr.Get("Cache-Control")
}

// knockScript is knock.sh exactly as bootstrap.sh writes it.
func knockScript(t *testing.T) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)cat <<'RH_KNOCK_EOF'\n(.*?\n)RH_KNOCK_EOF\n`).FindStringSubmatch(client.BootstrapSH)
	if m == nil {
		t.Fatal("knock.sh heredoc not found in bootstrap.sh")
	}
	p := filepath.Join(t.TempDir(), "knock.sh")
	if err := os.WriteFile(p, []byte(m[1]), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

type autoKnockView struct {
	ID       string   `json:"id"`
	DeviceID string   `json:"device_id"`
	Auto     bool     `json:"auto"`
	Profiles []string `json:"profiles"`
	Commands any      `json:"commands"`
}

func listKnocks(t *testing.T, h *harness) []autoKnockView {
	t.Helper()
	var l struct{ Data []autoKnockView }
	h.do("GET", "/api/v1/firewall/knocks", nil, 200, &l)
	return l.Data
}

// auditDump is the audit log as text (to look for a secret or an ID).
func auditDump(t *testing.T, h *harness) string {
	t.Helper()
	var raw json.RawMessage
	h.do("GET", "/api/v1/audit?page_size=500", nil, 200, &raw)
	return string(raw)
}

func TestAutoKnockAtEnrollmentAndTheWatchdogsKnockOpensTheAddress(t *testing.T) {
	h, nft, base := startWithKnocks(t)
	res, cache := redeemAs(t, h, "2")
	k := res.Data.Knock
	if k == nil || !regexp.MustCompile(`^kn_[a-z0-9]{8,32}$`).MatchString(k.ID) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(k.Secret) ||
		k.Base != base || k.Range != 64 || k.Host != "127.0.0.1" || k.Host != res.Data.SSHHost {
		t.Fatalf("knock in the redeem answer: %+v", k)
	}
	if cache != "no-store" {
		t.Errorf("redeem answer Cache-Control = %q, want no-store (it carries a secret)", cache)
	}
	// Stored as the device's own, auto, for the profile holding the tunnel port; never shown again.
	l := listKnocks(t, h)
	if len(l) != 1 || l[0].ID != k.ID || l[0].DeviceID != res.Data.DeviceID || !l[0].Auto || strings.Join(l[0].Profiles, ",") != "tunnel" || l[0].Commands != nil {
		t.Fatalf("credentials: %+v", l)
	}
	wantAudit(t, h, "firewall.knock_create", "knock:"+k.ID, 1)
	if strings.Contains(auditDump(t, h), k.Secret) {
		t.Fatal("the secret is in the audit log")
	}

	// The watchdog's knock: knock.sh reads knock.conf as stage 5 writes it.
	conf := filepath.Join(t.TempDir(), "knock.conf")
	body := "RH_KNOCK_ID=" + k.ID + "\nRH_KNOCK_SECRET=" + k.Secret + "\nRH_KNOCK_HOST=" + k.Host +
		"\nRH_KNOCK_BASE=" + strconv.Itoa(k.Base) + "\nRH_KNOCK_RANGE=" + strconv.Itoa(k.Range) + "\n"
	if err := os.WriteFile(conf, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.app.Firewall.PollKnocks(context.Background()); err != nil { // seed the cursor
		t.Fatal(err)
	}
	out, err := exec.Command("bash", knockScript(t), conf).CombinedOutput() // nosemgrep: std.go.shell-exec -- the installed knock.sh is what is under test
	if err != nil || strings.TrimSpace(string(out)) != "127.0.0.1 "+k.ID || strings.Contains(string(out), k.Secret) {
		t.Fatalf("knock.sh: %v %q", err, out)
	}
	time.Sleep(200 * time.Millisecond)
	if err := h.app.Firewall.PollKnocks(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := nft.Set("kn_tunnel_v4"); len(got) != 1 || !strings.HasPrefix(got[0], "127.0.0.1 timeout ") {
		t.Fatalf("knocked set = %v", got)
	}

	// A disabled device's credential opens nothing: its openings leave the host.
	h.do("POST", "/api/v1/devices/"+res.Data.DeviceID+"/disable", nil, 200, nil)
	if err := h.app.Firewall.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := nft.Set("kn_tunnel_v4"); len(got) != 0 {
		t.Fatalf("a disabled device's opening is still applied: %v", got)
	}

	// Deleting it in the console just stops auto-knocking; the next enrollment makes a new one.
	h.do("DELETE", "/api/v1/firewall/knocks/"+k.ID, nil, 204, nil)
	res2, _ := redeemAs(t, h, "2")
	if res2.Data.Knock == nil || res2.Data.Knock.ID == k.ID || res2.Data.Knock.Secret == k.Secret {
		t.Fatalf("re-enrollment: %+v", res2.Data.Knock)
	}
}

func TestAutoKnockOnlyForNewClientsAndOnlyWithKnocking(t *testing.T) {
	h, _, _ := startWithKnocks(t)
	// A saved older script (client_version 1) would drop the secret: none.
	for _, v := range []string{"1", "", "two", "1.9"} {
		if res, _ := redeemAs(t, h, v); res.Data.Knock != nil {
			t.Fatalf("client_version %q got a credential: %+v", v, res.Data.Knock)
		}
	}
	if l := listKnocks(t, h); len(l) != 0 {
		t.Fatalf("credentials stored for old clients: %+v", l)
	}

	// No helper at all, or a helper without knocking: enrollment works, no credential.
	plain := start(t)
	if res, _ := redeemAs(t, plain, "2"); res.Data.DeviceID == "" || res.Data.Knock != nil {
		t.Fatalf("no helper: %+v", res.Data)
	}
	noKnock, _ := startWithFirewall(t)
	if res, _ := redeemAs(t, noKnock, "2"); res.Data.DeviceID == "" || res.Data.Knock != nil {
		t.Fatalf("knocking off: %+v", res.Data)
	}
}

func TestAutoKnockCredentialIsGroupScoped(t *testing.T) {
	h, _, _ := startWithKnocks(t)
	var grp struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Ops"}, 201, &grp)
	res, _ := redeemAs(t, h, "2") // the default group, not Ops
	if res.Data.Knock == nil {
		t.Fatal("no credential")
	}
	var op struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{grp.Data.ID}}, 201, &op)
	opH := h.as(op.Data.ID)
	if l := listKnocks(t, opH); len(l) != 0 {
		t.Fatalf("an operator of another group sees the device's credential: %+v", l)
	}
	opH.do("DELETE", "/api/v1/firewall/knocks/"+res.Data.Knock.ID, nil, 403, nil)
	if l := listKnocks(t, h); len(l) != 1 {
		t.Fatalf("credential gone after a denied delete: %+v", l)
	}
}

// A typed device made permanent over SSH gets the credential in its install
// script; fetching the script again rotates it.
func TestInstallOverSSHCarriesAndRotatesTheAutoKnock(t *testing.T) {
	h, _, _ := startWithKnocks(t)
	sshReady(t, h) // the public SSH port is now the test listener's: the "tunnel" profile is the fallback
	enr := createCode(t, h, map[string]any{"name": "ada-mbp"})
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	c, err := sshDial(h, enr.Code, s)
	if err != nil {
		t.Fatal(err)
	}
	sayHello(t, c, "hello v1 os=macos host=ada-mbp", "22")
	c.Close()
	devID := getCode(t, h, enr.ID).Device
	if l := listKnocks(t, h); len(l) != 0 {
		t.Fatalf("a typed device (no watchdog) got a credential: %+v", l)
	}
	idRe := regexp.MustCompile(`(?m)^RH_KNOCK_ID='(kn_[a-z0-9]{8,32})'$`)
	secRe := regexp.MustCompile(`(?m)^RH_KNOCK_SECRET='([0-9a-f]{64})'$`)
	fetch := func() (string, string) {
		out, err := installCmd(h, devID, s, "install v1")
		if err != nil {
			t.Fatalf("install v1: %v", err)
		}
		id, sec := idRe.FindStringSubmatch(out), secRe.FindStringSubmatch(out)
		if id == nil || sec == nil || !strings.Contains(out, "RH_KNOCK_HOST='127.0.0.1'") || !strings.Contains(out, "RH_KNOCK_RANGE='64'") {
			t.Fatalf("install script lacks the knock credential")
		}
		return id[1], sec[1]
	}
	id1, sec1 := fetch()
	id2, sec2 := fetch()
	if id1 == id2 || sec1 == sec2 {
		t.Fatal("a second fetch did not rotate the credential")
	}
	l := listKnocks(t, h)
	if len(l) != 1 || l[0].ID != id2 || l[0].DeviceID != devID || !l[0].Auto {
		t.Fatalf("after rotation: %+v", l)
	}
	wantAudit(t, h, "firewall.knock_create", "knock:"+id2, 1)
	if !strings.Contains(auditDump(t, h), id1) { // "replaced": [id1]
		t.Error("the rotation does not name the replaced credential")
	}
}
