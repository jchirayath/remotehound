package integration

// Reinstalling the client in place (ADR-0019): opened on the device's page,
// fetched with the device's own key, same entry and same saved logins.
//
// @kind:integration
// @feature:enroll @feature:devices

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/model"
)

type reinstallAnswer struct {
	Data struct {
		Command   string    `json:"command"`
		User      string    `json:"user"`
		ExpiresAt time.Time `json:"expires_at"`
	}
}

// scriptDevice redeems a code as the install script does; it returns the
// device, its key and the pin line.
func scriptDevice(t *testing.T, h *harness, grp, osName, scope string) (string, ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	enr := createCode(t, h, map[string]any{"name": "box-" + osName + scope, "group_id": grp})
	var res struct {
		Data struct {
			DeviceID string `json:"device_id"`
			Known    string `json:"known_hosts_line"`
		}
	}
	h.do("POST", "/api/v1/enroll", map[string]any{"code": enr.Code, "public_key": string(ssh.MarshalAuthorizedKey(sp)), "hostname": "box",
		"os": osName, "client_version": "11", "install_scope": scope, "install_user": map[string]string{"user": "ada"}[scope],
		"services": []map[string]any{{"kind": "ssh", "remote_port": 22}}}, 201, &res)
	return res.Data.DeviceID, priv, res.Data.Known
}

func TestReinstallKeepsTheEntryAndItsLogins(t *testing.T) {
	h := start(t)
	sshReady(t, h)
	grp := newGroup(t, h, "Lab")
	id, priv, known := scriptDevice(t, h, grp, "linux", "system")
	signer, _ := ssh.NewSignerFromKey(priv)
	op := person(h, "op@example.com", "operator", grp)
	saveLogin(op, id, "ssh", "ada", "x-"+id)
	before := deviceOf(t, h, id)

	// Not opened: the key alone fetches nothing.
	if out, err := installCmd(h, id, signer, "install v1"); err == nil || out != "" {
		t.Fatalf("install script served with no reinstall open: %q", out)
	}
	var r reinstallAnswer
	op.do("POST", "/api/v1/devices/"+id+"/reinstall", nil, 200, &r)
	if !strings.HasPrefix(r.Data.Command, `sudo sh -c '(cd "/etc/remotehound" `) || r.Data.User != "" || time.Until(r.Data.ExpiresAt) > time.Hour {
		t.Fatalf("answer: %+v", r.Data)
	}

	// The machine: only the key and the pin are left; the client is broken.
	root := t.TempDir()
	dir := filepath.Join(root, "remotehound")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	key := string(pem.EncodeToMemory(block))
	for name, body := range map[string]string{"id_ed25519": key, "known_hosts": known + "\n", "tunnel.sh": "broken", "device.conf": "broken"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The command as shown, with the test folder for the system one and no sudo.
	cmd := strings.Replace(strings.TrimPrefix(r.Data.Command, "sudo "), "/etc/remotehound", dir, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "/bin/sh", "-c", cmd)
	c.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + root, "RH_TEST_MODE=1", "RH_TEST_DIR=" + root, "RH_TEST_SERVICES=ssh:22"}
	out, err := c.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Keeping this device's key") {
		t.Fatalf("reinstall: %v\n%s", err, out)
	}
	// Only the declared forward: the server refuses any other, and one refusal ends the watchdog's connection.
	if b, _ := os.ReadFile(filepath.Join(dir, "device.conf")); !strings.Contains(string(b), "RH_DEVICE_ID="+id+"\n") ||
		!strings.Contains(string(b), "RH_FORWARDS=22:localhost:22\n") || !strings.Contains(string(b), "RH_SERVICES=ssh:22\n") {
		t.Errorf("device.conf: %s", b)
	}
	// The rewritten watchdog really comes up, with real ssh.
	wctx, stop := context.WithCancel(context.Background())
	wd := exec.CommandContext(wctx, "/bin/sh", filepath.Join(dir, "tunnel.sh"))
	wd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + root}
	wd.Cancel = func() error { return wd.Process.Signal(syscall.SIGTERM) }
	wd.WaitDelay = 5 * time.Second
	if err := wd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stop(); _ = wd.Wait() }()
	for i := 0; i < 200 && !h.app.Tunnel.Online(id); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if !h.app.Tunnel.Online(id) {
		b, _ := os.ReadFile(filepath.Join(dir, "tunnel.log"))
		t.Fatalf("the reinstalled client did not connect:\n%s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "tunnel.sh")); !strings.HasPrefix(string(b), "#!/bin/sh") {
		t.Errorf("tunnel.sh was not rewritten: %.60s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "id_ed25519")); string(b) != key {
		t.Error("the key changed")
	}

	// Same entry, same key, same login; the key gained no way to bind another.
	d := deviceOf(t, h, id)
	if d.KeyFingerprint != before.KeyFingerprint || d.InstallFetchedAt != nil || d.Transport != model.TransportScript {
		t.Errorf("after: %+v", d)
	}
	var creds struct {
		Data []struct {
			DeviceID string `json:"device_id"`
		}
	}
	op.do("GET", "/api/v1/me/credentials", nil, 200, &creds)
	if len(creds.Data) != 1 || creds.Data[0].DeviceID != id {
		t.Errorf("saved logins: %+v", creds.Data)
	}
	_, p2, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(p2)
	if _, err := installCmd(h, id, signer, "rekey v1 "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(other.PublicKey())))); err == nil {
		t.Error("a reinstall let the key bind another key")
	}
	if _, err := installCmd(h, id, other, "install v1"); err == nil {
		t.Error("another key fetched the install script")
	}
	// The reinstalled client connected: the window closed without waiting for the hour.
	// Online comes before the agent line's store update, so wait for it.
	for i := 0; i < 200 && d.ReinstallUntil != nil; i++ {
		time.Sleep(20 * time.Millisecond)
		d = deviceOf(t, h, id)
	}
	if d.ReinstallUntil != nil {
		t.Errorf("the window is still open after the reinstalled client connected: %v", d.ReinstallUntil)
	}
	if out, err := installCmd(h, id, signer, "install v1"); err == nil || out != "" {
		t.Error("install script served after the reinstalled client connected")
	}
	wantAudit(t, h, "device.reinstall", "device:"+id, 2) // opened, closed
}

// The window closes when the device connects after fetching the script, or
// after the hour. A connection before any fetch (a machine just switched on, a
// healthy client) leaves it open, and the script may be fetched again.
func TestReinstallWindowCloses(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Lab")
	dev := enrollTaskDevice(t, h, grp, "box", "")
	path := "/api/v1/devices/" + dev.id + "/reinstall"
	h.do("POST", path, nil, 200, nil)

	dev.connect(t, h, "agent v2 os=linux tasks=catalog")
	if deviceOf(t, h, dev.id).ReinstallUntil == nil {
		t.Fatal("a connection before any fetch closed the window")
	}
	for range 2 { // a run that stopped half way can be repeated
		if out, err := installCmd(h, dev.id, dev.signer, "install v1"); err != nil || out == "" {
			t.Fatalf("fetch while open: %v", err)
		}
	}
	dev.client.Close()
	dev.connect(t, h, "agent v2 os=linux tasks=catalog")
	if deviceOf(t, h, dev.id).ReinstallUntil != nil {
		t.Fatal("the window stayed open after the device connected with the fetched script")
	}
	if out, err := installCmd(h, dev.id, dev.signer, "install v1"); err == nil || out != "" {
		t.Error("install script served after the window closed")
	}

	// Opened again, fetched, never finished: the hour still ends it.
	h.do("POST", path, nil, 200, nil)
	if _, err := installCmd(h, dev.id, dev.signer, "install v1"); err != nil {
		t.Fatal(err)
	}
	past := time.Now().UTC().Add(-time.Second)
	if err := h.app.Store.Update(func(x *model.State) error { x.Devices[dev.id].ReinstallUntil = &past; return nil }); err != nil {
		t.Fatal(err)
	}
	if out, err := installCmd(h, dev.id, dev.signer, "install v1"); err == nil || out != "" {
		t.Error("install script served after the hour")
	}
	wantAudit(t, h, "device.reinstall", "device:"+dev.id, 3) // opened, closed, opened
}

// A reinstall that is never finished must not leave the device with a dead
// knock credential: every fetch hands out the one it already has.
func TestReinstallKeepsTheKnockCredential(t *testing.T) {
	h, _, _ := startWithKnocks(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	signer, _ := ssh.NewSignerFromKey(priv)
	var res redeemAnswer
	h.do("POST", "/api/v1/enroll", map[string]any{"code": newCode(t, h), "public_key": string(ssh.MarshalAuthorizedKey(sp)), "hostname": "box",
		"os": "linux", "client_version": "11", "services": []map[string]any{{"kind": "ssh", "remote_port": 22}}}, 201, &res)
	id, k := res.Data.DeviceID, res.Data.Knock
	if k == nil {
		t.Fatal("no knock credential at enrollment")
	}
	h.do("POST", "/api/v1/devices/"+id+"/reinstall", nil, 200, nil)
	for range 2 {
		out, err := installCmd(h, id, signer, "install v1")
		if err != nil || !strings.Contains(out, "RH_KNOCK_ID='"+k.ID+"'") || !strings.Contains(out, "RH_KNOCK_SECRET='"+k.Secret+"'") {
			t.Fatalf("the script does not carry the device's own credential (%v)", err)
		}
	}
	if l := listKnocks(t, h); len(l) != 1 || l[0].ID != k.ID {
		t.Fatalf("credentials: %+v", l)
	}
	if strings.Contains(auditDump(t, h), k.Secret) {
		t.Fatal("the secret is in the audit log")
	}
}

func TestReinstallRefusals(t *testing.T) {
	h := start(t)
	sshReady(t, h)
	grp := newGroup(t, h, "Lab")
	id, priv, _ := scriptDevice(t, h, grp, "macos", "user")
	path := "/api/v1/devices/" + id + "/reinstall"
	person(h, "viewer@example.com", "viewer", grp).do("POST", path, nil, 403, nil)
	person(h, "out@example.com", "operator", newGroup(t, h, "Other")).do("POST", path, nil, 404, nil)
	if d := deviceOf(t, h, id); d.ReinstallUntil != nil {
		t.Fatal("a refused request opened the reinstall")
	}

	// A per-user install: no sudo, and it says whose account.
	var r reinstallAnswer
	h.do("POST", path, nil, 200, &r)
	if !strings.HasPrefix(r.Data.Command, `sh -c '(cd "$HOME/Library/Application Support/RemoteHound" `) || r.Data.User != "ada" {
		t.Errorf("answer: %+v", r.Data)
	}

	// A device that never said how it is installed: both commands.
	unknown, _, _ := scriptDevice(t, h, grp, "linux", "")
	var u struct {
		Data struct {
			Command     string `json:"command"`
			UserCommand string `json:"user_command"`
		}
	}
	h.do("POST", "/api/v1/devices/"+unknown+"/reinstall", nil, 200, &u)
	if !strings.HasPrefix(u.Data.Command, "sudo sh ") || !strings.HasPrefix(u.Data.UserCommand, `sh -c '(cd "$HOME/.config/remotehound" `) {
		t.Errorf("unknown scope: %+v", u.Data)
	}

	win, _, _ := scriptDevice(t, h, grp, "windows", "system")
	if st, b := h.call("POST", "/api/v1/devices/"+win+"/reinstall", nil); st != 409 || code(b) != "REINSTALL_UNSUPPORTED" {
		t.Errorf("Windows: %d %v", st, b)
	}
	// Disabled while open: nothing is served, and it cannot be opened again.
	h.do("POST", "/api/v1/devices/"+id+"/disable", nil, 200, nil)
	signer, _ := ssh.NewSignerFromKey(priv)
	if out, err := installCmd(h, id, signer, "install v1"); err == nil || out != "" {
		t.Error("install script served to a disabled device")
	}
	if st, b := h.call("POST", path, nil); st != 409 || code(b) != "DEVICE_DISABLED" {
		t.Errorf("disabled: %d %v", st, b)
	}
}
