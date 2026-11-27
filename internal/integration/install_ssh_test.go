package integration

// Making a typed device permanent without HTTPS, end to end through the real
// app: typed ECDSA enrolment (older Mac) → `<id>+install` fetches the install
// script over SSH → the watchdog's `agent v1` makes it a script device.
//
// @kind:integration
// @feature:enroll @feature:devices

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/model"
)

func TestTypedOlderMacBecomesPermanentOverSSH(t *testing.T) {
	h := start(t)
	sshReady(t, h)
	enr := createCode(t, h, map[string]any{"name": "ada-old-mbp", "expected_os": "macos"})
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer, _ := ssh.NewSignerFromKey(k)
	dial := func(user string) (*ssh.Client, error) {
		return ssh.Dial("tcp", h.app.Tunnel.Addr().String(), &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyAlgorithms: []string{ssh.KeyAlgoECDSA256}, HostKeyCallback: ssh.FixedHostKey(h.app.Tunnel.LegacyHostKey()), Timeout: 3 * time.Second})
	}
	c, err := dial(enr.Code)
	if err != nil {
		t.Fatal(err)
	}
	text := sayHello(t, c, "hello v1 os=macos host=ada-old-mbp", "22", "5900")
	devID := getCode(t, h, enr.ID).Device
	// The typed window offers the install command, and so does the device page.
	if !strings.Contains(text, "To stay connected after a restart") || !strings.Contains(text, devID+"+install@127.0.0.1 install v1 | sudo sh") {
		t.Fatalf("hello text: %q", text)
	}
	var view struct {
		Data struct {
			Transport      string `json:"transport"`
			InstallCommand string `json:"install_command"`
		}
	}
	h.do("GET", "/api/v1/devices/"+devID, nil, 200, &view)
	if !strings.Contains(view.Data.InstallCommand, "/id_ecdsa ") || !strings.Contains(view.Data.InstallCommand, devID+"+install@") {
		t.Fatalf("device page install command: %q", view.Data.InstallCommand)
	}

	// Denied before the fetch: the watchdog's agent v1 from a typed device.
	for i := 0; i < 100 && h.app.Tunnel.Online(devID); i++ {
		c.Close()
		time.Sleep(10 * time.Millisecond)
	}
	early, err := dial(devID)
	if err != nil {
		t.Fatal(err)
	}
	s0, _ := early.NewSession()
	if err := s0.Start("agent v1 os=macos ver=1"); err == nil {
		t.Fatal("agent v1 accepted before the install script was fetched")
	}
	early.Close()
	wantAudit(t, h, "device.install", "device:"+devID, 1) // the denied promote

	// The typed tunnel is live again while the install script is fetched: it stays.
	typed, err := dial(devID)
	if err != nil {
		t.Fatal(err)
	}
	defer typed.Close()
	sayHello(t, typed, "hello v1", "22")
	code := h.app.Tunnel.ConnectionCode(devID)
	ic, err := dial(devID + "+install")
	if err != nil {
		t.Fatalf("install login refused: %v", err)
	}
	s1, _ := ic.NewSession()
	out, _ := s1.StdoutPipe()
	if err := s1.Start("install v1"); err != nil {
		t.Fatal(err)
	}
	script, _ := io.ReadAll(out)
	if err := s1.Wait(); err != nil {
		t.Fatalf("install exit: %v", err)
	}
	ic.Close()
	legacy := h.app.Tunnel.LegacyKnownHostsLine("127.0.0.1", 0)
	legacyKey := legacy[strings.IndexByte(legacy, ' ')+1:]
	for _, want := range []string{"#!/bin/sh", "RH_ADOPT_ID='" + devID + "'", "RH_ADOPT_KEY='id_ecdsa'", legacyKey, "RH_ADOPT_FWD='22:localhost:22 5900:localhost:5900'"} {
		if !strings.Contains(string(script), want) {
			t.Errorf("install script lacks %q", want)
		}
	}
	if h.app.Tunnel.ConnectionCode(devID) != code {
		t.Error("fetching the install script replaced the live typed tunnel")
	}
	if d := deviceOf(t, h, devID); d.InstallFetchedAt == nil || d.Transport != model.TransportManual {
		t.Fatalf("after fetch: %+v", d)
	}

	// The script binds its fresh root-owned key with the typed key; the typed
	// key (it lives in the user's home) stops working.
	fresh, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootKey, _ := ssh.NewSignerFromKey(fresh)
	if out, err := installCmd(h, devID, signer, "rekey v1 "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rootKey.PublicKey())))); err != nil || strings.TrimSpace(out) != "ok" {
		t.Fatalf("rekey: %q %v", out, err)
	}
	if d := deviceOf(t, h, devID); d.InstallRekeyedAt == nil || d.KeyFingerprint != ssh.FingerprintSHA256(rootKey.PublicKey()) {
		t.Fatalf("after rekey: %+v", d)
	}
	if c, err := dial(devID); err == nil {
		c.Close()
		t.Fatal("the typed key still logs in after the rekey")
	}
	view.Data.InstallCommand = ""
	h.do("GET", "/api/v1/devices/"+devID, nil, 200, &view)
	if view.Data.InstallCommand != "" {
		t.Fatalf("the device page still offers the install command after the rekey: %q", view.Data.InstallCommand)
	}
	// The installed watchdog logs in with the new key: the device becomes a script device.
	signer = rootKey
	wd, err := dial(devID)
	if err != nil {
		t.Fatal(err)
	}
	defer wd.Close()
	s2, _ := wd.NewSession()
	o2, _ := s2.StdoutPipe()
	if err := s2.Start("agent v1 os=macos ver=1 services=ssh:22,vnc:5900 model=MacBookPro11,1"); err != nil {
		t.Fatalf("agent v1 refused after install: %v", err)
	}
	line := make([]byte, 64)
	n, _ := o2.Read(line)
	if !strings.HasPrefix(string(line[:n]), "ok "+devID) {
		t.Fatalf("control line %q", line[:n])
	}
	if d := deviceOf(t, h, devID); d.Transport != model.TransportScript {
		t.Fatalf("transport after the watchdog's login: %s", d.Transport)
	}
	view.Data.Transport, view.Data.InstallCommand = "", "" // omitempty: a missing field keeps the old value
	h.do("GET", "/api/v1/devices/"+devID, nil, 200, &view)
	if view.Data.Transport != model.TransportScript || view.Data.InstallCommand != "" {
		t.Fatalf("view after promotion: %+v", view.Data)
	}
	wantAudit(t, h, "device.install", "device:"+devID, 4) // denied promote, fetch, rekey, promote
	// A script device fetches no second install script.
	ic2, err := dial(devID + "+install")
	if err != nil {
		t.Fatal(err)
	}
	defer ic2.Close()
	s3, _ := ic2.NewSession()
	o3, _ := s3.StdoutPipe()
	_ = s3.Start("install v1")
	again, _ := io.ReadAll(o3)
	if s3.Wait() == nil || strings.Contains(string(again), "#!/bin/sh") {
		t.Fatalf("a script device got an install script: %q", again)
	}
	// Nor can it rekey again.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	another, _ := ssh.NewSignerFromKey(priv)
	if _, err := installCmd(h, devID, rootKey, "rekey v1 "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(another.PublicKey())))); err == nil {
		t.Fatal("a promoted device was rekeyed")
	}
}

// installCmd runs one command on a `<id>+install` login with key s.
func installCmd(h *harness, devID string, s ssh.Signer, cmd string) (string, error) {
	c, err := ssh.Dial("tcp", h.app.Tunnel.Addr().String(), &ssh.ClientConfig{User: devID + "+install", Auth: []ssh.AuthMethod{ssh.PublicKeys(s)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: ssh.FixedHostKey(h.app.Tunnel.HostKey()), Timeout: 3 * time.Second})
	if err != nil {
		return "", err
	}
	defer c.Close()
	sess, err := c.NewSession()
	if err != nil {
		return "", err
	}
	out, _ := sess.StdoutPipe()
	if err := sess.Start(cmd); err != nil {
		return "", err
	}
	b, _ := io.ReadAll(out)
	return string(b), sess.Wait()
}

// Denied: what the real enroller refuses on an install login.
func TestInstallLoginRefusals(t *testing.T) {
	h := start(t)
	sshReady(t, h)
	typedDevice := func(osName string) (string, ssh.Signer) {
		enr := createCode(t, h, map[string]any{"name": "box-" + osName})
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		s, _ := ssh.NewSignerFromKey(priv)
		c, err := sshDial(h, enr.Code, s)
		if err != nil {
			t.Fatal(err)
		}
		sayHello(t, c, "hello v1 os="+osName+" host=box-"+osName, "22")
		c.Close()
		return getCode(t, h, enr.ID).Device, s
	}
	win, winKey := typedDevice("windows")
	if out, err := installCmd(h, win, winKey, "install v1"); err == nil || strings.Contains(out, "#!/bin/sh") {
		t.Errorf("a Windows device got an install script: %q", out)
	}
	mac, macKey := typedDevice("macos")
	// Rekey before any fetch.
	_, priv2, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(priv2)
	rekey := func(s ssh.Signer) string {
		return "rekey v1 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	}
	if _, err := installCmd(h, mac, macKey, rekey(other)); err == nil {
		t.Error("rekey accepted before the install script was fetched")
	}
	if _, err := installCmd(h, mac, macKey, "install v1"); err != nil {
		t.Fatal(err)
	}
	// The rekey must follow the fetch within the hour.
	stale := time.Now().UTC().Add(-2 * time.Hour)
	if err := h.app.Store.Update(func(x *model.State) error { x.Devices[mac].InstallFetchedAt = &stale; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := installCmd(h, mac, macKey, rekey(other)); err == nil {
		t.Error("rekey accepted two hours after the fetch")
	}
	if _, err := installCmd(h, mac, macKey, "install v1"); err != nil {
		t.Fatal(err)
	}
	// Rekey to a key another device holds (the Windows one), or to its own key.
	for name, k := range map[string]ssh.Signer{"another device's key": winKey, "its own key": macKey} {
		if _, err := installCmd(h, mac, macKey, rekey(k)); err == nil {
			t.Errorf("rekey to %s accepted", name)
		}
	}
	// A disabled device cannot even log in.
	var st struct {
		Data struct {
			ETag string `json:"etag"`
		}
	}
	h.do("GET", "/api/v1/devices/"+mac, nil, 200, &st)
	h.do("POST", "/api/v1/devices/"+mac+"/disable", nil, 200, nil, "If-Match", st.Data.ETag)
	if _, err := installCmd(h, mac, macKey, rekey(other)); err == nil {
		t.Error("install login accepted for a disabled device")
	}
}
