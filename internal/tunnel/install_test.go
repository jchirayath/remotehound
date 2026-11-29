package tunnel

// Making a typed device permanent without HTTPS: `<device>+install` logs in
// with the device's key and runs ONE command — `install v1` (the install
// script) or `rekey v1 <key>` (bind the fresh root-owned key the script made,
// retiring the typed key). It is never registered as the device's tunnel. A
// typed device may switch to the watchdog (`agent v1`) only after the rekey.
//
// @feature:enroll @feature:devices

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/model"
)

const fakeInstallScript = "#!/bin/sh\necho install dev_test01\n"

// runInstall runs cmd on a fresh `user` login and returns stdout and the
// error of the dial, the exec or the exit status.
func runInstall(t *testing.T, srv *Server, user string, signer ssh.Signer, cmd string) (string, error) {
	t.Helper()
	c, err := dial(t, srv, user, signer)
	if err != nil {
		return "", err
	}
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		return "", err
	}
	out, _ := s.StdoutPipe()
	if err := s.Start(cmd); err != nil {
		return "", err
	}
	b, _ := io.ReadAll(io.LimitReader(out, 1<<20))
	return string(b), s.Wait()
}

func setupInstall(t *testing.T) (*Server, ssh.Signer, *fakeHooks, *fakeEnroller) {
	t.Helper()
	srv, signer, h := setup(t)
	h.dev.Transport, h.dev.OS = model.TransportManual, "macos"
	e := &fakeEnroller{h: h, codes: map[string]CodeInfo{}}
	srv.SetEnroller(e)
	return srv, signer, h, e
}

func rekeyCmd(s ssh.Signer) string {
	return "rekey v1 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

func TestInstallLoginServesScriptAndLeavesTheTunnelAlone(t *testing.T) {
	srv, signer, h, _ := setupInstall(t)
	live, err := dial(t, srv, "dev_test01", signer)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	hello(t, live, "hello v1 os=Darwin")
	code := srv.ConnectionCode("dev_test01")
	if code == "" {
		t.Fatal("typed tunnel not live")
	}
	got, err := runInstall(t, srv, "dev_test01+install", signer, "install v1")
	if err != nil || got != fakeInstallScript {
		t.Fatalf("install = %q, %v", got, err)
	}
	if srv.ConnectionCode("dev_test01") != code {
		t.Fatal("the install login replaced the live typed tunnel")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.installFetched {
		t.Fatal("install fetch not recorded")
	}
}

// The script's fresh root-owned key replaces the typed key, which lived in the
// user's home: after the rekey only the new key logs in.
func TestRekeyRetiresTheTypedKey(t *testing.T) {
	srv, typedKey, _, _ := setupInstall(t)
	fresh := newSigner(t)
	if _, err := runInstall(t, srv, "dev_test01+install", typedKey, rekeyCmd(fresh)); err == nil {
		t.Fatal("rekey accepted before the install script was fetched")
	}
	if _, err := runInstall(t, srv, "dev_test01+install", typedKey, "install v1"); err != nil {
		t.Fatal(err)
	}
	// Only ed25519 / RSA 2048+ keys, well formed.
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 1024) // #nosec G403 -- the weak key under test
	for name, k := range map[string]any{"ecdsa-p256": p256, "rsa-1024": rk} {
		s, _ := ssh.NewSignerFromKey(k)
		if _, err := runInstall(t, srv, "dev_test01+install", typedKey, rekeyCmd(s)); err == nil {
			t.Errorf("rekey to a %s key accepted", name)
		}
	}
	for _, bad := range []string{"rekey v1", "rekey v1 ssh-ed25519", "rekey v1 ssh-ed25519 AAAA!!", "rekey v1 ssh-ed25519 AAAA x y", "rekey v2 " + rekeyCmd(fresh)[9:]} {
		if _, err := runInstall(t, srv, "dev_test01+install", typedKey, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if out, err := runInstall(t, srv, "dev_test01+install", typedKey, rekeyCmd(fresh)); err != nil || strings.TrimSpace(out) != "ok" {
		t.Fatalf("rekey = %q, %v", out, err)
	}
	if c, err := dial(t, srv, "dev_test01", typedKey); err == nil {
		c.Close()
		t.Fatal("the typed key still logs in after the rekey")
	}
	c, err := dial(t, srv, "dev_test01", fresh)
	if err != nil {
		t.Fatalf("the new key cannot log in: %v", err)
	}
	c.Close()
}

func TestInstallLoginDeniedPaths(t *testing.T) {
	srv, signer, h, _ := setupInstall(t)
	if c, err := dial(t, srv, "dev_test01+install", newSigner(t)); err == nil {
		c.Close()
		t.Error("install login with another key accepted")
	}
	// Each command on its own login: anything but install v1 / rekey v1 is refused.
	for _, cmd := range []string{"hello v1", "agent v1 os=macos", "install v2", "install v1 x", "sh -c id", "rekey"} {
		if out, err := runInstall(t, srv, "dev_test01+install", signer, cmd); err == nil || out != "" {
			t.Errorf("%q accepted on an install login: %q", cmd, out)
		}
	}
	c, err := dial(t, srv, "dev_test01+install", signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Listen("tcp", "localhost:22"); err == nil {
		t.Error("remote forward accepted on an install login")
	}
	s, _ := c.NewSession()
	if err := s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
		t.Error("pty accepted on an install login")
	}
	if err := s.Shell(); err == nil {
		t.Error("shell accepted on an install login")
	}
	if _, err := c.NewSession(); err == nil {
		t.Error("a second session accepted on an install login")
	}
	c.Close()
	if srv.Online("dev_test01") {
		t.Error("an install login made the device online")
	}
	// Refused by the enroller (script, attended devices): nothing is served.
	for _, tr := range []string{model.TransportScript, model.TransportAttended} {
		h.mu.Lock()
		h.dev.Transport = tr
		h.mu.Unlock()
		if out, err := runInstall(t, srv, "dev_test01+install", signer, "install v1"); err == nil || strings.Contains(out, "#!/bin/sh") {
			t.Errorf("%s device got an install script: %q %v", tr, out, err)
		}
	}
	// Disabled devices are refused at login, like any device login.
	h.mu.Lock()
	h.dev.Transport, h.dev.Status = model.TransportManual, model.DeviceDisabled
	h.mu.Unlock()
	if c, err := dial(t, srv, "dev_test01+install", signer); err == nil {
		c.Close()
		t.Error("install login for a disabled device accepted")
	}
	// Junk around the suffix is no device.
	for _, user := range []string{"dev_test01+install+install", "+install", "dev_test01+other", "DEV_TEST01+install", "dev_nosuch1+install", "p3rsst+install"} {
		if c, err := dial(t, srv, user, signer); err == nil {
			c.Close()
			t.Errorf("user %q accepted", user)
		}
	}
}

// One install login per device at a time, each with a time limit.
func TestInstallLoginsAreBounded(t *testing.T) {
	srv, signer, _, _ := setupInstall(t)
	srv.installTimeout = 300 * time.Millisecond
	idle, err := dial(t, srv, "dev_test01+install", signer)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	if out, err := runInstall(t, srv, "dev_test01+install", signer, "install v1"); err == nil {
		t.Errorf("a second concurrent install login was served: %q", out)
	}
	done := make(chan struct{})
	go func() { _ = idle.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("an idle install login outlived its time limit")
	}
	if _, err := runInstall(t, srv, "dev_test01+install", signer, "install v1"); err != nil {
		t.Fatalf("install refused after the idle login ended: %v", err)
	}
}

func TestAgentPromotesATypedDeviceOnlyAfterTheRekey(t *testing.T) {
	srv, typedKey, h, _ := setupInstall(t)
	tryAgent := func(s ssh.Signer, cmd string) (string, error) {
		c, err := dial(t, srv, "dev_test01", s)
		if err != nil {
			return "", err
		}
		defer c.Close()
		sess, _ := c.NewSession()
		out, _ := sess.StdoutPipe()
		if err := sess.Start(cmd); err != nil {
			return "", err
		}
		line := make([]byte, 64)
		n, _ := out.Read(line)
		return string(line[:n]), nil
	}
	if _, err := tryAgent(typedKey, "agent v1 os=macos"); err == nil {
		t.Fatal("agent v1 accepted from a typed device that never installed")
	}
	if _, err := runInstall(t, srv, "dev_test01+install", typedKey, "install v1"); err != nil {
		t.Fatal(err)
	}
	if _, err := tryAgent(typedKey, "agent v1 os=macos"); err == nil {
		t.Fatal("agent v1 accepted after the fetch but before the rekey")
	}
	fresh := newSigner(t)
	if _, err := runInstall(t, srv, "dev_test01+install", typedKey, rekeyCmd(fresh)); err != nil {
		t.Fatal(err)
	}
	// A malformed agent command does not promote.
	if _, err := tryAgent(fresh, "agent v2 os=macos"); err == nil {
		t.Fatal("malformed agent command accepted")
	}
	h.mu.Lock()
	tr := h.dev.Transport
	h.mu.Unlock()
	if tr != model.TransportManual {
		t.Fatalf("a malformed agent command promoted the device (%s)", tr)
	}
	line, err := tryAgent(fresh, "agent v1 os=macos ver=1 services=ssh:22")
	if err != nil || !strings.HasPrefix(line, "ok dev_test01") {
		t.Fatalf("agent v1 after the rekey: %q %v", line, err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dev.Transport != model.TransportScript {
		t.Fatalf("transport = %s, want %s", h.dev.Transport, model.TransportScript)
	}
}

// A connection made with the typed key before the rekey (the typed tunnel, or
// anything else that held that key) is closed after a grace period unless the
// installed watchdog has replaced it by then.
func TestOldKeyTunnelIsClosedAfterTheRekey(t *testing.T) {
	srv, typedKey, _, _ := setupInstall(t)
	srv.rekeyGrace = 300 * time.Millisecond
	old, err := dial(t, srv, "dev_test01", typedKey)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	hello(t, old, "hello v1 os=Darwin")
	if _, err := runInstall(t, srv, "dev_test01+install", typedKey, "install v1"); err != nil {
		t.Fatal(err)
	}
	if _, err := runInstall(t, srv, "dev_test01+install", typedKey, rekeyCmd(newSigner(t))); err != nil {
		t.Fatal(err)
	}
	if !srv.Online("dev_test01") {
		t.Fatal("the typed tunnel was cut at the rekey (it must last until the watchdog or the grace period)")
	}
	for i := 0; i < 100 && srv.Online("dev_test01"); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if srv.Online("dev_test01") {
		t.Fatal("the old-key tunnel outlived the grace period")
	}
}

func TestWatchdogTunnelSurvivesTheRekeyGrace(t *testing.T) {
	srv, typedKey, _, _ := setupInstall(t)
	srv.rekeyGrace = 300 * time.Millisecond
	old, _ := dial(t, srv, "dev_test01", typedKey)
	defer old.Close()
	hello(t, old, "hello v1 os=Darwin")
	fresh := newSigner(t)
	if _, err := runInstall(t, srv, "dev_test01+install", typedKey, "install v1"); err != nil {
		t.Fatal(err)
	}
	if _, err := runInstall(t, srv, "dev_test01+install", typedKey, rekeyCmd(fresh)); err != nil {
		t.Fatal(err)
	}
	wd, err := dial(t, srv, "dev_test01", fresh)
	if err != nil {
		t.Fatal(err)
	}
	defer wd.Close()
	s, _ := wd.NewSession()
	if err := s.Start("agent v1 os=macos ver=1"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if !srv.Online("dev_test01") {
		t.Fatal("the grace timer closed the installed watchdog's tunnel")
	}
}

// A connection that logged in with the typed key before the rekey, and kept
// its one command for later, cannot promote the device afterwards: promotion
// needs the key the rekey bound.
func TestOldKeyConnectionCannotPromote(t *testing.T) {
	srv, typedKey, h, _ := setupInstall(t)
	early, err := dial(t, srv, "dev_test01", typedKey) // no command yet
	if err != nil {
		t.Fatal(err)
	}
	defer early.Close()
	if _, err := runInstall(t, srv, "dev_test01+install", typedKey, "install v1"); err != nil {
		t.Fatal(err)
	}
	if _, err := runInstall(t, srv, "dev_test01+install", typedKey, rekeyCmd(newSigner(t))); err != nil {
		t.Fatal(err)
	}
	s, _ := early.NewSession()
	if err := s.Start("agent v1 os=macos ver=1"); err == nil {
		t.Fatal("a connection authenticated with the retired key promoted the device")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dev.Transport != model.TransportManual {
		t.Fatalf("transport = %s", h.dev.Transport)
	}
}

// The enroller can be absent (code logins disabled): no install either.
func TestInstallNeedsAnEnroller(t *testing.T) {
	srv, signer, h := setup(t)
	h.dev.Transport = model.TransportManual
	if out, err := runInstall(t, srv, "dev_test01+install", signer, "install v1"); err == nil {
		t.Fatalf("install without an enroller: %q", out)
	}
}
