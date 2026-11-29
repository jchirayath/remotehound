package tunnel

// OnAuthFailure (the automatic bans' tunnel signal) observes refusals only:
// it never admits anything, fires once per failed handshake that had a
// refused credential, and stays silent for a correct key that policy refuses,
// for a later successful key, and for scans.
//
// @feature:firewall @feature:devices

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/model"
)

type failLog struct {
	mu    sync.Mutex
	ips   []string
	users []string
}

func (f *failLog) add(ip, user string) {
	f.mu.Lock()
	f.ips, f.users = append(f.ips, ip), append(f.users, user)
	f.mu.Unlock()
}
func (f *failLog) n() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.ips) }

func setupWithFailures(t *testing.T) (*Server, ssh.Signer, *fakeHooks, *failLog) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	sshPub, _ := ssh.NewPublicKey(pub)
	h := &fakeHooks{port: freePort(t), dev: &model.Device{Meta: model.Meta{ID: "dev_test01"}, Status: model.DeviceActive,
		PublicKey: string(ssh.MarshalAuthorizedKey(sshPub)), Services: []model.Service{{Kind: "ssh", RemotePort: 22}}}}
	fl := &failLog{}
	srv, err := New(Config{ListenAddr: "127.0.0.1:0", BindHost: "127.0.0.1", HostKeyPath: filepath.Join(t.TempDir(), "hk"), Hooks: h,
		Keepalive: time.Hour, OnAuthFailure: fl.add})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go srv.Serve(ctx) //nolint:errcheck // stops on cancel
	for srv.Addr() == nil {
		time.Sleep(5 * time.Millisecond)
	}
	return srv, signer, h, fl
}

// waitN waits briefly for the handshake goroutine to report.
func waitN(fl *failLog, want int) int {
	for i := 0; i < 100 && fl.n() < want; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(30 * time.Millisecond) // and nothing more arrives
	return fl.n()
}

func TestAuthFailureSignalIsDeniedPathOnly(t *testing.T) {
	srv, signer, h, fl := setupWithFailures(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	wrong, _ := ssh.NewSignerFromKey(other)

	// Wrong key and unknown device: refused (the signal admits nothing), one signal per handshake.
	if _, err := dial(t, srv, "dev_test01", wrong); err == nil {
		t.Fatal("wrong key accepted")
	}
	if got := waitN(fl, 1); got != 1 {
		t.Fatalf("signals after a wrong key: %d, want 1", got)
	}
	if _, err := dial(t, srv, "dev_nosuch", signer); err == nil {
		t.Fatal("unknown device accepted")
	}
	if got := waitN(fl, 2); got != 2 || fl.ips[1] != "127.0.0.1" || fl.users[0] != "dev_test01" || fl.users[1] != "dev_nosuch" {
		t.Fatalf("signals after an unknown device: %v", fl.ips)
	}

	// The right key: logs in, no signal.
	c, err := dial(t, srv, "dev_test01", signer)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	// A wrong key offered first, then the right one (an agent with several keys): logs in, no signal.
	c, err = ssh.Dial("tcp", srv.Addr().String(), &ssh.ClientConfig{User: "dev_test01", Auth: []ssh.AuthMethod{ssh.PublicKeys(wrong, signer)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: ssh.FixedHostKey(srv.HostKey()), Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if got := waitN(fl, 3); got != 2 {
		t.Fatalf("a successful login raised a failure signal: %v", fl.ips)
	}

	// A disabled device with its own key is still refused, but that is policy, not a guess: no signal.
	h.mu.Lock()
	h.dev.Status = model.DeviceDisabled
	h.mu.Unlock()
	if _, err := dial(t, srv, "dev_test01", signer); err == nil {
		t.Fatal("disabled device accepted")
	}
	// ...while a wrong key for the disabled device is a failure.
	if _, err := dial(t, srv, "dev_test01", wrong); err == nil {
		t.Fatal("wrong key for a disabled device accepted")
	}
	if got := waitN(fl, 3); got != 3 {
		t.Fatalf("signals around a disabled device: %v, want exactly the wrong-key one", fl.ips)
	}

	// An install login for the disabled device with its own key: policy, no signal.
	if _, err := dial(t, srv, "dev_test01+install", signer); err == nil {
		t.Fatal("install login for a disabled device accepted")
	}
	if got := waitN(fl, 4); got != 3 {
		t.Fatalf("a disabled device's install login raised a failure signal: %v", fl.ips)
	}

	// A scanner that connects and leaves sends nothing.
	nc, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	nc.Close()
	if got := waitN(fl, 4); got != 3 {
		t.Fatalf("a scan raised a failure signal: %v", fl.ips)
	}
	srv.codeMu.Lock()
	left := len(srv.denied)
	srv.codeMu.Unlock()
	if left != 0 {
		t.Fatalf("%d handshake records left behind", left)
	}
}
