package tunnel

// Country rules on the tunnel (ADR-0014): Config.Admit can only refuse, it
// refuses before the SSH handshake (no banner, no key check, no ban signal),
// and a tunnel that is already open is not cut when the answer changes.
//
// @feature:devices @feature:settings

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestAdmitRefusesBeforeTheHandshake(t *testing.T) {
	var refuse atomic.Bool
	var asked atomic.Int32
	var signals atomic.Int32
	srv, signer, _ := setupWith(t, func(c *Config) {
		c.OnAuthFailure = func(string, string) { signals.Add(1) }
		c.Admit = func(ip string) bool {
			asked.Add(1)
			if ip != "127.0.0.1" {
				t.Errorf("Admit got %q", ip)
			}
			return !refuse.Load()
		}
	})

	// Admitted: the device logs in as before and its tunnel stays up.
	c, err := dial(t, srv, "dev_test01", signer)
	if err != nil {
		t.Fatalf("admitted device refused: %v", err)
	}
	defer c.Close()

	// Refused: the connection closes without the server's SSH banner.
	refuse.Store(true)
	raw, err := net.DialTimeout("tcp", srv.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
	if b, err := io.ReadAll(raw); err != nil || len(b) != 0 {
		t.Fatalf("refused connection got %q (%v); want EOF before any banner", b, err)
	}
	raw.Close()
	// A correct device key is refused too, and is not a ban signal.
	if _, err := dial(t, srv, "dev_test01", signer); err == nil {
		t.Fatal("a refused address logged in")
	}
	if signals.Load() != 0 {
		t.Fatalf("%d ban signals for refused connections", signals.Load())
	}
	if asked.Load() < 3 {
		t.Fatalf("Admit asked %d times", asked.Load())
	}

	// The tunnel opened before the refusal is still live.
	if _, _, err := c.SendRequest("keepalive@openssh.com", true, nil); err != nil {
		t.Fatalf("open tunnel cut: %v", err)
	}
	if !srv.Online("dev_test01") {
		t.Fatal("device no longer online")
	}
}
