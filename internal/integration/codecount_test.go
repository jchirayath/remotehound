// THREAT_MODEL S5/S4b: every wrong code typed over SSH counts in the
// wrong-code limiter, exactly like one over HTTPS — also with the automatic
// bans' tunnel signal in place.
//
// @kind:integration
// @feature:enroll @feature:firewall
package integration

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestThreeWrongCodesInOneSSHConnectionCountAsThree(t *testing.T) {
	h := start(t)
	port := h.app.Tunnel.Addr().(*net.TCPAddr).Port
	signer := func() ssh.Signer {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		s, _ := ssh.NewSignerFromKey(k)
		return s
	}
	// One connection: "none" + two publickey queries = three code lookups.
	if _, err := ssh.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port), &ssh.ClientConfig{User: "zzzzzz", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer(), signer())},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: ssh.FixedHostKey(h.app.Tunnel.HostKey()), Timeout: 3 * time.Second}); err == nil {
		t.Fatal("a wrong code logged in")
	}
	// The limiter pauses a client after 10 misses a minute: 3 were spent over SSH, so 7 more are
	// checked and the next is paused.
	for i := 0; i < 7; i++ {
		h.do("POST", "/api/v1/enroll", map[string]any{"code": "yyyyyy", "public_key": "x"}, 404, nil)
	}
	h.do("POST", "/api/v1/enroll", map[string]any{"code": "yyyyyy", "public_key": "x"}, 429, nil)
}
