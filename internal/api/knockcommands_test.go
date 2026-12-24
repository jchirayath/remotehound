package api

// @feature:firewall

import (
	"strings"
	"testing"
)

// The commands are rendered only for allow-listed values: a secret that is
// not 64 lower-case hex characters renders nothing.
func TestKnockCommandsAllowList(t *testing.T) {
	secret := strings.Repeat("0123456789abcdef", 4)
	if c := knockCommandsFor(secret, "kn_abcdefgh", "rh.example.com", 40000, 1000); c == nil {
		t.Fatal("valid values rendered nothing")
	}
	for _, bad := range []string{"", secret[:63], strings.ToUpper(secret), secret + "0", secret[:63] + "'"} {
		if c := knockCommandsFor(bad, "kn_abcdefgh", "rh.example.com", 40000, 1000); c != nil {
			t.Errorf("secret %q rendered commands", bad)
		}
	}
}
