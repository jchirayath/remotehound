package firewall

// Review follow-ups for automatic bans: a stale watchdog's retry loop counts
// once, and bans are only sent to a helper that knows them.
//
// @feature:firewall

import (
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

// A watchdog holding a stale key for an existing device retries forever
// (the tunnel gives it a retry key, the device ID): one failure per window, so two of them behind an
// office NAT — even with a spoofed knock flag on that address — never ban it.
func TestStaleWatchdogRetriesCountOnce(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := banSvc(&now)
	office := "198.51.100.40"
	s.Signal(SignalKnock, office) // forged junk knocks "from" the office
	for i := 0; i < 200; i++ {
		s.SignalTunnelFailure(office, "dev_stale0001")
		s.SignalTunnelFailure(office, "dev_oldkey02")
		now = now.Add(2 * time.Second)
	}
	if c := s.candidates(defaultPolicy, now); len(c) != 0 {
		t.Fatalf("stale watchdogs banned their own NAT: %+v", c)
	}
	// Anything else (unknown device IDs, codes, several attempts in one
	// handshake) arrives without a retry key and counts every time.
	for i := 0; i < 10; i++ {
		s.SignalTunnelFailure("203.0.113.9", "")
	}
	c := s.candidates(defaultPolicy, now)
	if len(c) != 1 || c[0].addr.String() != "203.0.113.9" || c[0].reason != model.BanTunnelAuth {
		t.Fatalf("candidates: %+v", c)
	}
}

func TestBansAreOnlySentToAHelperThatKnowsThem(t *testing.T) {
	s := &Service{}
	if s.helperBans() {
		t.Fatal("no status yet, but bans would be sent")
	}
	s.status = Status{Profiles: []ProfileStatus{{Name: "tunnel"}}} // an older helper: no "banned" field
	if s.helperBans() {
		t.Fatal("bans would be sent to a helper without ban sets")
	}
	s.status = Status{Profiles: []ProfileStatus{{Name: "tunnel", Banned: []string{}}}}
	if !s.helperBans() {
		t.Fatal("a helper with ban sets gets no bans")
	}
}
