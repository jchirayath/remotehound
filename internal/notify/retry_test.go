package notify

// @feature:notifications

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
)

// flakyMailer fails every send to an address while fails[addr] > 0.
type flakyMailer struct {
	mu    sync.Mutex
	fails map[string]int
	got   map[string]int
}

func (f *flakyMailer) Send(_ context.Context, to, _, _, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fails[to] > 0 {
		f.fails[to]--
		return errors.New("421 try again later")
	}
	f.got[to]++
	return nil
}

// A queued e-mail that failed for one recipient is sent again to that
// recipient only (the others are not mailed twice), and given up after
// maxSendAttempts tries.
func TestQueuedMailRetriesOnlyWhoMissedIt(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	m := &flakyMailer{fails: map[string]int{"bob@example.com": 1}, got: map[string]int{}}
	n := &Notifier{Mailer: m, Recipients: func(string) []string { return []string{"ada@example.com", "bob@example.com"} },
		PublicURL: func() string { return "https://rh.example.com" }, Now: func() time.Time { return now }}
	n.OnAudit(audit.Event{Event: "enrollment.redeem", Outcome: audit.Success, Resource: "device:dev_ada"})

	if err := n.SendQueued(context.Background()); err == nil {
		t.Fatal("a failed send reported no error")
	}
	if m.got["ada@example.com"] != 1 || m.got["bob@example.com"] != 0 {
		t.Fatalf("first run: %v", m.got)
	}
	if err := n.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m.got["ada@example.com"] != 1 || m.got["bob@example.com"] != 1 {
		t.Fatalf("after the retry: %v (want each once)", m.got)
	}
	if len(n.queue) != 0 {
		t.Fatalf("%d e-mails still queued after delivery", len(n.queue))
	}

	m.fails["bob@example.com"] = 100 // a lasting failure
	n.OnAudit(audit.Event{Event: "enrollment.redeem", Outcome: audit.Success, Resource: "device:dev_bob"})
	for i := 0; i < maxSendAttempts+2; i++ {
		_ = n.SendQueued(context.Background())
	}
	if len(n.queue) != 0 {
		t.Fatalf("an e-mail that keeps failing stayed queued after %d attempts", maxSendAttempts)
	}
	if want := 100 - maxSendAttempts; m.fails["bob@example.com"] != want {
		t.Fatalf("tried %d times, want %d", 100-m.fails["bob@example.com"], maxSendAttempts)
	}
	if m.got["ada@example.com"] != 2 {
		t.Fatalf("ada got the second e-mail %d times, want once", m.got["ada@example.com"]-1)
	}
}
