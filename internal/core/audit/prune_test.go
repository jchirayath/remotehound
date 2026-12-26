package audit

// @feature:audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// setPruneHook installs fn as the hook that runs while Prune rewrites the
// kept records, restoring the no-op afterwards.
func setPruneHook(t *testing.T, fn func()) {
	t.Helper()
	pruneHook = fn
	t.Cleanup(func() { pruneHook = func() {} })
}

// oldLog writes n records stamped two days ago (so a one-day retention drops
// them) followed by m current ones, chained as Record would chain them.
func oldLog(t *testing.T, dir string, n, m int) {
	t.Helper()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n+m; i++ {
		l.Record(context.Background(), "x.event", Success, "", nil)
	}
	l.Close()
	p := filepath.Join(dir, "audit.jsonl")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	prev := ""
	for i, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if i < n {
			e.Timestamp = time.Now().UTC().Add(-48 * time.Hour)
		}
		e.PrevHash = prev
		e.Hash = chainHash(e)
		prev = e.Hash
		nb, _ := json.Marshal(e)
		out = append(append(out, nb...), '\n')
	}
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Record does not wait for a prune: the slow part (reading and rewriting the
// kept records) runs without the log's lock.
func TestRecordNotBlockedByPrune(t *testing.T) {
	dir := t.TempDir()
	oldLog(t, dir, 3, 2)
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	recorded := make(chan struct{})
	setPruneHook(t, func() {
		go func() {
			l.Record(context.Background(), "during.prune", Success, "", nil)
			close(recorded)
		}()
		select {
		case <-recorded:
		case <-time.After(2 * time.Second):
		}
	})
	if _, err := l.Prune(time.Now().Add(-24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-recorded:
	default:
		t.Fatal("Record was blocked for the duration of Prune")
	}
	<-recorded
}

// Records written while a prune rewrites the file land after the kept ones,
// in chain order, and the whole file still verifies.
func TestPruneKeepsConcurrentRecords(t *testing.T) {
	dir := t.TempDir()
	oldLog(t, dir, 4, 3)
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	const during = 5
	done := make(chan struct{})
	setPruneHook(t, func() {
		go func() {
			defer close(done)
			for i := 0; i < during; i++ {
				l.Record(context.Background(), "during.prune", Success, "", nil)
			}
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	})
	dropped, err := l.Prune(time.Now().Add(-24 * time.Hour))
	<-done
	if err != nil || dropped != 4 {
		t.Fatalf("prune: dropped=%d err=%v", dropped, err)
	}
	l.Record(context.Background(), "after.prune", Success, "", nil)
	if n, err := l.Verify(); err != nil || n != 3+during+1 {
		t.Fatalf("verify after prune: n=%d err=%v", n, err)
	}
	evs, _ := l.List(Query{Limit: 500})
	if len(evs) != 3+during+1 {
		t.Fatalf("recent after prune: %d events", len(evs))
	}
	counts := map[string]int{}
	for _, e := range evs {
		counts[e.Event]++
		if e.Timestamp.Before(time.Now().Add(-24 * time.Hour)) {
			t.Fatalf("pruned event still listed: %+v", e)
		}
	}
	if counts["during.prune"] != during || counts["after.prune"] != 1 || counts["x.event"] != 3 {
		t.Fatalf("events after prune: %v", counts)
	}
	// Reopening sees the same file: nothing written during the prune was lost.
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if evs2, _ := l2.List(Query{Limit: 500}); len(evs2) != len(evs) {
		t.Fatalf("reopened: %d events, want %d", len(evs2), len(evs))
	}
}

// Many writers racing a prune (run with -race): every record survives and the
// chain verifies.
func TestPruneUnderConcurrentWriters(t *testing.T) {
	dir := t.TempDir()
	oldLog(t, dir, 500, 100)
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	const writers, each = 4, 100
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				l.Record(context.Background(), "race.write", Success, "", nil)
			}
		}()
	}
	dropped, err := l.Prune(time.Now().Add(-24 * time.Hour))
	wg.Wait()
	if err != nil || dropped != 500 {
		t.Fatalf("prune: dropped=%d err=%v", dropped, err)
	}
	if n, err := l.Verify(); err != nil || n != 100+writers*each {
		t.Fatalf("verify: n=%d err=%v", n, err)
	}
}
