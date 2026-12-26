package store

// @feature:security

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

// Removing the oldest records shows: the first line's previous MAC must be
// the start state.json records (none before any prune, the last dropped
// line's after one).
func TestRemovingTheOldestRecordsIsDetected(t *testing.T) {
	dir := t.TempDir()
	keyedStore(t, dir, 4)
	writeLines(t, dir, historyLines(t, dir)[1:])
	if err := verifyErr(reopen(t, dir, "k1")); err == nil || !strings.Contains(err.Error(), "oldest records are missing") {
		t.Fatalf("removing the first line: %v", err)
	}

	// After a real prune, the new first line is the start.
	dir = t.TempDir()
	s := keyedStore(t, dir, 4)
	if n, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(2 * time.Hour)}); n != 2 || err != nil {
		t.Fatalf("prune: %d %v", n, err)
	}
	if err := s.HistoryChanged(); err != nil {
		t.Fatalf("after a real prune: %v", err)
	}
	if err := verifyErr(reopen(t, dir, "k1")); err != nil {
		t.Fatalf("after a real prune: %v", err)
	}
	writeLines(t, dir, historyLines(t, dir)[1:])
	if err := s.HistoryChanged(); err == nil || !strings.Contains(err.Error(), "oldest") {
		t.Fatalf("removing the oldest while running: %v", err)
	}
	if err := verifyErr(reopen(t, dir, "k1")); err == nil || !strings.Contains(err.Error(), "oldest") {
		t.Fatalf("removing the oldest after a prune: %v", err)
	}
}

// A crash during a prune is not tampering. The new start is in state.json
// (history_start_next) before the rename: a crash before the rename leaves the
// file at the old start, one after it at the new one; both check out, and the
// next start completes the prune's bookkeeping.
func TestPruneCrashIsNotTampering(t *testing.T) {
	// Crash before the rename: the file is unchanged.
	dir := t.TempDir()
	s := keyedStore(t, dir, 4)
	historyRename = func(string, string) error { return os.ErrPermission }
	if _, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(2 * time.Hour)}); err == nil {
		t.Fatal("precondition: the rename fails")
	}
	historyRename = os.Rename
	if err := s.HistoryChanged(); err != nil {
		t.Fatalf("running, before the rename: %v", err)
	}
	if err := verifyErr(reopen(t, dir, "k1")); err != nil {
		t.Fatalf("restart, before the rename: %v", err)
	}

	// Crash after the rename, before the start is made final: the state as
	// the commit left it (old start, new start pending).
	dir = t.TempDir()
	s = keyedStore(t, dir, 4)
	var start string
	s.View(func(st *model.State) { start = st.HistoryStart })
	if _, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	var next string
	s.View(func(st *model.State) { next = st.HistoryStart })
	if err := s.Update(func(st *model.State) error { st.HistoryStart, st.HistoryStartNext = start, next; return nil }); err != nil {
		t.Fatal(err)
	}
	s2 := reopen(t, dir, "k1")
	if err := verifyErr(s2); err != nil {
		t.Fatalf("restart, after the rename: %v", err)
	}
	s2.View(func(st *model.State) {
		if st.HistoryStart != next || st.HistoryStartNext != "" {
			t.Fatalf("pending start not completed: %q %q", st.HistoryStart, st.HistoryStartNext)
		}
	})
}

// Retention never vouches for a file it did not write: a removed or moved
// line among those it would drop, or a cut-off end when it would drop every
// line (and write an anchor after them), stops it with ErrHistoryBroken and
// leaves the file as it was.
func TestPruneRefusesATamperedHistory(t *testing.T) {
	for name, tc := range map[string]struct {
		edit   func([]string) []string
		cutoff time.Duration
	}{
		"line removed among the old":  {func(l []string) []string { return append(l[:1:1], l[2:]...) }, 3 * time.Hour},
		"lines swapped among the old": {func(l []string) []string { l[0], l[1] = l[1], l[0]; return l }, 3 * time.Hour},
		"end cut, everything old":     {func(l []string) []string { return l[:3] }, 100 * time.Hour},
		"damaged line first":          {func(l []string) []string { l[0] = strings.Replace(l[0], `"usr_a"`, `"usr_x"`, 1); return l }, 3 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s := keyedStore(t, dir, 4)
			writeLines(t, dir, tc.edit(historyLines(t, dir)))
			before, _ := os.ReadFile(filepath.Join(dir, HistoryFile))
			n, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(tc.cutoff)})
			if n != 0 || !errors.Is(err, ErrHistoryBroken) {
				t.Fatalf("prune: %d %v", n, err)
			}
			if after, _ := os.ReadFile(filepath.Join(dir, HistoryFile)); string(after) != string(before) {
				t.Fatal("a refused prune changed the file")
			}
			if strings.Contains(string(before), `"anchor"`) {
				t.Fatal("precondition")
			}
			if err := s.HistoryChanged(); err == nil {
				t.Fatal("the integrity check does not report it")
			}
		})
	}
}

// A second problem is reported although the first was: findings are told
// apart by all their problems and the file's end, not the first message.
// The end is still checked when earlier lines are bad.
func TestHistoryAlertsAfterTheFirstProblem(t *testing.T) {
	dir := t.TempDir()
	s := keyedStore(t, dir, 4)
	lines := historyLines(t, dir)
	alter := func(i int) { lines[i] = strings.Replace(lines[i], `"usr_a"`, `"usr_x"`, 1) }
	alter(0)
	writeLines(t, dir, lines)
	if err := s.HistoryChanged(); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Fatalf("first edit: %v", err)
	}
	if err := s.HistoryChanged(); err != nil {
		t.Fatalf("the same finding again: %v", err)
	}
	alter(2)
	writeLines(t, dir, lines)
	if err := s.HistoryChanged(); err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("a second edit after the first was not reported: %v", err)
	}
	writeLines(t, dir, lines[:3]) // and the end cut off as well
	if err := s.HistoryChanged(); err == nil || !strings.Contains(err.Error(), "newest records are missing") {
		t.Fatalf("a cut end behind earlier bad lines: %v", err)
	}
	// At start too, every problem is listed.
	if err := verifyErr(reopen(t, dir, "k1")); err == nil || !strings.Contains(err.Error(), "line 1") || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("start: %v", err)
	}
}

// After the key changes nothing checks out: the start reports it once, the
// file is moved aside (history.jsonl.unverified-<time>) and a new chain starts,
// so records from then on are protected and verify again. Retention deletes
// the moved file like the records in it.
func TestUnverifiableHistoryIsMovedAside(t *testing.T) {
	dir := t.TempDir()
	keyedStore(t, dir, 2)
	s := reopen(t, dir, "k2")
	moved, err := s.VerifyHistory()
	if err == nil || moved == "" || !strings.HasPrefix(moved, HistoryFile+".unverified-") {
		t.Fatalf("moved %q, err %v", moved, err)
	}
	if _, err := os.Stat(filepath.Join(dir, moved)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMAC(func(b []byte) []byte { return []byte("x") }); err != nil { // writes the reset ends
		t.Fatal(err)
	}
	if err := s.Update(func(st *model.State) error { st.Sessions["ses_k2"] = sess("ses_k2", h0, true); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.HistoryChanged(); err != nil {
		t.Fatalf("new chain while running: %v", err)
	}
	s2 := reopen(t, dir, "k2")
	if m, err := s2.VerifyHistory(); err != nil || m != "" {
		t.Fatalf("new chain at the next start: %q %v", m, err)
	}
	if got := historyIDs(t, s2.History()); len(got) != 1 || got[0] != "ses_k2" {
		t.Fatalf("records: %v", got)
	}
	if _, err := s2.PruneHistory(map[string]time.Time{KindSession: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, moved)); !os.IsNotExist(err) {
		t.Fatalf("moved file kept past retention: %v", err)
	}
}
