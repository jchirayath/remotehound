package store

// @feature:security

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

func startOf(s *FileStore) (start, next string) {
	s.View(func(st *model.State) { start, next = st.HistoryStart, st.HistoryStartNext })
	return start, next
}

func endSession(t *testing.T, s *FileStore, id string, at time.Time) {
	t.Helper()
	if err := s.Update(func(st *model.State) error { st.Sessions[id] = sess(id, at, true); return nil }); err != nil {
		t.Fatal(err)
	}
}

// A history file that is gone after a prune made the start non-empty: the
// start reports it, and the new chain (which starts from nothing) is checked
// against reset ends, not the old start, from then on.
func TestMissingHistoryResetsTheStart(t *testing.T) {
	dir := t.TempDir()
	s := keyedStore(t, dir, 4)
	if _, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if start, _ := startOf(s); start == "" {
		t.Fatal("precondition: the prune set a start")
	}
	if err := os.Remove(filepath.Join(dir, HistoryFile)); err != nil {
		t.Fatal(err)
	}
	s2 := reopen(t, dir, "k1")
	if err := verifyErr(s2); err == nil {
		t.Fatal("a missing history was not reported")
	}
	if err := s2.SetMAC(keyMAC("state")); err != nil {
		t.Fatal(err)
	}
	endSession(t, s2, "ses_new", h0.Add(10*time.Hour))
	if err := s2.HistoryChanged(); err != nil {
		t.Fatalf("new chain while running: %v", err)
	}
	if err := verifyErr(reopen(t, dir, "k1")); err != nil {
		t.Fatalf("new chain at the next start: %v", err)
	}
}

// A crash after the start moved an unverifiable history aside but before
// state.json recorded the reset ends (it is written at SetMAC): the next start
// recognizes the moved file as the one the state describes, reports the move
// again and resets the ends, also when records were appended to the new file
// before the crash.
func TestMoveAsideCrashIsRecognized(t *testing.T) {
	dir := t.TempDir()
	s := keyedStore(t, dir, 3)
	if _, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s2 := reopen(t, dir, "k2") // the key changed: moved aside
	if m, _ := s2.VerifyHistory(); m == "" {
		t.Fatal("precondition: moved aside")
	}
	r, err := SessionRecord(sess("ses_after", h0.Add(5*time.Hour), true))
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.History().Append(r); err != nil { // as moveEndedSessions would, then the crash
		t.Fatal(err)
	}
	s3 := reopen(t, dir, "k2")
	m, err := s3.VerifyHistory()
	if err == nil || m == "" {
		t.Fatalf("crash after the move not recognized: %q %v", m, err)
	}
	if err := s3.SetMAC(keyMAC("state")); err != nil {
		t.Fatal(err)
	}
	if err := s3.HistoryChanged(); err != nil {
		t.Fatalf("running after the repair: %v", err)
	}
	if m, err := reopen(t, dir, "k2").VerifyHistory(); err != nil || m != "" {
		t.Fatalf("next start: %q %v", m, err)
	}
}

// A state that records a head but no start (written before the start was
// recorded) adopts the first line's previous MAC once, when that line checks
// out; from then on removing the oldest records shows.
func TestStartIsAdoptedOnceForAnOlderState(t *testing.T) {
	dir := t.TempDir()
	s := keyedStore(t, dir, 4)
	if _, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "state.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m["history_head"] == nil {
		t.Fatal("precondition: a head")
	}
	delete(m, "history_start")
	delete(m, "history_start_next")
	delete(m, "history_start_known")
	b, _ = json.Marshal(m)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := reopen(t, dir, "k1")
	if err := verifyErr(s2); err != nil {
		t.Fatalf("an older state's pruned history: %v", err)
	}
	if err := s2.SetMAC(keyMAC("state")); err != nil {
		t.Fatal(err)
	}
	if start, _ := startOf(s2); start == "" {
		t.Fatal("the start was not adopted")
	}
	writeLines(t, dir, historyLines(t, dir)[1:])
	if err := verifyErr(reopen(t, dir, "k1")); err == nil || !strings.Contains(err.Error(), "oldest") {
		t.Fatalf("removing the oldest after the adoption: %v", err)
	}
}

// A prune that drops only an anchor still rewrites the file's start: it is
// made final, not left pending.
func TestPruneOfAnAnchorIsMadeFinal(t *testing.T) {
	dir := t.TempDir()
	s := keyedStore(t, dir, 2)
	if _, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(100 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	endSession(t, s, "ses_late", h0.Add(200*time.Hour))
	n, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(100 * time.Hour)})
	if n != 0 || err != nil {
		t.Fatalf("prune: %d %v", n, err)
	}
	var first HistoryRecord
	if err := json.Unmarshal([]byte(historyLines(t, dir)[0]), &first); err != nil || first.ID != "ses_late" {
		t.Fatalf("precondition: the anchor was dropped: %v %+v", err, first)
	}
	if start, next := startOf(s); start != first.Prev || next != "" {
		t.Fatalf("start %q next %q, file starts after %q", start, next, first.Prev)
	}
}

// A pending start the file already begins at (a crash after a prune's rename,
// while running) is made the start before the next prune records its own, so
// a failure of that prune before its rename is not tampering.
func TestPendingStartIsKeptByTheNextPrune(t *testing.T) {
	dir := t.TempDir()
	s := keyedStore(t, dir, 4)
	if _, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	start, _ := startOf(s)
	if err := s.Update(func(st *model.State) error { st.HistoryStart, st.HistoryStartNext = "", start; return nil }); err != nil {
		t.Fatal(err)
	}
	historyRename = func(string, string) error { return os.ErrPermission }
	defer func() { historyRename = os.Rename }()
	if _, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(2 * time.Hour)}); err == nil {
		t.Fatal("precondition: the rename fails")
	}
	if err := s.HistoryChanged(); err != nil {
		t.Fatalf("running: %v", err)
	}
	if err := verifyErr(reopen(t, dir, "k1")); err != nil {
		t.Fatalf("restart: %v", err)
	}
}

// Findings are told apart by every problem (each bad line's number and
// content), not the file's size: records appended after a reported problem do
// not report it again; a 21st problem, or a bad line edited again, does.
func TestHistoryAlertDigest(t *testing.T) {
	dir := t.TempDir()
	s := keyedStore(t, dir, 25)
	lines := historyLines(t, dir)
	alter := func(i int, to string) { lines[i] = strings.Replace(lines[i], `"usr_a"`, to, 1) }
	alter(1, `"usr_x"`)
	writeLines(t, dir, lines)
	if err := s.HistoryChanged(); err == nil {
		t.Fatal("first edit not reported")
	}
	endSession(t, s, "ses_more", h0.Add(30*time.Hour))
	if err := s.HistoryChanged(); err != nil {
		t.Fatalf("a legitimate append re-reported the finding: %v", err)
	}
	lines = historyLines(t, dir)
	lines[1] = strings.Replace(lines[1], `"usr_x"`, `"usr_y"`, 1)
	writeLines(t, dir, lines)
	if err := s.HistoryChanged(); err == nil {
		t.Fatal("a bad line edited again was not reported")
	}

	// 20 problems reported, then a 21st.
	for i := 2; i <= 20; i++ {
		alter(i, `"usr_x"`)
	}
	writeLines(t, dir, lines)
	if err := s.HistoryChanged(); err == nil {
		t.Fatal("20 problems not reported")
	}
	alter(22, `"usr_x"`)
	writeLines(t, dir, lines)
	err := s.HistoryChanged()
	if err == nil {
		t.Fatal("a 21st problem was not reported")
	}
	if !strings.Contains(err.Error(), fmt.Sprint(21)) {
		t.Fatalf("the count of problems is not given: %v", err)
	}
}
