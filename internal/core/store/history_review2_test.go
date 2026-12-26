package store

// @feature:security

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

func editState(t *testing.T, dir string, fn func(m map[string]any)) {
	t.Helper()
	p := filepath.Join(dir, "state.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	fn(m)
	b, _ = json.Marshal(m)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A state that records a start but not the marker (history_start_known) has
// a known start: it is checked, not replaced by the first line's, and the
// marker is written.
func TestRecordedStartWithoutTheMarkerIsKept(t *testing.T) {
	dir := t.TempDir()
	s := keyedStore(t, dir, 4)
	if _, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	start, _ := startOf(s)
	editState(t, dir, func(m map[string]any) { delete(m, "history_start_known") })
	writeLines(t, dir, historyLines(t, dir)[1:]) // the oldest removed as well
	s2 := reopen(t, dir, "k1")
	if err := verifyErr(s2); err == nil || !strings.Contains(err.Error(), "oldest") {
		t.Fatalf("removing the oldest with a recorded start: %v", err)
	}
	if err := s2.SetMAC(keyMAC("state")); err != nil {
		t.Fatal(err)
	}
	s2.View(func(st *model.State) {
		if st.HistoryStart != start || !st.HistoryStartKnown {
			t.Fatalf("start %q known %v, want %q true", st.HistoryStart, st.HistoryStartKnown, start)
		}
	})
}

// Only a file an earlier start moved aside is taken as one: its name carries
// the time, and none of its lines checks out under the current key. A copy of
// the current history does not reset the ends, whatever it is called.
func TestCopyOfTheHistoryIsNotAMovedFile(t *testing.T) {
	dir := t.TempDir()
	keyedStore(t, dir, 4)
	b, err := os.ReadFile(filepath.Join(dir, HistoryFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, HistoryFile+unverifiedInfix+"20991231T000000Z"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	writeLines(t, dir, historyLines(t, dir)[:2]) // the newest cut off
	s := reopen(t, dir, "k1")
	if m, err := s.VerifyHistory(); m != "" || err == nil || !strings.Contains(err.Error(), "newest records are missing") {
		t.Fatalf("a copy reset the ends: %q %v", m, err)
	}
	if err := s.SetMAC(keyMAC("state")); err != nil {
		t.Fatal(err)
	}
	if err := verifyErr(reopen(t, dir, "k1")); err == nil {
		t.Fatal("the cut is no longer reported")
	}

	// A moved file without the time in its name is not one either.
	dir = t.TempDir()
	keyedStore(t, dir, 2)
	s2 := reopen(t, dir, "k2")
	moved, _ := s2.VerifyHistory()
	if moved == "" {
		t.Fatal("precondition: moved aside")
	}
	if err := os.Rename(filepath.Join(dir, moved), filepath.Join(dir, HistoryFile+unverifiedInfix+"zzz")); err != nil {
		t.Fatal(err)
	}
	if m, _ := reopen(t, dir, "k2").VerifyHistory(); m != "" {
		t.Fatalf("a file without the time was taken as moved: %q", m)
	}
}

// The crash-recovery report keeps the problems the check found.
func TestMoveAsideRecoveryKeepsTheProblems(t *testing.T) {
	dir := t.TempDir()
	keyedStore(t, dir, 3)
	if m, _ := reopen(t, dir, "k2").VerifyHistory(); m == "" {
		t.Fatal("precondition: moved aside")
	}
	m, err := reopen(t, dir, "k2").VerifyHistory()
	if m == "" || err == nil || !strings.Contains(err.Error(), "empty or missing") {
		t.Fatalf("recovery report: %q %v", m, err)
	}
}

// Removing lines just after an unreadable one changes the finding (the gap
// is bound to the next readable line); appending at the end does not.
func TestDeletionAfterAnUnreadableLineIsReported(t *testing.T) {
	dir := t.TempDir()
	s := keyedStore(t, dir, 8)
	lines := historyLines(t, dir)
	lines[2] = "not json"
	writeLines(t, dir, lines)
	if err := s.HistoryChanged(); err == nil {
		t.Fatal("unreadable line not reported")
	}
	endSession(t, s, "ses_more", h0.Add(30*time.Hour))
	if err := s.HistoryChanged(); err != nil {
		t.Fatalf("an append re-reported: %v", err)
	}
	lines = historyLines(t, dir)
	writeLines(t, dir, append(lines[:3:3], lines[5:]...)) // two lines after it removed
	if err := s.HistoryChanged(); err == nil {
		t.Fatal("lines removed after the unreadable one were not reported")
	}
}
