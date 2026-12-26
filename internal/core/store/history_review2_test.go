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

// A moved-aside file never resets the ends: its contents are not
// authenticated, so a forged one-line file whose MAC field is the head
// state.json records (readable there) changes nothing. The cut history is
// reported, the recorded start stays, and the next start reports it again.
func TestForgedMovedFileDoesNotResetTheEnds(t *testing.T) {
	dir := t.TempDir()
	s := keyedStore(t, dir, 4)
	if _, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	var head, start string
	s.View(func(st *model.State) { head, start = st.HistoryHead, st.HistoryStart })
	if head == "" || start == "" {
		t.Fatal("precondition: a head and a start")
	}
	forged, _ := json.Marshal(HistoryRecord{Kind: KindSession, ID: "ses_forged", MAC: head})
	name := HistoryFile + unverifiedInfix + time.Now().UTC().Format(unverifiedLayout)
	if err := os.WriteFile(filepath.Join(dir, name), append(forged, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	writeLines(t, dir, historyLines(t, dir)[:1]) // the newest cut off
	s2 := reopen(t, dir, "k1")
	if m, err := s2.VerifyHistory(); m != "" || err == nil || !strings.Contains(err.Error(), "newest records are missing") {
		t.Fatalf("the forged file reset the ends: %q %v", m, err)
	}
	if err := s2.SetMAC(keyMAC("state")); err != nil {
		t.Fatal(err)
	}
	if got, _ := startOf(s2); got != start {
		t.Fatalf("start %q, want %q", got, start)
	}
	if err := verifyErr(reopen(t, dir, "k1")); err == nil {
		t.Fatal("the cut is no longer reported")
	}
}

// A crash after the start moved an unverifiable history aside but before
// state.json recorded the reset ends (written at SetMAC, after VerifyMAC):
// the next start reports the problem again (one extra alert) from what it
// finds, never from the moved file, and resets the ends because the history
// is gone.
func TestMoveAsideCrashIsReportedAgain(t *testing.T) {
	dir := t.TempDir()
	keyedStore(t, dir, 3)
	if m, _ := reopen(t, dir, "k2").VerifyHistory(); m == "" {
		t.Fatal("precondition: moved aside")
	}
	s := reopen(t, dir, "k2") // the crash: nothing was written
	m, err := s.VerifyHistory()
	if m != "" || err == nil || !strings.Contains(err.Error(), "empty or missing") {
		t.Fatalf("after the crash: %q %v", m, err)
	}
	if err := s.SetMAC(keyMAC("state")); err != nil {
		t.Fatal(err)
	}
	endSession(t, s, "ses_new", h0.Add(10*time.Hour))
	if err := verifyErr(reopen(t, dir, "k2")); err != nil {
		t.Fatalf("next start: %v", err)
	}
}
