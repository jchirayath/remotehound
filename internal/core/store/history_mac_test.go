package store

// @feature:security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

func keyMAC(key string) func([]byte) []byte {
	return func(b []byte) []byte { m := hmac.New(sha256.New, []byte(key)); m.Write(b); return m.Sum(nil) }
}

// keyedStore opens dir keyed with "k1" and ends n sessions, one per Update,
// as a running server does.
func keyedStore(t *testing.T, dir string, n int) *FileStore {
	t.Helper()
	s, err := Open(dir, nil, WithHistoryMAC(keyMAC("k1")))
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		id := fmt.Sprintf("ses_%d", i)
		if err := s.Update(func(st *model.State) error {
			st.Sessions[id] = sess(id, h0.Add(time.Duration(i)*time.Hour), true)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func verifyErr(s *FileStore) error { _, err := s.VerifyHistory(); return err }

func historyLines(t *testing.T, dir string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, HistoryFile))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func writeLines(t *testing.T, dir string, lines []string) {
	t.Helper()
	out := ""
	if len(lines) > 0 {
		out = strings.Join(lines, "\n") + "\n"
	}
	if err := os.WriteFile(filepath.Join(dir, HistoryFile), []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
}

func reopen(t *testing.T, dir, key string) *FileStore {
	t.Helper()
	s, err := Open(dir, nil, WithHistoryMAC(keyMAC(key)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// An intact history verifies at start, and every record is served.
func TestKeyedHistoryVerifies(t *testing.T) {
	dir := t.TempDir()
	keyedStore(t, dir, 3)
	s := reopen(t, dir, "k1")
	if err := verifyErr(s); err != nil {
		t.Fatal(err)
	}
	if got := historyIDs(t, s.History()); fmt.Sprint(got) != "[ses_0 ses_1 ses_2]" {
		t.Fatalf("records: %v", got)
	}
	if err := s.HistoryChanged(); err != nil {
		t.Fatalf("running check: %v", err)
	}
}

// Without the key a record cannot be made: an edit, or a line authenticated
// with a plain checksum or another key, fails at start and is never served.
func TestHistoryEditIsDetectedAndSkipped(t *testing.T) {
	dir := t.TempDir()
	keyedStore(t, dir, 3)
	lines := historyLines(t, dir)
	lines[1] = strings.Replace(lines[1], `"usr_a"`, `"usr_x"`, 1)
	writeLines(t, dir, lines)
	s := reopen(t, dir, "k1")
	if err := verifyErr(s); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("edit not detected: %v", err)
	}
	if FindSession(s.History(), "ses_1") != nil {
		t.Fatal("an edited record was served")
	}
	if got := historyIDs(t, s.History()); fmt.Sprint(got) != "[ses_0 ses_2]" {
		t.Fatalf("records: %v", got)
	}

	// A forged line, chained and checksummed correctly but without the key.
	dir = t.TempDir()
	keyedStore(t, dir, 1)
	lines = historyLines(t, dir)
	var r HistoryRecord
	_ = json.Unmarshal([]byte(lines[0]), &r)
	forger := &History{mac: unkeyed}
	f, _ := NewHistoryRecord(KindSession, "ses_forged", h0, sess("ses_forged", h0, true))
	f.Prev = r.MAC
	f.MAC = forger.sum(f)
	b, _ := json.Marshal(f)
	writeLines(t, dir, append(lines, string(b)))
	s = reopen(t, dir, "k1")
	if verifyErr(s) == nil || FindSession(s.History(), "ses_forged") != nil {
		t.Fatal("a line without the key was accepted")
	}
	// The same file under another key: nothing checks out.
	s = reopen(t, dir, "k2")
	if verifyErr(s) == nil || len(historyIDs(t, s.History())) != 0 {
		t.Fatal("records accepted under another key")
	}
}

// Removing or moving a line breaks the chain; cutting off the newest lines
// (or the whole file) disagrees with the head state.json keeps.
func TestHistoryDeletionReorderAndTruncationAreDetected(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func([]string) []string
		want string
	}{
		"deleted":   {func(l []string) []string { return append(l[:1:1], l[2:]...) }, "chain broken"},
		"reordered": {func(l []string) []string { l[1], l[2] = l[2], l[1]; return l }, "chain broken"},
		"truncated": {func(l []string) []string { return l[:2] }, "newest records are missing"},
		"emptied":   {func([]string) []string { return nil }, "empty or missing"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			keyedStore(t, dir, 3)
			writeLines(t, dir, tc.edit(historyLines(t, dir)))
			if err := verifyErr(reopen(t, dir, "k1")); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	// Removing the file is the same as emptying it.
	dir := t.TempDir()
	keyedStore(t, dir, 1)
	if err := os.Remove(filepath.Join(dir, HistoryFile)); err != nil {
		t.Fatal(err)
	}
	if err := verifyErr(reopen(t, dir, "k1")); err == nil {
		t.Fatal("a removed history was not detected")
	}
}

// A crash between the history write and the state write leaves lines after
// the head state.json recorded: that is not tampering.
func TestHistoryLinesAfterTheHeadAreACrash(t *testing.T) {
	dir := t.TempDir()
	s := keyedStore(t, dir, 2)
	if err := os.Mkdir(filepath.Join(dir, "state.json.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = s.Update(func(st *model.State) error { st.Sessions["ses_c"] = sess("ses_c", h0, false); return nil })
	if err := s.Update(func(st *model.State) error { return nil }); err == nil {
		t.Fatal("precondition: the state write fails")
	}
	_ = os.Remove(filepath.Join(dir, "state.json.tmp"))
	_ = s.Update(func(st *model.State) error { st.Sessions["ses_c"] = sess("ses_c", h0, false); return nil })
	if err := os.Mkdir(filepath.Join(dir, "state.json.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(st *model.State) error { st.Sessions["ses_c"].EndedAt = h0.Add(time.Hour); return nil }); err == nil {
		t.Fatal("precondition: the state write fails after the history write")
	}
	_ = os.Remove(filepath.Join(dir, "state.json.tmp"))
	s2 := reopen(t, dir, "k1")
	if err := verifyErr(s2); err != nil {
		t.Fatalf("a crash read as tampering: %v", err)
	}
	if FindSession(s2.History(), "ses_c") == nil {
		t.Fatal("the record after the head was not served")
	}
}

// Retention re-anchors the chain: the first kept line's previous MAC names a
// dropped line, and when everything goes an anchor line carries the chain
// (and the head state.json keeps) on.
func TestHistoryPruneKeepsTheChainVerifiable(t *testing.T) {
	dir := t.TempDir()
	s := keyedStore(t, dir, 4)
	if n, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(2 * time.Hour)}); n != 2 || err != nil {
		t.Fatalf("prune: %d %v", n, err)
	}
	if err := s.HistoryChanged(); err != nil {
		t.Fatalf("running check after prune: %v", err)
	}
	if err := verifyErr(reopen(t, dir, "k1")); err != nil {
		t.Fatalf("start check after prune (head written before it): %v", err)
	}
	// Everything old: an anchor, which readers do not see.
	if n, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(100 * time.Hour)}); n != 2 || err != nil {
		t.Fatalf("prune all: %d %v", n, err)
	}
	if lines := historyLines(t, dir); len(lines) != 1 || !strings.Contains(lines[0], `"k":"anchor"`) || s.History().Len() != 0 || len(historyIDs(t, s.History())) != 0 {
		t.Fatalf("after pruning everything: %v (len %d)", lines, s.History().Len())
	}
	if err := verifyErr(reopen(t, dir, "k1")); err != nil {
		t.Fatalf("start check with only the anchor: %v", err)
	}
	if err := s.Update(func(st *model.State) error {
		st.Sessions["ses_new"] = sess("ses_new", h0.Add(200*time.Hour), true)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.HistoryChanged(); err != nil {
		t.Fatal(err)
	}
	// The next prune drops the anchor with nothing else.
	if n, err := s.PruneHistory(map[string]time.Time{KindSession: h0}); n != 0 || err != nil {
		t.Fatal(n, err)
	}
	if lines := historyLines(t, dir); len(lines) != 1 || !strings.Contains(lines[0], "ses_new") {
		t.Fatalf("anchor kept: %v", lines)
	}
	if err := verifyErr(reopen(t, dir, "k1")); err != nil {
		t.Fatal(err)
	}
	// A damaged line where retention would look next: it refuses and changes
	// nothing (retention does not repair tampering).
	if err := s.Update(func(st *model.State) error {
		st.Sessions["ses_new2"] = sess("ses_new2", h0.Add(201*time.Hour), true)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	lines := historyLines(t, dir)
	lines[0] = strings.Replace(lines[0], `"usr_a"`, `"usr_x"`, 1)
	writeLines(t, dir, lines)
	s3 := reopen(t, dir, "k1")
	if n, err := s3.PruneHistory(map[string]time.Time{KindSession: h0.Add(1000 * time.Hour)}); n != 0 || !errors.Is(err, ErrHistoryBroken) {
		t.Fatalf("prune over a damaged line: %d %v", n, err)
	}
}

// While running, the file must be exactly what this process wrote: an edit
// or a truncation is reported once per problem.
func TestHistoryChangedWhileRunning(t *testing.T) {
	dir := t.TempDir()
	s := keyedStore(t, dir, 3)
	if err := s.HistoryChanged(); err != nil {
		t.Fatal(err)
	}
	lines := historyLines(t, dir)
	writeLines(t, dir, lines[:2])
	if err := s.HistoryChanged(); err == nil {
		t.Fatal("truncation while running not reported")
	}
	if err := s.HistoryChanged(); err != nil {
		t.Fatalf("the same problem reported twice: %v", err)
	}
	lines[0] = strings.Replace(lines[0], `"usr_a"`, `"usr_x"`, 1)
	writeLines(t, dir, lines)
	if err := s.HistoryChanged(); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Fatalf("edit while running: %v", err)
	}
}
