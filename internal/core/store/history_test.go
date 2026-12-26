package store

// @feature:sessions

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

var h0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func sess(id string, start time.Time, ended bool) *model.Session {
	s := &model.Session{Meta: model.Meta{ID: id, CreatedAt: start, UpdatedAt: start, Version: 1}, DeviceID: "dev_1",
		Service: "ssh", UserID: "usr_a", StartedAt: start, Shares: []model.Share{}}
	if ended {
		s.EndedAt = start.Add(time.Minute)
	}
	return s
}

func historyIDs(t *testing.T, h *History) []string {
	t.Helper()
	var out []string
	if err := ScanSessions(h, false, func(r HistoryRecord, _ *model.Session) bool { out = append(out, r.ID); return true }); err != nil {
		t.Fatal(err)
	}
	return out
}

func stateSessions(s *FileStore) []string {
	var out []string
	s.View(func(st *model.State) {
		for id := range st.Sessions {
			out = append(out, id)
		}
	})
	return out
}

func diskSessions(t *testing.T, dir string) map[string]*model.Session {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	st := model.NewState()
	if err := json.Unmarshal(b, st); err != nil {
		t.Fatal(err)
	}
	return st.Sessions
}

// A session that ends in an Update is in the history, synced, and gone from
// the state written in the same Update.
func TestEndedSessionLandsInHistoryNotState(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, func(st *model.State) { st.Sessions["ses_a"] = sess("ses_a", h0, false) })
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(st *model.State) error {
		st.Sessions["ses_a"].EndedAt, st.Sessions["ses_a"].BytesIn = h0.Add(time.Hour), 42
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := stateSessions(s); len(got) != 0 {
		t.Fatalf("state still holds %v", got)
	}
	if _, ok := diskSessions(t, dir)["ses_a"]; ok {
		t.Fatal("state.json still holds the ended session")
	}
	ss := FindSession(s.History(), "ses_a")
	if ss == nil || ss.BytesIn != 42 || !ss.EndedAt.Equal(h0.Add(time.Hour)) || s.History().Len() != 1 {
		t.Fatalf("history: %+v (len %d)", ss, s.History().Len())
	}
	// A restart reads it back from the file.
	s2, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := historyIDs(t, s2.History()); fmt.Sprint(got) != "[ses_a]" || len(stateSessions(s2)) != 0 {
		t.Fatalf("after restart: history %v, state %v", got, stateSessions(s2))
	}
}

// state.json is compact, and the backup is the previous file without a second
// write of it (a hard link where the file system has them).
func TestStateIsCompactAndBackupIsThePreviousFile(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Update(func(st *model.State) error { st.Groups["grp_a"] = &model.Group{Name: "A"}; return nil })
	prev, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	_ = s.Update(func(st *model.State) error { st.Groups["grp_b"] = &model.Group{Name: "B"}; return nil })
	cur, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	if bytes.Contains(cur, []byte("\n")) || bytes.Contains(cur, []byte(`": `)) {
		t.Fatalf("state.json is indented: %.80s", cur)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, cur); err != nil || !bytes.Equal(compact.Bytes(), cur) {
		t.Fatalf("state.json is not compact JSON: %v", err)
	}
	bak, _ := os.ReadFile(filepath.Join(dir, "state.json.bak"))
	if !bytes.Equal(bak, prev) {
		t.Fatal("state.json.bak is not the previous state")
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json.bak.tmp")); !os.IsNotExist(err) {
		t.Fatalf("backup temp name left behind: %v", err)
	}
	// Without hard links the backup is copied.
	linkFile = func(string, string) error { return os.ErrPermission }
	t.Cleanup(func() { linkFile = os.Link })
	_ = s.Update(func(st *model.State) error { st.Groups["grp_c"] = &model.Group{Name: "C"}; return nil })
	if bak, _ = os.ReadFile(filepath.Join(dir, "state.json.bak")); !bytes.Equal(bak, cur) {
		t.Fatal("copied backup is not the previous state")
	}
}

// oldState writes a state.json as a binary before the history wrote it:
// indented, ended sessions included.
func oldState(t *testing.T, dir string, sessions ...*model.Session) {
	t.Helper()
	st := model.NewState()
	for _, ss := range sessions {
		st.Sessions[ss.ID] = ss
	}
	b, err := json.MarshalIndent(st, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The one-time move: ended sessions of an old state.json go to the history
// once, live ones stay, and starting again (with or without the state having
// been written in between) moves nothing twice.
func TestMigrationMovesEndedSessionsOnce(t *testing.T) {
	dir := t.TempDir()
	oldState(t, dir, sess("ses_old1", h0, true), sess("ses_old2", h0.Add(time.Hour), true), sess("ses_live", h0, false))

	s, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := historyIDs(t, s.History()); fmt.Sprint(got) != "[ses_old1 ses_old2]" {
		t.Fatalf("history after the move: %v", got)
	}
	if got := stateSessions(s); fmt.Sprint(got) != "[ses_live]" {
		t.Fatalf("state after the move: %v", got)
	}
	// Open does not write state.json (VerifyMAC must see it as it was) ...
	if len(diskSessions(t, dir)) != 3 {
		t.Fatal("Open wrote state.json")
	}
	// ... SetMAC does, with its checksum.
	mac := func(b []byte) []byte { return []byte("k") }
	if s.VerifyMAC(mac) != MACMissing {
		t.Fatal("unexpected checksum")
	}
	if err := s.SetMAC(mac); err != nil {
		t.Fatal(err)
	}
	if d := diskSessions(t, dir); len(d) != 1 || d["ses_live"] == nil {
		t.Fatalf("state.json after SetMAC: %v", d)
	}
	for i := 0; i < 2; i++ {
		s, err = Open(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := historyIDs(t, s.History()); fmt.Sprint(got) != "[ses_old1 ses_old2]" {
			t.Fatalf("start %d: history %v", i+2, got)
		}
	}
}

// A crash after the history write and before the state write: the next start
// finds the sessions in both and drops them from the state, appending nothing.
func TestMigrationIsCrashSafe(t *testing.T) {
	dir := t.TempDir()
	oldState(t, dir, sess("ses_old1", h0, true), sess("ses_live", h0, false))
	if _, err := Open(dir, nil); err != nil { // moves, then "crashes": state.json is never written
		t.Fatal(err)
	}
	if len(diskSessions(t, dir)) != 2 {
		t.Fatal("precondition: state.json still holds both")
	}
	s, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := historyIDs(t, s.History()); fmt.Sprint(got) != "[ses_old1]" {
		t.Fatalf("history after the crash: %v", got)
	}
	if got := stateSessions(s); fmt.Sprint(got) != "[ses_live]" {
		t.Fatalf("state after the crash: %v", got)
	}

	// A crash before the history write was synced leaves a torn line: it is
	// cut off, and the move is simply done again.
	dir = t.TempDir()
	oldState(t, dir, sess("ses_old1", h0, true))
	if err := os.WriteFile(filepath.Join(dir, HistoryFile), []byte(`{"k":"session","id":"ses_old1","t":"20`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := historyIDs(t, s.History()); fmt.Sprint(got) != "[ses_old1]" || s.History().Len() != 1 {
		t.Fatalf("after a torn write: %v (len %d)", got, s.History().Len())
	}
}

// The same at run time: the history write lands, the state write fails. The
// state is unchanged (Update is a transaction), the session is not appended
// again when it is ended again, and a restart from the disk as it was keeps it
// once.
func TestEndingIsCrashSafe(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, func(st *model.State) { st.Sessions["ses_a"] = sess("ses_a", h0, false) })
	if err != nil {
		t.Fatal(err)
	}
	// A directory where the temp file goes: the state write fails after the
	// history write.
	block := filepath.Join(dir, "state.json.tmp")
	if err := os.Mkdir(block, 0o700); err != nil {
		t.Fatal(err)
	}
	end := func(st *model.State) error {
		if ss := st.Sessions["ses_a"]; ss != nil {
			ss.EndedAt = h0.Add(time.Hour)
		}
		return nil
	}
	if err := s.Update(end); err == nil {
		t.Fatal("the state write did not fail")
	}
	if got := stateSessions(s); fmt.Sprint(got) != "[ses_a]" {
		t.Fatalf("failed update changed the state: %v", got)
	}
	if got := historyIDs(t, s.History()); fmt.Sprint(got) != "[ses_a]" {
		t.Fatalf("history: %v", got)
	}
	// The disk now is what a crash at this point would leave: a restart.
	s2, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, h := stateSessions(s2), historyIDs(t, s2.History()); len(got) != 0 || fmt.Sprint(h) != "[ses_a]" {
		t.Fatalf("restart after the crash: state %v, history %v", got, h)
	}
	// The process that kept running: the next update drops it, appends nothing.
	if err := os.Remove(block); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(end); err != nil {
		t.Fatal(err)
	}
	if got, h := stateSessions(s), historyIDs(t, s.History()); len(got) != 0 || fmt.Sprint(h) != "[ses_a]" {
		t.Fatalf("after the retry: state %v, history %v", got, h)
	}
	// A failed history write refuses the change: the session stays live.
	if err := s.Update(func(st *model.State) error { st.Sessions["ses_b"] = sess("ses_b", h0, false); return nil }); err != nil {
		t.Fatal(err)
	}
	historySync = func(*os.File) error { return os.ErrClosed }
	t.Cleanup(func() { historySync = func(f *os.File) error { return f.Sync() } })
	if err := s.Update(func(st *model.State) error { st.Sessions["ses_b"].EndedAt = h0.Add(time.Hour); return nil }); err == nil {
		t.Fatal("a failed history write was not reported")
	}
	if got, h := stateSessions(s), historyIDs(t, s.History()); fmt.Sprint(got) != "[ses_b]" || fmt.Sprint(h) != "[ses_a]" {
		t.Fatalf("after a failed history write: state %v, history %v", got, h)
	}
}

// A line that is not valid, or whose value was altered, is skipped; the rest
// is read, and retention leaves the damaged lines in place.
func TestHistorySkipsDamagedLines(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"ses_1", "ses_2", "ses_3"} {
		r, _ := SessionRecord(sess(id, h0, true))
		if err := s.History().Append(r); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join(dir, HistoryFile)
	b, _ := os.ReadFile(p)
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	lines[0] = strings.Replace(lines[0], `"usr_a"`, `"usr_x"`, 1) // altered
	lines[1] = "not json"
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := historyIDs(t, s2.History()); fmt.Sprint(got) != "[ses_3]" {
		t.Fatalf("read %v", got)
	}
	var back []string
	_ = ScanSessions(s2.History(), true, func(r HistoryRecord, _ *model.Session) bool { back = append(back, r.ID); return true })
	if fmt.Sprint(back) != "[ses_3]" {
		t.Fatalf("backward read %v", back)
	}
	// Retention leaves a damaged file as it is (the evidence; Verify reports it).
	if _, err := s2.PruneHistory(map[string]time.Time{KindSession: h0.Add(time.Hour)}); !errors.Is(err, ErrHistoryBroken) {
		t.Fatalf("prune over damaged lines: %v", err)
	}
	if b, _ := os.ReadFile(p); strings.Count(string(b), "\n") != 3 || s2.History().Len() != 1 {
		t.Fatalf("after prune: %q", b)
	}
}

// Backward reads give every record, newest first, across read blocks.
func TestHistoryScanBackward(t *testing.T) {
	s, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	var recs []HistoryRecord
	for i := range 700 { // ~350 kB: several 64 kB blocks
		ss := sess(fmt.Sprintf("ses_%04d", i), h0.Add(time.Duration(i)*time.Second), true)
		ss.ClientAddress = strings.Repeat("x", i%300)
		r, _ := SessionRecord(ss)
		recs = append(recs, r)
		want = append([]string{ss.ID}, want...)
	}
	if err := s.History().Append(recs...); err != nil {
		t.Fatal(err)
	}
	var got []string
	_ = ScanSessions(s.History(), true, func(r HistoryRecord, _ *model.Session) bool { got = append(got, r.ID); return true })
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("backward: %d records, first %v", len(got), got[:min(3, len(got))])
	}
	got = got[:0]
	_ = ScanSessions(s.History(), true, func(r HistoryRecord, _ *model.Session) bool { got = append(got, r.ID); return len(got) < 3 })
	if fmt.Sprint(got) != "[ses_0699 ses_0698 ses_0697]" {
		t.Fatalf("early stop: %v", got)
	}
}

// Retention drops old records only, and records appended while the file is
// rewritten are kept.
func TestHistoryPruneKeepsConcurrentAppends(t *testing.T) {
	s, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	h := s.History()
	for i := range 10 {
		r, _ := SessionRecord(sess(fmt.Sprintf("ses_%02d", i), h0.Add(time.Duration(i)*24*time.Hour), true))
		if err := h.Append(r); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	historyPruneHook = func() {
		wg.Add(1)
		go func() { // waits for the lock Prune takes after this hook
			defer wg.Done()
			r, _ := SessionRecord(sess("ses_during", h0, true)) // old, but appended after the snapshot
			if err := h.Append(r); err != nil {
				t.Error(err)
			}
		}()
		time.Sleep(20 * time.Millisecond) // the append is waiting for or done with the lock
	}
	t.Cleanup(func() { historyPruneHook = func() {} })
	dropped, err := s.PruneHistory(map[string]time.Time{KindSession: h0.Add(5 * 24 * time.Hour)})
	wg.Wait()
	if err != nil || dropped != 5 {
		t.Fatalf("dropped %d: %v", dropped, err)
	}
	got := historyIDs(t, h)
	if fmt.Sprint(got) != "[ses_05 ses_06 ses_07 ses_08 ses_09 ses_during]" || h.Len() != 6 {
		t.Fatalf("kept %v (len %d)", got, h.Len())
	}
	// Appends after the rename go to the new file.
	r, _ := SessionRecord(sess("ses_after", h0, true))
	if err := h.Append(r); err != nil {
		t.Fatal(err)
	}
	if got := historyIDs(t, h); got[len(got)-1] != "ses_after" {
		t.Fatalf("after prune: %v", got)
	}
	// Nothing old: the file is left alone.
	if n, err := s.PruneHistory(map[string]time.Time{KindSession: h0}); n != 0 || err != nil {
		t.Fatalf("second prune: %d %v", n, err)
	}
}

// A state written by this binary decodes as plain JSON into the state schema
// (an older binary does exactly this): every live field is there, nothing
// needs the ended sessions, and the schema version is not bumped.
func TestCompactStateDecodesAsBefore(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, func(st *model.State) {
		st.Sessions["ses_live"] = sess("ses_live", h0, false)
		st.Sessions["ses_done"] = sess("ses_done", h0, true)
		st.Groups["grp_a"] = &model.Group{Name: "A"}
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Update(func(st *model.State) error { st.Groups["grp_b"] = &model.Group{Name: "B"}; return nil })
	b, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	var generic map[string]json.RawMessage
	if err := json.Unmarshal(b, &generic); err != nil {
		t.Fatal(err)
	}
	if _, ok := generic["sessions"]; !ok {
		t.Fatal("sessions key missing: an older binary expects the map")
	}
	st := model.NewState()
	if err := json.Unmarshal(b, st); err != nil {
		t.Fatal(err)
	}
	if st.SchemaVersion != model.CurrentSchemaVersion || len(st.Sessions) != 1 || st.Sessions["ses_live"] == nil || len(st.Groups) != 2 {
		t.Fatalf("decoded: schema %d, sessions %v, groups %d", st.SchemaVersion, st.Sessions, len(st.Groups))
	}
}
