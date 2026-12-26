package store

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/model"
)

// History is the append-only record of finished things beside state.json
// (<data dir>/history.jsonl): today ended remote sessions. state.json holds
// live state only, so it stays small however long the retention.
//
// Contract:
//   - One JSON line per record: kind, ID, time (what retention counts from),
//     the value as it was, the previous line's MAC and its own MAC: a keyed
//     MAC (the session key under the purpose "history", like state.json's
//     checksum, ADR-0018) over the record, previous MAC included. So a line
//     cannot be edited, moved or removed from the middle without the key, and
//     the newest MAC is kept in state.json (history_head), which is itself
//     checksummed, so the newest lines cannot be cut off either. Verify checks
//     all of it; a failure is an integrity signal (internal/app).
//   - Readers skip every line that does not parse or whose MAC does not
//     match (reported once per change as store.history_corrupt). They do not
//     follow the chain: a removed line is just not there, and Verify reports it.
//   - Append writes whole lines in one write and fsyncs before returning, so a
//     caller may drop the live copy once it returns. A torn last line (a crash
//     in the write, never acknowledged) is cut off at the next Open.
//   - History has its own lock and never takes the state lock: readers read a
//     snapshot (the file and its size, taken under the lock at a line
//     boundary) without any lock, and Prune rewrites the file outside the lock
//     except for copying what was appended meanwhile and the rename.
//   - Records are in append order. Readers that want the newest stop early by
//     reading backward (ScanBackward).
type History struct {
	mu      sync.Mutex // appends, the start of a snapshot, the end of a prune
	pruneMu sync.Mutex // one prune at a time (one temp file)
	path    string
	mac     func([]byte) []byte
	size    int64  // bytes of whole lines in the file
	last    string // MAC of the last line ("" when empty)
	records int    // readable records, anchors left out

	// reportedBad: the unreadable-line count last reported, so a damaged file
	// is reported when it changes, not on every read.
	reportedBad int
}

// HistoryFile is the history file's name in the data directory.
const HistoryFile = "history.jsonl"

// Record kinds.
const (
	KindSession = "session"
	// kindAnchor: written by Prune when it drops every record, so the chain
	// (and the head state.json holds) still has a line to start from.
	kindAnchor = "anchor"
)

// maxHistoryLine bounds one line (a session is well under 4 kB).
const maxHistoryLine = 1 << 20

// HistoryRecord is one line of the history.
type HistoryRecord struct {
	Kind string          `json:"k"`
	ID   string          `json:"id"`
	At   time.Time       `json:"t"`
	Data json.RawMessage `json:"d"`
	Prev string          `json:"p"` // the previous line's MAC; "" for the first line ever
	MAC  string          `json:"m"` // hex MAC of the record with MAC empty
}

// NewHistoryRecord encodes v as a record (Append chains and authenticates it).
func NewHistoryRecord(kind, id string, at time.Time, v any) (HistoryRecord, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return HistoryRecord{}, err
	}
	return HistoryRecord{Kind: kind, ID: id, At: at.UTC(), Data: b}, nil
}

// SessionRecord is an ended session as a history record (At: its end).
func SessionRecord(ss *model.Session) (HistoryRecord, error) {
	return NewHistoryRecord(KindSession, ss.ID, ss.EndedAt, ss)
}

// Session decodes a session record.
func (r HistoryRecord) Session() (*model.Session, error) {
	if r.Kind != KindSession {
		return nil, fmt.Errorf("record %s is a %s, not a session", r.ID, r.Kind)
	}
	ss := &model.Session{}
	if err := json.Unmarshal(r.Data, ss); err != nil {
		return nil, err
	}
	if ss.Shares == nil {
		ss.Shares = []model.Share{}
	}
	return ss, nil
}

// unkeyed is the MAC of a history opened without a key (tests, tools): a
// plain SHA-256, which detects damage only.
func unkeyed(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

// sum is r's MAC.
func (h *History) sum(r HistoryRecord) string {
	r.MAC = ""
	b, _ := json.Marshal(r) // plain types and valid JSON: cannot fail
	return hex.EncodeToString(h.mac(b))
}

// parse decodes one line and checks its MAC (not its place in the chain).
func (h *History) parse(line []byte) (HistoryRecord, bool) {
	var r HistoryRecord
	if json.Unmarshal(line, &r) != nil || r.Kind == "" || r.ID == "" || r.MAC == "" {
		return HistoryRecord{}, false
	}
	want, _ := hex.DecodeString(r.MAC)
	got, _ := hex.DecodeString(h.sum(r))
	if !hmac.Equal(want, got) {
		return HistoryRecord{}, false
	}
	return r, true
}

// openHistory opens the history at path with mac (nil: unkeyed): it cuts off
// a torn last line and counts the records.
func openHistory(path string, mac func([]byte) []byte) (*History, error) {
	if mac == nil {
		mac = unkeyed
	}
	h := &History{path: path, mac: mac}
	f, err := os.OpenFile(path, os.O_RDWR, 0o600) // #nosec G304 -- data dir
	if errors.Is(err, os.ErrNotExist) {
		return h, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := fi.Size()
	end, err := lastLineEnd(f, size)
	if err != nil {
		return nil, err
	}
	if end < size {
		// A write a crash cut short: never fsynced, so never acknowledged.
		if err := f.Truncate(end); err != nil {
			return nil, err
		}
		if err := f.Sync(); err != nil {
			return nil, err
		}
		metrics.Default.Inc("remotehound_history_torn_total", "Torn last lines cut off history.jsonl at start (a crash during a write).")
		logx.L().Warn("Cut a torn last line off the history file", logx.Event("store.history_torn"),
			slog.Int64("app.bytes", size-end))
	}
	h.size = end
	snap := &HistorySnapshot{h: h, f: f, size: end}
	err = snap.lines(func(_ int, line []byte) bool {
		// The chain goes on from the last line as written, whatever Verify
		// says of it: a line appended now must not hide a problem before it.
		var r HistoryRecord
		if json.Unmarshal(line, &r) == nil {
			h.last = r.MAC
		}
		if r, ok := h.parse(line); ok && r.Kind != kindAnchor {
			h.records++
		}
		return true
	})
	return h, err
}

// lastLineEnd returns the offset just past the last '\n' at or before size.
func lastLineEnd(f *os.File, size int64) (int64, error) {
	buf := make([]byte, 64*1024)
	for end := size; end > 0; {
		start := max(end-int64(len(buf)), 0)
		n, err := f.ReadAt(buf[:end-start], start)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if i := bytes.LastIndexByte(buf[:n], '\n'); i >= 0 {
			return start + int64(i) + 1, nil
		}
		end = start
	}
	return 0, nil
}

// historyFailed reports a history write that did not land.
func historyFailed(err error) {
	metrics.Default.Inc("remotehound_history_write_failures_total", "History records (history.jsonl) that could not be written; the change that ended them was refused.")
	logx.L().Error("Could not write the history file", logx.Event("store.history_write_failed"), logx.Err(err))
}

// historySync is f.Sync (a test seam: a crash between the history write and
// the state write is simulated by failing what follows).
var historySync = func(f *os.File) error { return f.Sync() }

// Append chains and authenticates recs, writes them as whole lines and syncs
// them to disk. On an error nothing of them is left in the file.
func (h *History) Append(recs ...HistoryRecord) (err error) {
	if len(recs) == 0 {
		return nil
	}
	defer func() {
		if err != nil {
			historyFailed(err)
		}
	}()
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.appendLocked(recs)
}

func (h *History) appendLocked(recs []HistoryRecord) error {
	var buf bytes.Buffer
	last := h.last
	for _, r := range recs {
		r.Prev = last
		r.MAC = h.sum(r)
		last = r.MAC
		line, err := json.Marshal(r)
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	f, err := os.OpenFile(h.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600) // #nosec G304 -- data dir
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	prev := fi.Size() // the file as it is, should anything else have changed it
	out := buf.Bytes()
	if prev > 0 {
		b := make([]byte, 1)
		if _, err := f.ReadAt(b, prev-1); err != nil {
			return err
		}
		if b[0] != '\n' { // a line cut short by someone else: ours starts a line of its own
			out = append([]byte{'\n'}, out...)
		}
	}
	if _, err = f.Write(out); err == nil {
		err = historySync(f)
	}
	if err != nil {
		_ = f.Truncate(prev) // a part-written line would join the next one
		return err
	}
	h.size = prev + int64(len(out))
	h.last = last
	for _, r := range recs {
		if r.Kind != kindAnchor {
			h.records++
		}
	}
	return nil
}

// Head is the MAC of the newest line: state.json keeps it (history_head).
func (h *History) Head() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.last
}

// Len is the number of readable records in the file.
func (h *History) Len() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.records
}

// Verify checks the whole file: every line parses and carries its MAC, each
// line's previous MAC is the line before's (the first line's is accepted as
// it is: retention drops the oldest), and head, the newest MAC as state.json
// recorded it, is in the file: a line's MAC, or the first line's previous MAC
// (retention dropped that line). Lines after head are a crash between a
// history write and its state write, and are accepted, unless exact is set
// (the running server, which wrote every line itself): then the last line
// must be head. An empty head checks the chain only (a state written before
// the history, or by an older version). It returns the first problem.
func (h *History) Verify(head string, exact bool) (records int, err error) {
	snap, err := h.Snapshot()
	if err != nil {
		return 0, err
	}
	defer snap.Close()
	if exact {
		head = snap.last // taken with the snapshot, under the lock
	}
	prev, first := "", ""
	seen := head == ""
	n := 0
	var bad error
	err = snap.lines(func(i int, line []byte) bool {
		n = i
		r, ok := h.parse(line)
		if !ok {
			bad = fmt.Errorf("line %d: unreadable or altered (its MAC does not match)", i)
			return false
		}
		if i == 1 {
			first = r.Prev
			seen = seen || r.Prev == head
		} else if r.Prev != prev {
			bad = fmt.Errorf("line %d (%s): chain broken (a record before it was removed, added or moved)", i, r.ID)
			return false
		}
		if r.MAC == head {
			seen = true
		}
		prev = r.MAC
		if r.Kind != kindAnchor {
			records++
		}
		return true
	})
	if err != nil {
		return records, err
	}
	if bad != nil {
		return records, bad
	}
	switch {
	case n == 0 && head != "":
		return 0, errors.New("the file is empty or missing, but state.json records a newer one")
	case !seen && head != first:
		return records, errors.New("the newest records are missing (the file ends before what state.json records)")
	case exact && prev != head:
		return records, errors.New("the last line is not the last one RemoteHound wrote")
	}
	return records, nil
}

// HistorySnapshot is the history as it was when Snapshot was called: records
// appended later are not read. Close it after use.
type HistorySnapshot struct {
	h    *History
	f    *os.File // nil: no file yet
	size int64
	last string // the history's last MAC at the snapshot
}

// Snapshot opens the history for reading.
func (h *History) Snapshot() (*HistorySnapshot, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f, err := os.Open(h.path) // #nosec G304 -- data dir
	if errors.Is(err, os.ErrNotExist) {
		return &HistorySnapshot{h: h, last: h.last}, nil
	}
	if err != nil {
		return nil, err
	}
	return &HistorySnapshot{h: h, f: f, size: h.size, last: h.last}, nil
}

// Close releases the snapshot.
func (s *HistorySnapshot) Close() {
	if s.f != nil {
		_ = s.f.Close()
	}
}

// lines calls fn with each line (numbered from 1), oldest first.
func (s *HistorySnapshot) lines(fn func(i int, line []byte) bool) error {
	if s.f == nil || s.size == 0 {
		return nil
	}
	sc := bufio.NewScanner(io.NewSectionReader(s.f, 0, s.size))
	sc.Buffer(make([]byte, 64*1024), maxHistoryLine)
	for i := 1; sc.Scan(); i++ {
		if !fn(i, sc.Bytes()) {
			return nil
		}
	}
	return sc.Err()
}

// badLines reports unreadable lines found by one full read, when their number
// differs from the last report.
func (s *HistorySnapshot) badLines(n, first int) {
	s.h.mu.Lock()
	changed := n != s.h.reportedBad
	s.h.reportedBad = n
	s.h.mu.Unlock()
	if !changed || n == 0 {
		return
	}
	metrics.Default.Add("remotehound_history_corrupt_lines_total", "Unreadable or altered lines found in history.jsonl (skipped).", float64(n))
	logx.L().Warn("The history file has lines that cannot be read or fail their MAC; they are skipped", logx.Event("store.history_corrupt"),
		slog.Int("app.count", n), slog.Int("app.first_line", first))
}

// Scan calls fn for each authentic record, oldest first, until fn returns false.
func (s *HistorySnapshot) Scan(fn func(HistoryRecord) bool) error {
	bad, first := 0, 0
	stopped := false
	err := s.lines(func(i int, line []byte) bool {
		r, ok := s.h.parse(line)
		if !ok {
			if bad == 0 {
				first = i
			}
			bad++
			return true
		}
		if r.Kind == kindAnchor {
			return true
		}
		if !fn(r) {
			stopped = true
			return false
		}
		return true
	})
	if err == nil && !stopped {
		s.badLines(bad, first)
	}
	return err
}

// ScanBackward calls fn for each authentic record, newest first, until fn
// returns false.
func (s *HistorySnapshot) ScanBackward(fn func(HistoryRecord) bool) error {
	if s.f == nil || s.size == 0 {
		return nil
	}
	const block = 64 * 1024
	var carry []byte // the start of a line whose end was read already
	end := s.size
	buf := make([]byte, block)
	for end > 0 {
		start := max(end-block, 0)
		n, err := s.f.ReadAt(buf[:end-start], start)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		chunk := append(append([]byte{}, buf[:n]...), carry...)
		end = start
		for {
			i := bytes.LastIndexByte(chunk[:max(len(chunk)-1, 0)], '\n')
			if i < 0 {
				break
			}
			if !s.emit(chunk[i+1:], fn) {
				return nil
			}
			chunk = chunk[:i+1]
		}
		if len(chunk) > maxHistoryLine {
			return errors.New("history line too long")
		}
		carry = chunk
	}
	if len(carry) > 0 {
		s.emit(carry, fn)
	}
	return nil
}

// emit hands one line (with or without its '\n') to fn; false stops the scan.
func (s *HistorySnapshot) emit(line []byte, fn func(HistoryRecord) bool) bool {
	line = bytes.TrimSuffix(line, []byte{'\n'})
	if len(line) == 0 {
		return true
	}
	r, ok := s.h.parse(line)
	if !ok || r.Kind == kindAnchor {
		return true // Scan reports damaged lines; a partial backward read cannot count them all
	}
	return fn(r)
}

// historyRename is os.Rename (a seam for tests).
var historyRename = os.Rename

// historyPruneHook runs while Prune filters the file (a seam for tests).
var historyPruneHook = func() {}

// Prune drops the leading run of records whose kind has a cutoff and whose
// time is before it (and anchors), keeping every later line byte for byte so
// the chain still verifies: the first kept line's previous MAC then names a
// dropped line, which Verify accepts. Only a leading run: records are close
// to time order, and dropping one from the middle would break the chain. A
// line that fails its MAC ends the run, so a damaged file is not repaired
// by retention. If every line goes, an anchor line carries the chain on.
//
// Like audit.Log.Prune it filters the file as it was into a temp file without
// the lock, then, under the lock, copies the lines appended meanwhile, syncs
// and renames, so appends wait only for that.
func (h *History) Prune(cutoffs map[string]time.Time) (dropped int, err error) {
	h.pruneMu.Lock()
	defer h.pruneMu.Unlock()
	snap, err := h.Snapshot()
	if err != nil || snap.f == nil {
		return 0, err
	}
	defer snap.Close()

	tmp := h.path + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- data dir
	if err != nil {
		return 0, err
	}
	fail := func(err error) (int, error) {
		out.Close()
		_ = os.Remove(tmp)
		return 0, err
	}
	w := bufio.NewWriter(out)
	keeping := false
	anchors := 0
	var keptBytes int64
	lastDropped := ""
	err = snap.lines(func(_ int, line []byte) bool {
		if !keeping {
			r, ok := h.parse(line)
			switch {
			case ok && r.Kind == kindAnchor:
				anchors++
				lastDropped = r.MAC
				return true
			case ok:
				if c, has := cutoffs[r.Kind]; has && r.At.Before(c) {
					dropped++
					lastDropped = r.MAC
					return true
				}
			}
			keeping = true
		}
		keptBytes += int64(len(line)) + 1
		_, _ = w.Write(line)
		_ = w.WriteByte('\n')
		return true
	})
	if err != nil {
		return fail(err)
	}
	if dropped == 0 && (anchors == 0 || !keeping) {
		return fail(nil) // nothing to drop (a lone anchor stays)
	}
	if err := w.Flush(); err != nil {
		return fail(err)
	}
	historyPruneHook()

	h.mu.Lock()
	defer h.mu.Unlock()
	// Lines appended since the snapshot, unchanged. Append writes only under
	// the lock, so nothing is added while this runs.
	tail := io.NewSectionReader(snap.f, snap.size, h.size-snap.size)
	n, err := io.Copy(w, tail)
	if err != nil {
		return fail(err)
	}
	var anchor []byte
	last := h.last
	if keptBytes+n == 0 {
		a := HistoryRecord{Kind: kindAnchor, ID: kindAnchor, At: time.Now().UTC(), Data: json.RawMessage("{}"), Prev: lastDropped}
		a.MAC = h.sum(a)
		anchor, _ = json.Marshal(a)
		anchor = append(anchor, '\n')
		_, _ = w.Write(anchor)
		last = a.MAC
	}
	if err := w.Flush(); err != nil {
		return fail(err)
	}
	if err := out.Sync(); err != nil {
		return fail(err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	if err := historyRename(tmp, h.path); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	h.records -= dropped
	h.size = keptBytes + n + int64(len(anchor))
	h.last = last
	return dropped, nil
}

// ScanSessions calls fn for each ended session in the history, newest first
// when backward is set, until fn returns false. Lines that fail their MAC are
// never handed out.
func ScanSessions(h *History, backward bool, fn func(r HistoryRecord, ss *model.Session) bool) error {
	snap, err := h.Snapshot()
	if err != nil {
		return err
	}
	defer snap.Close()
	each := func(r HistoryRecord) bool {
		if r.Kind != KindSession {
			return true
		}
		ss, err := r.Session()
		if err != nil {
			return true // authentic, so this is a shape this binary cannot read
		}
		return fn(r, ss)
	}
	if backward {
		return snap.ScanBackward(each)
	}
	return snap.Scan(each)
}

// FindSession returns the ended session with that ID, if the history has it.
func FindSession(h *History, id string) *model.Session {
	var out *model.Session
	_ = ScanSessions(h, true, func(r HistoryRecord, ss *model.Session) bool {
		if r.ID == id {
			out = ss
			return false
		}
		return true
	})
	return out
}
