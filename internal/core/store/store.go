// Package store is CORE-8: the only code that persists state.
//
// Contract:
//   - Store is the interface; FileStore is the JSON-document implementation
//     (ADR-0003). A Postgres implementation can replace it without touching
//     callers.
//   - View(fn) gives fn a read-only snapshot under a read lock.
//   - Update(fn) runs fn on a deep copy; if fn returns nil the copy replaces
//     the live state and is persisted atomically (temp file → fsync → rename).
//     If fn returns an error nothing changes — Update is a transaction.
//   - The previous good file is kept as state.json.bak (a hard link to it, so
//     keeping it costs no second write). On boot, a corrupt state.json falls
//     back to the backup, then to the newest daily snapshot, and
//     RecoveredFrom() reports it so the UI can raise a banner.
//   - state.json holds live state only, written compact. A session that ends
//     (EndedAt set in an Update) moves to the history (history.go): it is
//     appended and synced there first, then dropped from the state written.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/model"
)

// Store is the persistence seam.
type Store interface {
	View(fn func(s *model.State))
	Update(fn func(s *model.State) error) error
	Snapshot() (string, error)
	RecoveredFrom() string
	Path() string
	Writable() error
	// History holds finished records (ended sessions), outside the state.
	History() *History
}

// FileStore keeps the state in memory and in one JSON file.
type FileStore struct {
	mu        sync.RWMutex
	dir       string
	path      string
	state     *model.State
	recovered string
	// lastSum: SHA-256 of the bytes state.json last held as far as this
	// process knows (read at Open, or written by persist). DiskChanged
	// compares the file with it (ADR-0018).
	lastSum [32]byte
	// writes counts changes of lastSum, so DiskChanged, which reads the file
	// without the lock, can tell a write of ours landed meanwhile.
	writes uint64
	// mac: when set (SetMAC), each write also writes state.json.mac, a keyed
	// checksum that VerifyMAC checks at the next start.
	mac func([]byte) []byte
	// reported, reportedGone: the external change DiskChanged reported last,
	// so each is reported once.
	reported     [32]byte
	reportedGone bool

	hist *History
	// inHistory: sessions the history already holds that the state on disk
	// may still hold (a write of the state failed, or a crash, after the
	// history write). Update drops them without appending them again. Under mu.
	inHistory map[string]bool
	// moved: Open moved sessions to the history that state.json still holds;
	// SetMAC writes the state then (with its checksum).
	moved bool
	// histErr: what Verify found at Open; histMoved: where Open moved an
	// unverifiable history; histReported: the digest of the finding last
	// reported, so the same finding is reported once and any change to it
	// again. Under mu.
	histErr      error
	histMoved    string
	histReported string
}

// VerifyHistory is what the check of history.jsonl at Open found: nil, or
// the problems (edited, forged, moved or removed records, a cut start or
// end). movedTo names history.jsonl.unverified-<time> when no line checked
// out (the key changed, or every line was replaced): the file was moved
// aside and a new chain started. Call it once at start; the integrity signal
// is the caller's (internal/app).
func (fs *FileStore) VerifyHistory() (movedTo string, err error) { return fs.histMoved, fs.histErr }

// anchors are the history's ends as the live state records them.
func (fs *FileStore) anchors() HistoryAnchors {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return stateAnchors(fs.state)
}

func stateAnchors(s *model.State) HistoryAnchors {
	// A recorded start is known whether or not the marker is there.
	known := s.HistoryStartKnown || s.HistoryStart != "" || s.HistoryStartNext != ""
	return HistoryAnchors{Head: s.HistoryHead, Start: s.HistoryStart, StartNext: s.HistoryStartNext, StartKnown: known}
}

// HistoryChanged checks history.jsonl against what this process wrote (the
// state-integrity job): every line authentic and chained from the recorded
// start, the last one the last written. It returns the finding when it
// differs from the one last reported (nil otherwise, and when all is well).
// The file is read without the state lock; prunes wait for it.
func (fs *FileStore) HistoryChanged() error {
	c := fs.hist.verifyRunning(fs.anchors)
	return fs.reportOnce(c)
}

// reportOnce returns c's error when its digest was not reported last.
func (fs *FileStore) reportOnce(c HistoryCheck) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	d := c.Digest()
	if d == fs.histReported {
		return nil
	}
	fs.histReported = d
	return c.Err()
}

// PruneHistory applies retention to the history (History.Prune), records the
// new start in state.json around the rename, and deletes moved-aside
// histories older than cutoffs[KindSession]. A history that does not check
// out is left as it is: the error wraps ErrHistoryBroken.
func (fs *FileStore) PruneHistory(cutoffs map[string]time.Time) (int, error) {
	a := fs.anchors()
	starts := []string{a.Start}
	if a.StartNext != "" {
		starts = append(starts, a.StartNext)
	}
	n, start, err := fs.hist.Prune(cutoffs, starts, func(cur, next string) error {
		// cur is where the file starts now (a pending start a crash left is
		// made final here, not overwritten); next is where it will.
		return fs.Update(func(s *model.State) error {
			s.HistoryStart, s.HistoryStartNext, s.HistoryStartKnown = cur, next, true
			return nil
		})
	})
	if start != "" { // the file was rewritten (also when only an anchor went)
		if e := fs.Update(func(s *model.State) error { s.HistoryStart, s.HistoryStartNext = start, ""; return nil }); e != nil {
			err = e
		}
	}
	if c, ok := cutoffs[KindSession]; ok {
		fs.pruneUnverified(c)
	}
	return n, err
}

// pruneUnverified deletes moved-aside histories older than cutoff: they hold
// the same personal data as the history and get the same retention.
func (fs *FileStore) pruneUnverified(cutoff time.Time) {
	old, _ := filepath.Glob(filepath.Join(fs.dir, HistoryFile+unverifiedInfix+"*"))
	for _, p := range old {
		at, err := time.Parse(unverifiedLayout, strings.TrimPrefix(filepath.Base(p), HistoryFile+unverifiedInfix))
		if err == nil && at.Before(cutoff) {
			_ = os.Remove(p)
		}
	}
}

// Option configures Open.
type Option func(*options)

type options struct{ historyMAC func([]byte) []byte }

// WithHistoryMAC keys history.jsonl's records (ADR-0018: the session key under
// its own purpose). Without it records carry a plain SHA-256, which detects
// damage but not edits: tests and tools only.
func WithHistoryMAC(mac func([]byte) []byte) Option {
	return func(o *options) { o.historyMAC = mac }
}

// Open loads (or initializes) the store in dir. init seeds a fresh state.
func Open(dir string, init func(s *model.State), opts ...Option) (*FileStore, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	if err := os.MkdirAll(filepath.Join(dir, "snapshots"), 0o700); err != nil {
		return nil, err
	}
	fs := &FileStore{dir: dir, path: filepath.Join(dir, "state.json")}
	var err error
	if fs.hist, err = openHistory(filepath.Join(dir, HistoryFile), o.historyMAC); err != nil {
		return nil, fmt.Errorf("open %s: %w", HistoryFile, err)
	}
	st, from, err := fs.loadWithFallback()
	if err != nil {
		return nil, err
	}
	if b, err := os.ReadFile(fs.path); err == nil && from == "" { // #nosec G304 -- data dir
		fs.lastSum = sha256.Sum256(b)
	}
	if st == nil {
		st = model.NewState()
		if init != nil {
			init(st)
		}
		fs.state = st
		if err := fs.persist(st); err != nil {
			return nil, err
		}
	} else {
		fs.state = st
	}
	fs.recovered = from
	if err := migrate(fs.state); err != nil {
		return nil, err
	}
	if err := fs.checkHistory(); err != nil {
		return nil, err
	}
	if err := fs.moveEndedSessions(); err != nil {
		return nil, err
	}
	return fs, nil
}

// checkHistory verifies the history against the ends the state on disk
// recorded, before anything is appended (VerifyHistory reports it). A
// history none of whose lines checks out is moved aside and a new chain
// started, so records from now on are protected again. A prune that a crash
// cut off after its rename (the file starts at the StartNext the state
// recorded before it) is completed.
func (fs *FileStore) checkHistory() error {
	snap, err := fs.hist.Snapshot()
	if err != nil {
		return err
	}
	a := stateAnchors(fs.state)
	c := snap.Verify(a, false)
	first, firstOK := snap.first()
	snap.Close()
	fs.histErr = c.Err()
	fs.histReported = c.Digest() // reported at start: the job need not again
	reset := false
	switch {
	case c.Unverifiable():
		name, err := fs.hist.moveAside(time.Now())
		if err != nil {
			return fmt.Errorf("move %s aside: %w", HistoryFile, err)
		}
		fs.histMoved, reset = name, true
		logx.L().Warn("Moved an unverifiable history file aside and started a new one", logx.Event("store.history_moved"),
			slog.String("app.file", name))
	case c.Count > 0 && fs.hist.movedAsideFor(a) != "":
		// The last start moved the history aside and stopped before the state
		// recorded the new chain's ends (they are written at SetMAC, after
		// VerifyMAC has seen the file as it was). Reported again, as that
		// start's report may not have gone out; then checked from the reset.
		// What the check found against the old ends stays in the report: it
		// may be more than the crash.
		fs.histMoved, reset = fs.hist.movedAsideFor(a), true
		snap, err := fs.hist.Snapshot()
		if err != nil {
			return err
		}
		fresh := snap.Verify(HistoryAnchors{StartKnown: true}, false)
		snap.Close()
		fs.histErr = errors.Join(fmt.Errorf("the history was moved aside to %s before the last stop, and state.json did not record it", fs.histMoved), c.Err(), fresh.Err())
		logx.L().Warn("Found a history moved aside by a start that stopped before recording it", logx.Event("store.history_moved"),
			slog.String("app.file", fs.histMoved))
	case c.Lines == 0 && !a.empty():
		reset = true // reported: the records are gone, a new chain starts from nothing
	case a.StartNext != "" && first == a.StartNext:
		fs.state.HistoryStart, fs.state.HistoryStartNext = a.StartNext, ""
		fs.moved = true
	}
	switch {
	case reset:
		fs.state.HistoryHead, fs.state.HistoryStart, fs.state.HistoryStartNext = "", "", ""
		fs.state.HistoryStartKnown = true
		fs.moved = true // written by SetMAC
		fs.histReported = ""
	case !a.StartKnown && (c.Lines == 0 || firstOK):
		// Never recorded (a state from before it was, or from an older
		// version): the first line's start is adopted, once.
		fs.state.HistoryStart, fs.state.HistoryStartNext, fs.state.HistoryStartKnown = first, "", true
		fs.moved = true
	case !fs.state.HistoryStartKnown && a.StartKnown:
		// A start recorded without the marker: kept as it is, marked.
		fs.state.HistoryStartKnown = true
		fs.moved = true
	}
	return nil
}

// moveEndedSessions is the one-time move of ended sessions out of a state
// written before the history existed, and the repair after a crash between a
// history write and the state write. Sessions the history already has are
// dropped from the state (the history's copy is the ended one); ended ones it
// lacks are appended and synced first, then dropped. The state is written by
// the next write (SetMAC at start), so VerifyMAC still sees the file as it was;
// until then a crash just repeats this, and it appends nothing twice.
func (fs *FileStore) moveEndedSessions() error {
	st := fs.state
	if len(st.Sessions) == 0 {
		return nil
	}
	have := map[string]bool{}
	err := ScanSessions(fs.hist, false, func(r HistoryRecord, _ *model.Session) bool {
		if _, ok := st.Sessions[r.ID]; ok {
			have[r.ID] = true
		}
		return true
	})
	if err != nil {
		return fmt.Errorf("read %s: %w", HistoryFile, err)
	}
	var recs []HistoryRecord
	var ids []string
	for id, ss := range st.Sessions {
		if have[id] || ss.EndedAt.IsZero() {
			continue
		}
		r, err := SessionRecord(ss)
		if err != nil {
			return err
		}
		recs = append(recs, r)
		ids = append(ids, id)
	}
	// Oldest end first, like the appends of a running server.
	slices.SortFunc(recs, func(a, b HistoryRecord) int { return a.At.Compare(b.At) })
	if err := fs.hist.Append(recs...); err != nil {
		return fmt.Errorf("move ended sessions to %s: %w", HistoryFile, err)
	}
	for id := range have {
		delete(st.Sessions, id)
	}
	for _, id := range ids {
		delete(st.Sessions, id)
	}
	if n := len(have) + len(ids); n > 0 {
		fs.moved = true
		logx.L().Info("Moved ended sessions from the state file to the history", logx.Event("store.sessions_moved"),
			slog.Int("app.count", len(ids)), slog.Int("app.already_moved", len(have)))
	}
	return nil
}

// History returns the history beside the state.
func (fs *FileStore) History() *History { return fs.hist }

// moveEnded is Update's step before the state is written: sessions cp holds
// that have ended are appended to the history (synced) and dropped from cp, so
// a session is always in one of the two, never in neither.
func (fs *FileStore) moveEnded(cp *model.State) error {
	var recs []HistoryRecord
	var ids []string
	for id, ss := range cp.Sessions {
		switch {
		case fs.inHistory[id]:
			delete(cp.Sessions, id)
		case !ss.EndedAt.IsZero():
			r, err := SessionRecord(ss)
			if err != nil {
				return err
			}
			recs = append(recs, r)
			ids = append(ids, id)
		}
	}
	if len(recs) == 0 {
		return nil
	}
	slices.SortFunc(recs, func(a, b HistoryRecord) int { return a.At.Compare(b.At) })
	if err := fs.hist.Append(recs...); err != nil {
		return fmt.Errorf("record ended sessions: %w", err)
	}
	if fs.inHistory == nil {
		fs.inHistory = map[string]bool{}
	}
	for _, id := range ids {
		fs.inHistory[id] = true
		delete(cp.Sessions, id)
	}
	return nil
}

func (fs *FileStore) loadWithFallback() (*model.State, string, error) {
	candidates := []string{fs.path, fs.path + ".bak"}
	snaps := fs.snapshots()
	slices.Reverse(snaps)
	candidates = append(candidates, snaps...)

	anyExists := false
	var lastErr error
	for i, p := range candidates {
		b, err := os.ReadFile(p) // #nosec G304 -- paths built from the data dir
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		anyExists = true
		if err != nil {
			lastErr = err
			continue
		}
		st := model.NewState()
		if err := json.Unmarshal(b, st); err != nil {
			lastErr = fmt.Errorf("%s: %w", filepath.Base(p), err)
			continue
		}
		ensureMaps(st)
		from := ""
		if i > 0 {
			from = filepath.Base(p)
		}
		return st, from, nil
	}
	if anyExists {
		return nil, "", fmt.Errorf("no readable state file (last error: %v); refusing to start with empty state over existing data", lastErr)
	}
	return nil, "", nil
}

func ensureMaps(s *model.State) {
	if s.Devices == nil {
		s.Devices = map[string]*model.Device{}
	}
	if s.Enrollments == nil {
		s.Enrollments = map[string]*model.Enrollment{}
	}
	if s.Groups == nil {
		s.Groups = map[string]*model.Group{}
	}
	if s.Users == nil {
		s.Users = map[string]*model.User{}
	}
	if s.Sessions == nil {
		s.Sessions = map[string]*model.Session{}
	}
	if s.Credentials == nil {
		s.Credentials = map[string]*model.Credential{}
	}
	if s.FirewallEntries == nil {
		s.FirewallEntries = map[string]*model.FirewallEntry{}
	}
	if s.KnockCreds == nil {
		s.KnockCreds = map[string]*model.KnockCredential{}
	}
	if s.KnockOpenings == nil {
		s.KnockOpenings = map[string]*model.KnockOpening{}
	}
	if s.Passkeys == nil {
		s.Passkeys = map[string]*model.Passkey{}
	}
	if s.NotifyChannels == nil {
		s.NotifyChannels = map[string]*model.NotifyChannel{}
	}
	if s.FirewallBans == nil {
		s.FirewallBans = map[string]*model.FirewallBan{}
	}
	if s.TaskSchedules == nil {
		s.TaskSchedules = map[string]*model.TaskSchedule{}
	}
	if s.TaskRuns == nil {
		s.TaskRuns = map[string]*model.TaskRun{}
	}
	if s.TaskScripts == nil {
		s.TaskScripts = map[string]*model.TaskScript{}
	}
	if s.TaskSets == nil {
		s.TaskSets = map[string]*model.TaskSet{}
	}
	if s.PublicLinks == nil {
		s.PublicLinks = map[string]*model.PublicLink{}
	}
	if s.DeviceHealth == nil {
		s.DeviceHealth = map[string]*model.DeviceHealth{}
	}
	if s.DevicePosture == nil {
		s.DevicePosture = map[string]*model.DevicePosture{}
	}
	if s.ProvisioningCodes == nil {
		s.ProvisioningCodes = map[string]*model.ProvisioningCode{}
	}
	s.Settings.HealthDefaults() // a state written before device health (ADR-0010)
	if s.Settings.TaskOutputRetentionDays == 0 {
		s.Settings.TaskOutputRetentionDays = 90 // a state written before tasks existed
	}
	if s.Settings.RolesMap == nil {
		s.Settings.RolesMap = map[string]string{}
	}
}

// View runs fn with the live state under a read lock. fn must not mutate it
// or retain pointers after returning.
func (fs *FileStore) View(fn func(s *model.State)) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	fn(fs.state)
}

// ErrNoChange, returned by an Update fn, means nothing changed: the state is
// not written and Update returns nil.
var ErrNoChange = errors.New("no change")

// Update runs fn transactionally on a copy and persists on success.
func (fs *FileStore) Update(fn func(s *model.State) error) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	cp, err := clone(fs.state)
	if err != nil {
		return err
	}
	if err := fn(cp); err != nil {
		if errors.Is(err, ErrNoChange) {
			return nil
		}
		return err
	}
	if err := fs.moveEnded(cp); err != nil {
		return err
	}
	if err := fs.persist(cp); err != nil {
		return fmt.Errorf("persist state: %w", err)
	}
	fs.state = cp
	clear(fs.inHistory) // the state on disk holds none of them now
	return nil
}

// persistFailed reports a state write that did not land: the change is
// refused and the in-memory state kept as it was, so without this a full or
// read-only disk shows only as API errors. The error names the file, never
// the state's contents.
func persistFailed(err error) {
	metrics.Default.Inc("remotehound_store_persist_failures_total", "State writes (state.json) that failed; the change was refused.")
	logx.L().Error("Could not write the state file", logx.Event("store.persist_failed"), logx.Err(err))
}

func clone(s *model.State) (*model.State, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	cp := model.NewState()
	if err := json.Unmarshal(b, cp); err != nil {
		return nil, err
	}
	ensureMaps(cp)
	return cp, nil
}

// persist writes atomically and rotates the previous file to .bak. Every
// failure is reported (persistFailed) whichever caller asked for the write.
func (fs *FileStore) persist(s *model.State) (err error) {
	defer func() {
		if err != nil {
			persistFailed(err)
		}
	}()
	s.HistoryHead = fs.hist.Head() // the history is written first: see moveEnded
	b, err := json.Marshal(s)      // compact: it is rewritten on every change
	if err != nil {
		return err
	}
	tmp := fs.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- data dir
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if _, err := os.Stat(fs.path); err == nil {
		if err := keepBackup(fs.path, fs.path+".bak"); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, fs.path); err != nil {
		return err
	}
	fs.lastSum = sha256.Sum256(b)
	fs.writes++
	fs.moved = false
	if fs.mac != nil {
		// After the rename: a crash in between leaves a checksum that does not
		// match, which the next start reports (and says may be a crash). The
		// state is already written, so a failure here is logged, not returned:
		// returning it would tell the caller its change failed while the disk
		// holds it.
		if err := writeFileAtomic(fs.path+".mac", []byte(hex.EncodeToString(fs.mac(b))+"\n")); err != nil {
			logx.L().Error("Could not write the state checksum", logx.Event("store.mac_write"), logx.Err(err))
		}
	}
	return nil
}

func writeFileAtomic(p string, b []byte) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// linkFile is os.Link (a test seam).
var linkFile = os.Link

// keepBackup makes dst the file src is now, before src is replaced: a hard
// link (the rename that follows gives src a new file and leaves this one to
// dst), so no second copy of the state is written. Where links are not
// supported it copies. The link goes in under a temp name and is renamed over
// dst, so dst is never missing.
func keepBackup(src, dst string) error {
	tmp := dst + ".tmp"
	_ = os.Remove(tmp)
	if err := linkFile(src, tmp); err != nil {
		return copyFile(src, dst)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// rename does nothing when both names are already one file (a write that
	// failed after its link): the temp name is left; remove it.
	_ = os.Remove(tmp)
	return nil
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src) // #nosec G304 -- data dir
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o600)
}

// snapshotLayout is the file name of a daily snapshot, as a time layout.
const snapshotLayout = "state-20060102T150405Z.json"

// snapshots returns the daily snapshots, oldest first. Only names Snapshot
// writes count: a copy someone put beside them ("state-before-…") is neither
// pruned nor used for recovery, and takes no daily snapshot's place.
func (fs *FileStore) snapshots() []string {
	snaps, _ := filepath.Glob(filepath.Join(fs.dir, "snapshots", "state-*.json"))
	snaps = slices.DeleteFunc(snaps, func(p string) bool {
		_, err := time.Parse(snapshotLayout, filepath.Base(p))
		return err != nil
	})
	slices.Sort(snaps) // the names sort by date
	return snaps
}

// Snapshot writes a dated copy to snapshots/ and keeps the newest 7.
func (fs *FileStore) Snapshot() (string, error) {
	fs.mu.RLock()
	b, err := json.Marshal(fs.state)
	fs.mu.RUnlock()
	if err != nil {
		return "", err
	}
	name := filepath.Join(fs.dir, "snapshots", time.Now().UTC().Format(snapshotLayout))
	if err := os.WriteFile(name, b, 0o600); err != nil {
		return "", err
	}
	snaps := fs.snapshots()
	for len(snaps) > 7 {
		if err := os.Remove(snaps[0]); err != nil {
			return name, err
		}
		snaps = snaps[1:]
	}
	return name, nil
}

// RecoveredFrom names the fallback file used at boot ("" when state.json was fine).
func (fs *FileStore) RecoveredFrom() string { return fs.recovered }

// Path returns the state file path.
func (fs *FileStore) Path() string { return fs.path }

// Writable checks the data dir accepts writes (readiness probe).
func (fs *FileStore) Writable() error {
	p := filepath.Join(fs.dir, ".probe")
	if err := os.WriteFile(p, []byte("ok"), 0o600); err != nil {
		return err
	}
	return os.Remove(p)
}

// migrate upgrades older schemas in place. Add a case per version bump.
func migrate(s *model.State) error {
	if s.SchemaVersion > model.CurrentSchemaVersion {
		return fmt.Errorf("state schema %d is newer than this binary supports (%d); upgrade RemoteHound", s.SchemaVersion, model.CurrentSchemaVersion)
	}
	if s.SchemaVersion < 2 {
		// v2: users may link several provider identities. The single legacy
		// subject ("oidc"/"proxy:…") becomes the first identity.
		for _, u := range s.Users {
			if u.Subject != "" && len(u.Identities) == 0 {
				prov, sub := "oidc", u.Subject
				if p, rest, ok := strings.Cut(u.Subject, ":"); ok && (p == "proxy" || p == "dev") {
					prov, sub = p, rest
				}
				u.Identities = []model.UserIdentity{{Provider: prov, Subject: sub, Email: u.Email, LinkedAt: u.CreatedAt}}
			}
			u.Subject = ""
		}
	}
	// RDP certificate checking left the service options (where operators
	// could set it) for an admin-only setting. guacd reads only the exact
	// value "true" as true and anything else stored there (false, "", a typo)
	// as its default, false, so certificates were checked: that stays verify.
	// "true" was already RemoteHound's default, so the device inherits the
	// server setting (ignore unless an admin changes it).
	// No schema bump: an older binary reading this state just sees no option,
	// which it treats as ignore-cert=true, its old default.
	for _, d := range s.Devices {
		for i := range d.Services {
			svc := &d.Services[i]
			v, ok := svc.Options["ignore-cert"]
			if !ok {
				continue
			}
			if v != "true" && svc.Kind == model.ServiceRDP && svc.CertMode == "" {
				svc.CertMode = model.RDPCertVerify
			}
			delete(svc.Options, "ignore-cert")
		}
	}
	s.SchemaVersion = model.CurrentSchemaVersion
	return nil
}

// ---- pagination helper shared by list endpoints (API-7) --------------------

// Page applies cursor pagination over a sorted slice of IDs. The token is the
// last ID of the previous page; a token that names no item (removed, filtered
// out, or aged out since) is a 400 BAD_PAGE_TOKEN, and the client loads the
// list again from the first page.
func Page(ids []string, pageSize int, token string) (page []string, next string, err error) {
	return PageOf(ids, func(id string) string { return id }, pageSize, token)
}

// PageOf is Page over sorted items, id giving each item's ID.
func PageOf[T any](items []T, id func(T) string, pageSize int, token string) (page []T, next string, err error) {
	if pageSize <= 0 {
		pageSize = 50
	}
	if pageSize > 200 {
		pageSize = 200
	}
	start := 0
	if token != "" {
		start = -1
		for i, it := range items {
			if id(it) == token {
				start = i + 1
				break
			}
		}
		if start < 0 {
			return nil, "", apierr.BadPageToken()
		}
	}
	end := start + pageSize
	if end >= len(items) {
		return items[start:], "", nil
	}
	return items[start:end], id(items[end-1]), nil
}

// Contains reports whether q (lower-cased) appears in any field (filter helper).
func Contains(q string, fields ...string) bool {
	if q == "" {
		return true
	}
	q = strings.ToLower(q)
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}
