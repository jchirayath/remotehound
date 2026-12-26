// Package audit is CORE-4: record(ctx, event, outcome, resource, attrs).
//
// Contract (LOG-5): one call emits (a) one structured log record via logx and
// (b) one append-only line in <data>/audit.jsonl, hash-chained (each record
// carries the SHA-256 of the previous one) so truncation or edits are
// detectable by Verify. The actor is identified by internal user ID; email is
// carried for readability in the activity feed. A failed audit write is itself
// logged at ERROR (LOG-9 alert: audit-write failure).
package audit

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
)

// Outcomes (app.outcome).
const (
	Success = "success"
	Failure = "failure"
	Denied  = "denied"
)

// Event is one audit record.
type Event struct {
	ID            string         `json:"id"`
	Timestamp     time.Time      `json:"timestamp"`
	Event         string         `json:"event"`
	Outcome       string         `json:"outcome"`
	UserID        string         `json:"user_id,omitempty"`
	UserEmail     string         `json:"user_email,omitempty"`
	UserRoles     []string       `json:"user_roles,omitempty"`
	ClientAddress string         `json:"client_address,omitempty"`
	UserAgent     string         `json:"user_agent,omitempty"`
	Resource      string         `json:"resource,omitempty"`
	Attrs         map[string]any `json:"attrs,omitempty"`
	RequestID     string         `json:"request_id,omitempty"`
	PrevHash      string         `json:"prev_hash"`
	Hash          string         `json:"hash"`
}

// Origin carries request facts audit needs (set by the HTTP middleware).
type Origin struct {
	ClientAddress string
	UserAgent     string
}

type originKey struct{}

// WithOrigin attaches o to ctx.
func WithOrigin(ctx context.Context, o Origin) context.Context {
	return context.WithValue(ctx, originKey{}, o)
}

// Log is the audit sink.
type Log struct {
	mu      sync.Mutex
	pruneMu sync.Mutex // serializes Prune (one temp file)
	path    string
	f       *os.File
	last    string
	recent  []Event // newest last, capped
	maxKeep int

	subscriber func(Event)
}

// Open opens (or creates) the audit file and loads recent records.
func Open(dataDir string) (*Log, error) {
	p := filepath.Join(dataDir, "audit.jsonl")
	l := &Log{path: p, maxKeep: 20000}
	if err := l.load(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- fixed path
	if err != nil {
		return nil, err
	}
	l.f = f
	return l, nil
}

func (l *Log) load() error {
	f, err := os.Open(l.path) // #nosec G304 -- fixed path
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue // Verify reports corruption; loading stays resilient
		}
		l.keep(e)
		l.last = e.Hash
	}
	return sc.Err()
}

func (l *Log) keep(e Event) {
	l.recent = append(l.recent, e)
	if len(l.recent) > l.maxKeep {
		l.recent = l.recent[len(l.recent)-l.maxKeep:]
	}
}

// Close flushes and closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	return l.f.Close()
}

// clock stamps records; tests replace it.
var clock = time.Now

// Record is THE audit call. resource is "kind:id" (e.g. "device:dev_x").
func (l *Log) Record(ctx context.Context, event, outcome, resource string, attrs map[string]any) {
	resource = safeResource(resource)
	a := authz.ActorFrom(ctx)
	o, _ := ctx.Value(originKey{}).(Origin)
	sc := logx.ScopeFrom(ctx)
	e := Event{
		ID:            ids.New("aud"),
		Timestamp:     clock().UTC(),
		Event:         validText(event),
		Outcome:       outcome,
		ClientAddress: validText(o.ClientAddress),
		UserAgent:     validText(o.UserAgent),
		Resource:      resource,
		Attrs:         sanitize(attrs),
		RequestID:     validText(sc.RequestID),
	}
	if a != nil && !a.Anonymous() {
		e.UserID, e.UserEmail, e.UserRoles = validText(a.UserID), validText(a.Email), []string{validText(a.Role)}
	}

	lvl := slog.LevelInfo
	if outcome == Denied || outcome == Failure {
		lvl = slog.LevelWarn
	}
	logArgs := []any{logx.Event(event), slog.String("app.outcome", outcome), slog.String("app.resource", resource), slog.Bool("app.audit", true)}
	for k, v := range e.Attrs {
		logArgs = append(logArgs, slog.Any("app."+k, v))
	}
	logx.L().Log(ctx, lvl, "Audit: "+event+" "+outcome, logArgs...)

	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e.PrevHash = l.last
	e.Hash = chainHash(e)
	line, err := json.Marshal(e)
	if err == nil {
		_, err = l.f.Write(append(line, '\n'))
	}
	if err != nil {
		metrics.Default.Inc("remotehound_audit_write_failures_total", "Audit records that could not be written to audit.jsonl (LOG-9).")
		logx.L().ErrorContext(ctx, "Audit write failed", logx.Event("audit.write_failed"), logx.Err(err))
		return
	}
	l.last = e.Hash
	l.keep(e)
	if l.subscriber != nil {
		// Called with the lock held, so subscribers see records in chain order;
		// they must not block (the notifier only enqueues).
		l.subscriber(e)
	}
}

// Subscribe registers fn to receive every record after it is written (one
// subscriber: the notifier). fn must return quickly and never call Record.
func (l *Log) Subscribe(fn func(Event)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.subscriber = fn
}

// safeResource is the resource as the audit trail may record it: "<kind>:<id>"
// with the ID kept only when it looks like one (at most 128 letters, digits,
// '_', '-' or '.'), else "<kind>:invalid". A refused request often names its
// target from the URL path or a query value, so this is where any text a
// caller sent is kept out of the trail (no control characters, no forged
// lines, nothing unbounded), whatever the producer passed.
func safeResource(r string) string {
	if r == "" {
		return ""
	}
	kind, id, ok := strings.Cut(r, ":")
	if !ok {
		if idLike(r, 128, true) {
			return r
		}
		return "invalid"
	}
	if !idLike(kind, 32, false) {
		return "invalid"
	}
	if !idLike(id, 128, true) {
		id = "invalid"
	}
	return kind + ":" + id
}

// idLike: 1..max letters, digits, '_' or '-' (and '.' when dots is set).
func idLike(s string, max int, dots bool) bool {
	if s == "" || len(s) > max {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || dots && c == '.') {
			return false
		}
	}
	return true
}

func sanitize(attrs map[string]any) map[string]any {
	if len(attrs) == 0 {
		return nil
	}
	out := make(map[string]any, len(attrs))
	for k, v := range attrs {
		if s, ok := v.(string); ok {
			v = logx.Redact(s)
		}
		if strings.Contains(strings.ToLower(k), "password") || strings.Contains(strings.ToLower(k), "secret") {
			v = "[REDACTED]"
		}
		out[validText(k)] = validValue(v)
	}
	return out
}

// validText replaces invalid UTF-8 with U+FFFD. The chain hash is taken over
// json.Marshal of the record and Verify re-marshals what it reads back; if a
// string held invalid bytes, the two encodings could differ (notably for map
// keys, whose order and identity change once replaced), and an honest record
// would fail Verify. Every text that reaches the record goes through here.
func validText(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

// validValue applies validText to the strings inside the attr shapes producers
// use (string, []string, []any, map[string]any, map[string]string), keeping
// every other type, numbers included, as it is.
func validValue(v any) any {
	switch t := v.(type) {
	case string:
		return validText(t)
	case []string:
		out := make([]string, len(t))
		for i, s := range t {
			out[i] = validText(s)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = validValue(x)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[validText(k)] = validValue(x)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(t))
		for k, x := range t {
			out[validText(k)] = validText(x)
		}
		return out
	}
	return v
}

func chainHash(e Event) string {
	e.Hash = ""
	b, _ := json.Marshal(e) // struct of plain types: cannot fail
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Query filters recent events, newest first.
type Query struct {
	Event   string
	Outcome string
	Limit   int
	Before  string // event ID cursor
	Visible func(Event) bool
}

// List returns newest-first events matching q and the next cursor; an
// unknown cursor gives no events (Page tells it apart).
func (l *Log) List(q Query) ([]Event, string) {
	out, next, _ := l.Page(q)
	return out, next
}

// Page is List for the API: a cursor that is not among the recent events (it
// aged out, or never was one) is a 400 BAD_PAGE_TOKEN.
func (l *Log) Page(q Query) ([]Event, string, error) {
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 50
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Event
	started := q.Before == ""
	for i := len(l.recent) - 1; i >= 0; i-- {
		e := l.recent[i]
		if !started {
			if e.ID == q.Before {
				started = true
			}
			continue
		}
		if q.Event != "" && !strings.HasPrefix(e.Event, q.Event) {
			continue
		}
		if q.Outcome != "" && e.Outcome != q.Outcome {
			continue
		}
		if q.Visible != nil && !q.Visible(e) {
			continue
		}
		if len(out) == q.Limit {
			return out, out[len(out)-1].ID, nil
		}
		out = append(out, e)
	}
	if !started {
		return nil, "", apierr.BadPageToken()
	}
	return out, "", nil
}

// Verify recomputes the chain over the whole file and returns the first problem.
// The file is opened and its size taken under the lock (both at a record
// boundary), then read without it, so Record is not held up by a long scan;
// records appended meanwhile are left for the next run.
func (l *Log) Verify() (records int, err error) {
	l.mu.Lock()
	f, err := os.Open(l.path) // #nosec G304 -- fixed path
	var size int64
	if err == nil {
		var fi os.FileInfo
		if fi, err = f.Stat(); err == nil {
			size = fi.Size()
		} else {
			f.Close()
		}
	}
	l.mu.Unlock()
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, size))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	prev := ""
	for sc.Scan() {
		records++
		var e Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return records, fmt.Errorf("record %d: unreadable: %w", records, err)
		}
		if records > 1 && e.PrevHash != prev {
			return records, fmt.Errorf("record %d (%s): chain broken (prev_hash mismatch)", records, e.ID)
		}
		if chainHash(e) != e.Hash {
			return records, fmt.Errorf("record %d (%s): hash mismatch (edited)", records, e.ID)
		}
		prev = e.Hash
	}
	return records, sc.Err()
}

// rename is os.Rename (a seam for tests).
var rename = os.Rename

// pruneHook runs while Prune rewrites the kept records (a seam for tests).
var pruneHook = func() {}

// Prune drops records older than cutoff by rewriting the file with the kept
// lines byte-for-byte unchanged, so their hashes still verify. The chain then
// starts at the first kept record (Verify accepts any prev_hash on record 1);
// the caller records an "audit.retention" event noting what was dropped.
//
// Like Verify, it opens the file and takes its size under the lock (a record
// boundary), then filters that prefix into a temp file without the lock, so
// Record is not held up for the rewrite. It then retakes the lock, appends
// the bytes recorded meanwhile verbatim (the first of them chains onto the
// last prefix record, which is kept unchanged, or becomes record 1 if that
// was dropped), syncs and renames over the live file. Prunes run one at a time.
func (l *Log) Prune(cutoff time.Time) (dropped int, err error) {
	l.pruneMu.Lock()
	defer l.pruneMu.Unlock()

	l.mu.Lock()
	f, err := os.Open(l.path) // #nosec G304 -- fixed path
	var size int64
	if err == nil {
		var fi os.FileInfo
		if fi, err = f.Stat(); err == nil {
			size = fi.Size()
		} else {
			f.Close()
		}
	}
	l.mu.Unlock()
	if err != nil {
		return 0, err
	}
	defer f.Close()

	tmp := l.path + ".tmp"
	// O_APPEND: after the rename this handle becomes the live log.
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- fixed path
	if err != nil {
		return 0, err
	}
	fail := func(err error) (int, error) {
		out.Close()
		_ = os.Remove(tmp)
		return 0, err
	}
	w := bufio.NewWriter(out)
	droppedIDs := map[string]struct{}{}
	sc := bufio.NewScanner(io.LimitReader(f, size))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	// Only the leading run of old records is dropped: Record stamps the time
	// before it takes the lock, so neighbors can be slightly out of order, and
	// dropping one from the middle would break the chain Verify checks.
	keeping := false
	for sc.Scan() {
		var e Event
		if !keeping && json.Unmarshal(sc.Bytes(), &e) == nil && e.Timestamp.Before(cutoff) {
			dropped++
			droppedIDs[e.ID] = struct{}{}
			continue
		}
		keeping = true
		_, _ = w.Write(sc.Bytes())
		_ = w.WriteByte('\n')
	}
	if err := sc.Err(); err != nil {
		return fail(err)
	}
	if dropped == 0 {
		return fail(nil)
	}
	if err := w.Flush(); err != nil {
		return fail(err)
	}
	pruneHook()

	l.mu.Lock()
	defer l.mu.Unlock()
	// Records written since size, unchanged and in order. Record writes only
	// under the lock, so nothing is added while this runs.
	if _, err := f.Seek(size, io.SeekStart); err != nil {
		return fail(err)
	}
	if _, err := io.Copy(w, f); err != nil {
		return fail(err)
	}
	if err := w.Flush(); err != nil {
		return fail(err)
	}
	if err := out.Sync(); err != nil {
		return fail(err)
	}
	// Rename over the live file, then keep writing through the temp file's
	// own handle (now the file at l.path): nothing can fail after the rename.
	// If the rename fails the old handle and file are untouched.
	if err := rename(tmp, l.path); err != nil {
		return fail(err)
	}
	l.f.Close()
	l.f = out
	// l.last is unchanged: the newest record is still the last line.
	kept := l.recent[:0]
	for _, e := range l.recent {
		if _, gone := droppedIDs[e.ID]; !gone {
			kept = append(kept, e)
		}
	}
	clear(l.recent[len(kept):])
	l.recent = kept
	return dropped, nil
}
