package audit

// @feature:audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/metrics"
)

func TestRecordChainsAndVerifies(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := authz.WithActor(context.Background(), &authz.Actor{UserID: "usr_1", Email: "a@x", Role: "admin"})
	ctx = WithOrigin(ctx, Origin{ClientAddress: "203.0.113.9"})
	l.Record(ctx, "device.delete", Success, "device:dev_1", map[string]any{"password": "hunter2"})
	l.Record(ctx, "settings.update", Success, "settings", nil)
	if n, err := l.Verify(); err != nil || n != 2 {
		t.Fatalf("verify: n=%d err=%v", n, err)
	}
	evs, _ := l.List(Query{})
	if len(evs) != 2 || evs[0].Event != "settings.update" || evs[1].UserRoles[0] != "admin" || evs[1].ClientAddress != "203.0.113.9" {
		t.Fatalf("list: %+v", evs)
	}
	if evs[1].Attrs["password"] != "[REDACTED]" {
		t.Fatal("secret attr stored in audit")
	}
	l.Close()
}

func TestVerifyDetectsEdits(t *testing.T) {
	dir := t.TempDir()
	l, _ := Open(dir)
	l.Record(context.Background(), "a.one", Success, "", nil)
	l.Record(context.Background(), "a.two", Success, "", nil)
	l.Close()
	p := filepath.Join(dir, "audit.jsonl")
	b, _ := os.ReadFile(p)
	_ = os.WriteFile(p, []byte(strings.Replace(string(b), "a.one", "a.0ne", 1)), 0o600)
	l2, _ := Open(dir)
	if _, err := l2.Verify(); err == nil {
		t.Fatal("edited audit record not detected")
	}
}

func TestPruneKeepsChainVerifiable(t *testing.T) {
	dir := t.TempDir()
	l, _ := Open(dir)
	for i := 0; i < 5; i++ {
		l.Record(context.Background(), "x.event", Success, "", nil)
	}
	dropped, err := l.Prune(time.Now().Add(time.Hour)) // drop everything older than the future: all
	if err != nil || dropped != 5 {
		t.Fatalf("prune: %d %v", dropped, err)
	}
	l.Record(context.Background(), "y.event", Success, "", nil)
	if n, err := l.Verify(); err != nil || n != 1 {
		t.Fatalf("chain broken after prune: n=%d err=%v", n, err)
	}
	// The record landed in the file at the log's path (not an unlinked one).
	b, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil || strings.Count(string(b), "\n") != 1 || !strings.Contains(string(b), "y.event") {
		t.Fatalf("file after prune: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.jsonl.tmp")); !os.IsNotExist(err) {
		t.Fatalf("temp file left behind: %v", err)
	}
}

// A prune whose rename fails leaves the live file and handle as they were:
// later records still land and the chain still verifies.
func TestPruneRenameFailureKeepsRecording(t *testing.T) {
	dir := t.TempDir()
	l, _ := Open(dir)
	defer l.Close()
	for i := 0; i < 3; i++ {
		l.Record(context.Background(), "x.event", Success, "", nil)
	}
	rename = func(string, string) error { return os.ErrPermission }
	defer func() { rename = os.Rename }()
	if _, err := l.Prune(time.Now().Add(time.Hour)); err == nil {
		t.Fatal("prune reported success with a failed rename")
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.jsonl.tmp")); !os.IsNotExist(err) {
		t.Fatalf("temp file left behind: %v", err)
	}
	l.Record(context.Background(), "y.event", Success, "", nil)
	if n, err := l.Verify(); err != nil || n != 4 {
		t.Fatalf("after failed prune: n=%d err=%v", n, err)
	}
}

// A refused request often names its target from the URL path: the resource is
// kept only when its ID looks like one, so nobody can write their own text
// (a forged line, markup, a path, something huge) into the audit trail,
// whichever producer recorded it.
func TestResourceIsBounded(t *testing.T) {
	for in, want := range map[string]string{
		"device:dev_0123456789abcdef":        "device:dev_0123456789abcdef",
		"recording:s1.guac":                  "recording:s1.guac",
		"job:audit-verify":                   "job:audit-verify",
		"":                                   "",
		"device:":                            "device:invalid",
		"device:" + strings.Repeat("a", 129): "device:invalid",
		"device:" + strings.Repeat("b", 128): "device:" + strings.Repeat("b", 128),
		"device:dev_x\nforged line":          "device:invalid",
		"device:dev_<script>":                "device:invalid",
		"recording:../../etc/passwd":         "recording:invalid",
		"session:ses_1:extra":                "session:invalid",
		"Bad Kind:dev_1":                     "invalid",
		"dev_plain":                          "dev_plain",
	} {
		if got := safeResource(in); got != want {
			t.Errorf("safeResource(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWriteFailureIsCounted(t *testing.T) {
	l, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l.Close() // the file handle is closed: the next write fails
	before := metrics.Default.Value("remotehound_audit_write_failures_total")
	l.Record(context.Background(), "x.event", Success, "", nil)
	if got := metrics.Default.Value("remotehound_audit_write_failures_total"); got != before+1 {
		t.Fatalf("audit write failures counter = %v, want %v", got, before+1)
	}
}

// Record stamps the time before it takes the lock, so neighbors can land
// slightly out of order. A cutoff between them must not drop a record from
// the middle of the file: that would break the chain and look like tampering.
func TestPruneDropsOnlyTheLeadingRun(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	stamps := []time.Duration{0, time.Second, 3 * time.Second, 2 * time.Second, 4 * time.Second}
	i := 0
	clock = func() time.Time { d := stamps[i]; i++; return base.Add(d) }
	t.Cleanup(func() { clock = time.Now })
	l, _ := Open(t.TempDir())
	for range stamps {
		l.Record(context.Background(), "x.event", Success, "", nil)
	}
	// Cutoff 2.5 s: records at 0 s and 1 s go; the 2 s record sits after the
	// 3 s one, so it stays with everything after the first kept record.
	dropped, err := l.Prune(base.Add(2500 * time.Millisecond))
	if err != nil || dropped != 2 {
		t.Fatalf("prune: dropped=%d err=%v, want 2", dropped, err)
	}
	if n, err := l.Verify(); err != nil || n != 3 {
		t.Fatalf("chain after prune: n=%d err=%v, want 3 records and no error", n, err)
	}
}
