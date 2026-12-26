package audit

// @feature:audit

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/logx"
)

// testKey is a fixed redaction key, as the server's would be.
func testKey(k string) func([]byte) []byte {
	return func(b []byte) []byte {
		m := hmac.New(sha256.New, []byte(k))
		m.Write(b)
		return m.Sum(nil)
	}
}

func setClock(t *testing.T, now time.Time) {
	t.Helper()
	clock = func() time.Time { return now }
	t.Cleanup(func() { clock = time.Now })
}

func openKeyed(t *testing.T, dir, key string) *Log {
	t.Helper()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	l.SetRedactKey(testKey(key))
	t.Cleanup(func() { l.Close() })
	return l
}

// A value marked RedactAfter stays readable until its time, then the
// retention pass replaces it with a keyed hash: the same value gives the same
// hash (still linkable), and the chain still verifies, before and after.
func TestRedactAfterHashesOnlyWhenDue(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	setClock(t, t0)
	l := openKeyed(t, dir, "k1")
	ctx := context.Background()
	l.Record(ctx, "auth.login", Denied, "", map[string]any{"email": RedactAfter("eve@example.org", 30*24*time.Hour), "provider": "oidc"})
	l.Record(ctx, "auth.login", Denied, "", map[string]any{"email": RedactAfter("eve@example.org", 30*24*time.Hour)})
	l.Record(ctx, "auth.login", Denied, "", map[string]any{"email": RedactAfter("mallory@example.org", 30*24*time.Hour)})
	l.Record(ctx, "x.other", Success, "", map[string]any{"n": 3})
	if n, err := l.Verify(); err != nil || n != 4 {
		t.Fatalf("verify before: %d %v", n, err)
	}
	evs, _ := l.List(Query{Event: "auth.login"})
	if evs[2].Attrs["email"] != "eve@example.org" || evs[2].Attrs["provider"] != "oidc" {
		t.Fatalf("value not readable before its time: %+v", evs[2].Attrs)
	}

	if n, err := l.RedactDue(t0.Add(29 * 24 * time.Hour)); err != nil || n != 0 {
		t.Fatalf("redacted early: %d %v", n, err)
	}
	n, err := l.RedactDue(t0.Add(31 * 24 * time.Hour))
	if err != nil || n != 3 {
		t.Fatalf("RedactDue: %d %v", n, err)
	}
	if n, err := l.Verify(); err != nil || n != 4 {
		t.Fatalf("verify after redaction: %d %v", n, err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if strings.Contains(string(b), "eve@example.org") || strings.Contains(string(b), "mallory@") {
		t.Fatalf("plain value left in the file:\n%s", b)
	}
	evs, _ = l.List(Query{Event: "auth.login"})
	a, b2, c := evs[2].Attrs["email"], evs[1].Attrs["email"], evs[0].Attrs["email"]
	as, _ := a.(string)
	if !strings.HasPrefix(as, RedactedPrefix) || a != b2 || a == c {
		t.Fatalf("hashes: %v %v %v (same address must match, others differ)", a, b2, c)
	}
	if evs[2].Attrs["provider"] != "oidc" {
		t.Fatal("other attrs changed")
	}
	// A second pass has nothing left to do; a reopened log reads the hashes.
	if n, _ := l.RedactDue(t0.Add(40 * 24 * time.Hour)); n != 0 {
		t.Fatalf("second pass redacted %d", n)
	}
	l.Close()
	l2 := openKeyed(t, dir, "k1")
	evs, _ = l2.List(Query{Event: "auth.login"})
	if evs[2].Attrs["email"] != a {
		t.Fatalf("reloaded: %v", evs[2].Attrs)
	}
	if n, err := l2.Verify(); err != nil || n != 4 {
		t.Fatalf("verify reopened: %d %v", n, err)
	}
}

// Editing a value that waits for redaction is detected (the chain hash
// covers its keyed hash, which Verify recomputes), and so is stripping the
// schedule or replacing the hash.
func TestVerifyDetectsEditsToRedactableValues(t *testing.T) {
	for name, edit := range map[string]func(string) string{
		"value edited": func(s string) string { return strings.Replace(s, "eve@example.org", "bob@example.org", 1) },
		"schedule removed": func(s string) string {
			i := strings.Index(s, `"redact":`)
			j := strings.Index(s[i:], "],") + i + 2
			return s[:i] + s[j:]
		},
		"value dropped": func(s string) string { return strings.Replace(s, `"email":"eve@example.org",`, "", 1) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			l := openKeyed(t, dir, "k1")
			l.Record(context.Background(), "auth.login", Denied, "", map[string]any{"email": RedactAfter("eve@example.org", time.Hour), "provider": "oidc"})
			l.Record(context.Background(), "x.after", Success, "", nil)
			l.Close()
			p := filepath.Join(dir, "audit.jsonl")
			b, _ := os.ReadFile(p)
			out := edit(string(b))
			if out == string(b) {
				t.Fatal("edit did not apply")
			}
			_ = os.WriteFile(p, []byte(out), 0o600)
			l2 := openKeyed(t, dir, "k1")
			if _, err := l2.Verify(); err == nil {
				t.Fatalf("%s: not detected", name)
			}
		})
	}
}

// Records written while a redaction rewrites the file are kept, in order,
// and the chain verifies.
func TestRedactKeepsRecordsWrittenMeanwhile(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Now().UTC()
	l := openKeyed(t, dir, "k1")
	for i := 0; i < 50; i++ {
		l.Record(context.Background(), "auth.login", Denied, "", map[string]any{"email": RedactAfter("eve@example.org", -time.Minute)})
	}
	setPruneHook(t, func() {
		for i := 0; i < 5; i++ {
			l.Record(context.Background(), "x.during", Success, "", nil)
		}
	})
	n, err := l.RedactDue(t0.Add(time.Minute))
	if err != nil || n != 50 {
		t.Fatalf("RedactDue: %d %v", n, err)
	}
	l.Record(context.Background(), "x.after", Success, "", nil)
	if n, err := l.Verify(); err != nil || n != 56 {
		t.Fatalf("verify: %d %v", n, err)
	}
}

// Without a server key the log still hashes values with a key of its own
// (never a plain, unkeyed hash a dictionary could reverse).
func TestRedactWithoutServerKey(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.Record(context.Background(), "auth.login", Denied, "", map[string]any{"email": RedactAfter("eve@example.org", -time.Minute)})
	if n, err := l.RedactDue(time.Now().Add(time.Minute)); err != nil || n != 1 {
		t.Fatalf("RedactDue: %d %v", n, err)
	}
	if _, err := l.Verify(); err != nil {
		t.Fatal(err)
	}
	evs, _ := l.List(Query{})
	plain := sha256.Sum256([]byte("eve@example.org"))
	if s, _ := evs[0].Attrs["email"].(string); strings.Contains(s, hex.EncodeToString(plain[:8])) || !strings.HasPrefix(s, RedactedPrefix) {
		t.Fatalf("email: %v", evs[0].Attrs["email"])
	}
}

// The log line of a record never shows a value waiting for redaction (logs
// are shipped elsewhere and cannot be redacted later): only its keyed hash.
func TestLogLineShowsOnlyTheHash(t *testing.T) {
	var buf bytes.Buffer
	logx.Init(&buf, logx.Resource{ServiceName: "test"}, "INFO")
	t.Cleanup(func() { logx.Init(io.Discard, logx.Resource{ServiceName: "test"}, "INFO") })
	l := openKeyed(t, t.TempDir(), "k1")
	l.Record(context.Background(), "session.file_transfer", Success, "", map[string]any{"file_name": RedactAfter("payroll-2026.xlsx", time.Hour)})
	var nilLog *Log
	nilLog.Record(context.Background(), "session.file_transfer", Success, "", map[string]any{"file_name": RedactAfter("salaries.xlsx", time.Hour)})
	if strings.Contains(buf.String(), "payroll") || strings.Contains(buf.String(), "salaries") || !strings.Contains(buf.String(), RedactedPrefix) {
		t.Fatalf("log: %s", buf.String())
	}
}
