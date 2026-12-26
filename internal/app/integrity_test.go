package app

// @feature:security

import (
	"crypto/hmac"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/integrity"
	"github.com/jchirayath/remotehound/internal/model"
)

// startOnce is one start's integrity work on dir, as New does it.
func startOnce(t *testing.T, dir, version string) {
	t.Helper()
	startWithKey(t, dir, version, "server-key")
}

func startWithKey(t *testing.T, dir, version, key string) {
	t.Helper()
	mac := func(b []byte) []byte { m := hmac.New(sha256.New, []byte(key)); m.Write(b); return m.Sum(nil) }
	st, err := store.Open(dir, nil, store.WithHistoryMAC(func(b []byte) []byte { return mac(append([]byte("history:"), b...)) }))
	if err != nil {
		t.Fatal(err)
	}
	verified := st.VerifyMAC(mac)
	if err := st.SetMAC(mac); err != nil {
		t.Fatal(err)
	}
	aud, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()
	if err := startIntegrity(st, aud, verified, mac, version, nil); err != nil {
		t.Fatal(err)
	}
	var ledger bool
	st.View(func(s *model.State) {
		ledger = s.SignIns != nil && s.LastStart != nil && s.LastStart.Version == version
	})
	if !ledger {
		t.Fatal("ledger or start record missing")
	}
}

func auditLines(t *testing.T, dir, event string) []string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, `"`+event+`"`) {
			out = append(out, l)
		}
	}
	return out
}

// @kind:unit
// The first start records itself quietly; a start with the same version and
// settings says nothing; another version or a changed setting is signaled
// with names only; a state file edited while stopped is signaled.
func TestStartIntegrity(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RH_SMTP_HOST", "mail.example.com")
	startOnce(t, dir, "v1")
	startOnce(t, dir, "v1")
	if n := len(auditLines(t, dir, integrity.RestartChanged)); n != 0 {
		t.Fatalf("unchanged restarts signaled %d times", n)
	}
	t.Setenv("RH_SMTP_HOST", "other.example.com")
	startOnce(t, dir, "v2")
	got := auditLines(t, dir, integrity.RestartChanged)
	if len(got) != 1 || !strings.Contains(got[0], "RH_SMTP_HOST") || !strings.Contains(got[0], `"v2"`) {
		t.Fatalf("restart with changes: %v", got)
	}
	if strings.Contains(got[0], "example.com") {
		t.Fatal("a configuration value reached the audit log")
	}
	// Edited while stopped.
	p := filepath.Join(dir, "state.json")
	b, _ := os.ReadFile(p)
	_ = os.WriteFile(p, append(b, ' '), 0o600)
	startOnce(t, dir, "v2")
	if l := auditLines(t, dir, integrity.StateChanged); len(l) != 1 || !strings.Contains(l[0], `"stopped"`) {
		t.Fatalf("state edited while stopped: %v", l)
	}
	// The checksum was rewritten: the next clean start says nothing more.
	startOnce(t, dir, "v2")
	if l := auditLines(t, dir, integrity.StateChanged); len(l) != 1 {
		t.Fatalf("clean start after an edit signaled again: %d", len(l))
	}
	// The checksum deleted (to hide an edit): signaled, not a quiet first start.
	_ = os.Remove(p + ".mac")
	startOnce(t, dir, "v2")
	if l := auditLines(t, dir, integrity.StateChanged); len(l) != 2 || !strings.Contains(l[1], `"checksum_missing"`) {
		t.Fatalf("deleted checksum: %v", l)
	}
	// An unreadable state file: started from a backup, signaled.
	_ = os.WriteFile(p, []byte("{"), 0o600)
	startOnce(t, dir, "v2")
	if l := auditLines(t, dir, integrity.StateChanged); len(l) != 3 || !strings.Contains(l[2], `"recovered"`) {
		t.Fatalf("start from a backup: %v", l)
	}
}

// @kind:unit
// A state that already has users but no start record (the record removed, or
// the first start of a version with these checks) is said once; a fresh
// install is not.
func TestStartIntegrityFirstStartWithUsers(t *testing.T) {
	dir := t.TempDir()
	startOnce(t, dir, "v1")
	if n := len(auditLines(t, dir, integrity.RestartChanged)); n != 0 {
		t.Fatalf("fresh install signaled %d times", n)
	}
	st, err := store.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(s *model.State) error {
		s.Users["u1"] = &model.User{Meta: model.Meta{ID: "u1"}, Email: "a@example.com"}
		s.LastStart = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	startOnce(t, dir, "v1")
	l := auditLines(t, dir, integrity.RestartChanged)
	if len(l) != 1 || !strings.Contains(l[0], `"first_start":true`) {
		t.Fatalf("start record removed: %v", l)
	}
	startOnce(t, dir, "v1")
	if n := len(auditLines(t, dir, integrity.RestartChanged)); n != 1 {
		t.Fatalf("said more than once: %d", n)
	}
}

// @kind:unit
// Rotating the server key makes the keyed checksum unverifiable: that start
// still reports the mismatch (the hint that the key changed comes from the
// file an intruder could edit), says the key seems to have changed, and marks
// the ledger so earlier sign-ins are refused quietly.
func TestStartIntegrityKeyRotation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RH_SMTP_HOST", "mail.example.com")
	t.Setenv("RH_PUBLIC_URL", "https://rh.example.com")
	t.Setenv("RH_SSH_PORT", "2222")
	startOnce(t, dir, "v1")
	startWithKey(t, dir, "v1", "rotated-key")
	if l := auditLines(t, dir, integrity.StateChanged); len(l) != 1 || !strings.Contains(l[0], `"key_changed":true`) {
		t.Fatalf("mismatch after key rotation: %v", l)
	}
	if l := auditLines(t, dir, integrity.RestartChanged); len(l) != 1 || !strings.Contains(l[0], `"all_changed":true`) {
		t.Fatalf("key rotation not reported: %v", l)
	}
	st, err := store.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.View(func(s *model.State) {
		if s.SignIns == nil || s.SignIns.RestoredAt.IsZero() {
			t.Fatal("ledger not marked after an unverifiable start")
		}
	})
}

// @kind:unit
// A proxy variable Go reads by itself counts as a configuration change.
func TestStartIntegrityProxyEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HTTPS_PROXY", "")
	startOnce(t, dir, "v1")
	t.Setenv("HTTPS_PROXY", "http://10.0.0.9:3128")
	startOnce(t, dir, "v1")
	if l := auditLines(t, dir, integrity.RestartChanged); len(l) != 1 || !strings.Contains(l[0], "HTTPS_PROXY") || strings.Contains(l[0], "10.0.0.9") {
		t.Fatalf("proxy change: %v", l)
	}
}

// @kind:unit
// A sign-in ledger with times in the future (only an edit puts them there) is
// clamped to now at start and reported, even when the checksum was redone.
func TestStartIntegrityFutureLedgerTimes(t *testing.T) {
	dir := t.TempDir()
	startOnce(t, dir, "v1")
	mac := func(b []byte) []byte { m := hmac.New(sha256.New, []byte("server-key")); m.Write(b); return m.Sum(nil) }
	st, err := store.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetMAC(mac); err != nil {
		t.Fatal(err)
	}
	far := time.Now().Add(10 * 365 * 24 * time.Hour)
	if err := st.Update(func(s *model.State) error { s.SignIns.Since = far; return nil }); err != nil {
		t.Fatal(err)
	}
	startOnce(t, dir, "v1")
	if l := auditLines(t, dir, integrity.StateChanged); len(l) != 1 || !strings.Contains(l[0], `"future_times"`) {
		t.Fatalf("future ledger times: %v", l)
	}
	st2, err := store.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	st2.View(func(s *model.State) {
		if s.SignIns.Since.After(time.Now().Add(time.Minute)) {
			t.Fatalf("Since still in the future: %s", s.SignIns.Since)
		}
	})
}

// @kind:unit
// The session history is part of the state's integrity: an edit while
// RemoteHound was stopped is signaled at start, one while it runs by the
// state-integrity job, each as integrity.state_changed (once per problem).
func TestHistoryTamperIsSignaled(t *testing.T) {
	dir := t.TempDir()
	startOnce(t, dir, "v1")
	mac := func(b []byte) []byte { m := hmac.New(sha256.New, []byte("server-key")); m.Write(b); return m.Sum(nil) }
	hopt := store.WithHistoryMAC(func(b []byte) []byte { return mac(append([]byte("history:"), b...)) })
	st, err := store.Open(dir, nil, hopt)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetMAC(mac); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"ses_a", "ses_b"} {
		if err := st.Update(func(s *model.State) error {
			s.Sessions[id] = &model.Session{Meta: model.Meta{ID: id}, UserID: "usr_a", StartedAt: time.Now(), EndedAt: time.Now()}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join(dir, store.HistoryFile)
	b, _ := os.ReadFile(p)
	edited := strings.Replace(string(b), `"usr_a"`, `"usr_x"`, 1)
	if err := os.WriteFile(p, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	// While running: the job.
	aud, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := checkStateFile(t.Context(), st, aud); err != nil {
			t.Fatal(err)
		}
	}
	aud.Close()
	got := auditLines(t, dir, integrity.StateChanged)
	if len(got) != 1 || !strings.Contains(got[0], `"history_running"`) || !strings.Contains(got[0], "line 1") {
		t.Fatalf("running: %v", got)
	}
	// At the next start.
	startOnce(t, dir, "v1")
	got = auditLines(t, dir, integrity.StateChanged)
	if len(got) != 2 || !strings.Contains(got[1], `"history_stopped"`) {
		t.Fatalf("start: %v", got)
	}
}
