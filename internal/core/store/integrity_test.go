package store

// @feature:security

import (
	"crypto/hmac"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/jchirayath/remotehound/internal/model"
)

func mac(b []byte) []byte { m := hmac.New(sha256.New, []byte("k")); m.Write(b); return m.Sum(nil) }

// @kind:unit
// The keyed checksum: absent at first, matching after RemoteHound's own
// writes, mismatching after anyone else's, and not checked after a recovery.
func TestVerifyMACAcrossStarts(t *testing.T) {
	dir := t.TempDir()
	fs, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := fs.VerifyMAC(mac); got != MACMissing {
		t.Fatalf("first start: %s", got)
	}
	if err := fs.SetMAC(mac); err != nil {
		t.Fatal(err)
	}
	if err := fs.Update(func(s *model.State) error { s.Groups["g"] = &model.Group{Name: "x"}; return nil }); err != nil {
		t.Fatal(err)
	}
	again, _ := Open(dir, nil)
	if got := again.VerifyMAC(mac); got != MACOK {
		t.Fatalf("after own writes: %s", got)
	}
	p := filepath.Join(dir, "state.json")
	b, _ := os.ReadFile(p)
	_ = os.WriteFile(p, append(b, ' '), 0o600)
	edited, _ := Open(dir, nil)
	if got := edited.VerifyMAC(mac); got != MACMismatch {
		t.Fatalf("after someone else's write: %s", got)
	}
	if got := edited.VerifyMAC(func(b []byte) []byte { return []byte("other key") }); got != MACMismatch {
		t.Fatalf("another key: %s", got)
	}
	_ = os.WriteFile(p, []byte("{broken"), 0o600)
	rec, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := rec.VerifyMAC(mac); got != MACRecovered {
		t.Fatalf("recovered from backup: %s", got)
	}
}

// @kind:unit
// DiskChanged: quiet for RemoteHound's own writes, once per outside change
// (the file kept, the newest 3 only), and once for a deleted file.
func TestDiskChanged(t *testing.T) {
	dir := t.TempDir()
	fs, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ch, _, _ := fs.DiskChanged(); ch {
		t.Fatal("changed right after open")
	}
	_ = fs.Update(func(s *model.State) error { s.Groups["g"] = &model.Group{Name: "x"}; return nil })
	if ch, _, _ := fs.DiskChanged(); ch {
		t.Fatal("own write reported")
	}
	p := filepath.Join(dir, "state.json")
	for i := 0; i < 5; i++ {
		b, _ := os.ReadFile(p)
		_ = os.WriteFile(p, append(b, ' '), 0o600)
		ch, kept, err := fs.DiskChanged()
		if err != nil || !ch || kept == "" {
			t.Fatalf("outside write %d: %v %q %v", i, ch, kept, err)
		}
		if ch, _, _ := fs.DiskChanged(); ch {
			t.Fatal("the same change reported twice")
		}
	}
	kept, _ := filepath.Glob(filepath.Join(dir, changedPrefix+"*"))
	if len(kept) > keepChanged {
		t.Fatalf("%d copies kept", len(kept))
	}
	_ = os.Remove(p)
	if ch, kept, _ := fs.DiskChanged(); !ch || kept != "deleted" {
		t.Fatalf("deleted file: %v %q", ch, kept)
	}
	if ch, _, _ := fs.DiskChanged(); ch {
		t.Fatal("deletion reported twice")
	}
}

// @kind:unit
// state.json gone but its backup there: RemoteHound starts from the backup,
// says so, and writes the state and its checksum again (it used to refuse to
// start).
func TestSetMACAfterRecovery(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetMAC(mac)
	for i := 0; i < 2; i++ { // two writes, so state.json.bak exists
		if err := st.Update(func(s *model.State) error { s.Settings.SessionAbsoluteHours = 12 + i; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join(dir, "state.json")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := st2.VerifyMAC(mac); got != MACRecovered {
		t.Fatalf("verify after recovery: %s", got)
	}
	if err := st2.SetMAC(mac); err != nil {
		t.Fatalf("SetMAC after recovery: %v", err)
	}
	st3, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := st3.VerifyMAC(mac); got != MACOK {
		t.Fatalf("next start: %s", got)
	}
}

// @kind:unit
// DiskChanged reads and hashes state.json without holding the store lock (a
// large file would otherwise stall every request), and a write of this
// process landing while it reads is not taken for someone else's.
func TestDiskChangedReadsOutsideTheLock(t *testing.T) {
	dir := t.TempDir()
	fs, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { diskRead = os.ReadFile })
	locked := false
	diskRead = func(p string) ([]byte, error) {
		if fs.mu.TryLock() {
			fs.mu.Unlock()
		} else {
			locked = true
		}
		return os.ReadFile(p) // #nosec G304 -- test temp dir
	}
	if ch, _, err := fs.DiskChanged(); ch || err != nil {
		t.Fatalf("changed right after open: %v %v", ch, err)
	}
	if locked {
		t.Fatal("state.json was read with the store lock held")
	}
	// Our own write between the read and the comparison: the bytes read are
	// the previous write's, which no longer match; not an outside change.
	diskRead = func(p string) ([]byte, error) {
		b, err := os.ReadFile(p) // #nosec G304 -- test temp dir
		if uerr := fs.Update(func(s *model.State) error { s.Groups["g"] = &model.Group{Name: "x"}; return nil }); uerr != nil {
			t.Fatal(uerr)
		}
		return b, err
	}
	if ch, kept, err := fs.DiskChanged(); ch || err != nil {
		t.Fatalf("own concurrent write reported as outside change: %v %q %v", ch, kept, err)
	}
	diskRead = os.ReadFile
	if ch, _, _ := fs.DiskChanged(); ch {
		t.Fatal("own write reported")
	}
	p := filepath.Join(dir, "state.json")
	b, _ := os.ReadFile(p)
	_ = os.WriteFile(p, append(b, ' '), 0o600)
	if ch, kept, err := fs.DiskChanged(); !ch || kept == "" || err != nil {
		t.Fatalf("outside write: %v %q %v", ch, kept, err)
	}
}
