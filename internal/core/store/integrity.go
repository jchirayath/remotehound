package store

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Integrity of state.json (ADR-0018). Only this process writes the file, and it
// keeps the state in memory, so the file differing from what it last wrote
// means something else wrote it; and a keyed checksum beside it shows, at the
// next start, whether it changed while the process was stopped.

// MACResult is what VerifyMAC found.
type MACResult string

const (
	MACOK        MACResult = "ok"
	MACMissing   MACResult = "missing"   // no checksum yet (first start with it, or deleted)
	MACMismatch  MACResult = "mismatch"  // the file is not what was last written
	MACRecovered MACResult = "recovered" // started from a backup: nothing to compare
)

// keepChanged: copies of an externally changed state.json kept for inspection.
const keepChanged = 3

// changedPrefix names those copies: state.json.changed-<time>.
const changedPrefix = "state.json.changed-"

// VerifyMAC compares state.json with the checksum the last write left beside
// it. Call it once, right after Open and before any write.
func (fs *FileStore) VerifyMAC(mac func([]byte) []byte) MACResult {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	if fs.recovered != "" {
		return MACRecovered
	}
	want, err := os.ReadFile(fs.path + ".mac") // #nosec G304 -- data dir
	if err != nil {
		return MACMissing
	}
	b, err := os.ReadFile(fs.path) // #nosec G304 -- data dir
	if err != nil {
		return MACMismatch
	}
	got, err := hex.DecodeString(strings.TrimSpace(string(want)))
	if err != nil || !hmac.Equal(got, mac(b)) {
		return MACMismatch
	}
	return MACOK
}

// SetMAC makes every later write also write state.json.mac, and writes it
// now for the current file.
func (fs *FileStore) SetMAC(mac func([]byte) []byte) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.mac = mac
	b, err := os.ReadFile(fs.path) // #nosec G304 -- data dir
	if fs.recovered != "" || fs.moved || errors.Is(err, os.ErrNotExist) {
		// Started from a backup (or the file is gone, or Open moved ended
		// sessions to the history): write the state this process holds, which
		// also writes its checksum.
		return fs.persist(fs.state)
	}
	if err != nil {
		return err
	}
	fs.lastSum = sha256.Sum256(b)
	fs.writes++
	return writeFileAtomic(fs.path+".mac", []byte(hex.EncodeToString(mac(b))+"\n"))
}

// diskRead reads state.json for DiskChanged (a test seam).
var diskRead = os.ReadFile

// DiskChanged reports whether state.json differs from what this process last
// wrote, once per distinct change: the changed file is copied aside
// (state.json.changed-<time>, the newest 3 kept) and keptAs names the copy
// ("deleted" when the file is gone). The live state is not touched: the next
// write replaces the file with it.
//
// The file is read and hashed without the store lock (it is the whole state,
// and the lock is exclusive), then compared under it with what this process
// wrote. A write of ours landing during the read (writes counts it) makes the
// bytes read unreliable either way: the check is skipped, and the next one
// sees the file as it is.
func (fs *FileStore) DiskChanged() (changed bool, keptAs string, err error) {
	fs.mu.RLock()
	gen := fs.writes
	fs.mu.RUnlock()
	b, err := diskRead(fs.path) // #nosec G304 -- data dir
	var sum [32]byte
	gone := errors.Is(err, os.ErrNotExist)
	if err != nil && !gone {
		return false, "", err
	}
	if !gone {
		sum = sha256.Sum256(b)
	}
	fs.mu.Lock()
	if fs.writes != gen {
		fs.mu.Unlock()
		return false, "", nil
	}
	if gone {
		defer fs.mu.Unlock()
		if fs.reportedGone {
			return false, "", nil
		}
		fs.reportedGone = true
		return true, "deleted", nil
	}
	fs.reportedGone = false
	if sum == fs.lastSum || sum == fs.reported {
		fs.mu.Unlock()
		return false, "", nil
	}
	fs.reported = sum
	fs.mu.Unlock()
	// The copy aside is of the bytes compared, written outside the lock too.
	name := changedPrefix + time.Now().UTC().Format("20060102T150405Z")
	if err := os.WriteFile(filepath.Join(fs.dir, name), b, 0o600); err != nil {
		return true, "", err
	}
	old, _ := filepath.Glob(filepath.Join(fs.dir, changedPrefix+"*"))
	slices.Sort(old)
	for len(old) > keepChanged {
		_ = os.Remove(old[0])
		old = old[1:]
	}
	return true, name, nil
}
