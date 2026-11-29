package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

// Blobs keeps larger, write-once values next to the state file instead of in
// it (the JSON document is rewritten on every change): device task output
// (ADR-0007). Each blob is one file, written atomically (temp file → fsync →
// rename), mode 600, under <data dir>/blobs/<namespace>/<id>.
type Blobs struct{ dir string }

// NewBlobs returns the blob store under the data directory.
func NewBlobs(dataDir string) *Blobs { return &Blobs{dir: filepath.Join(dataDir, "blobs")} }

// blobName: namespaces and IDs are opaque lower-case tokens (never paths).
var blobName = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

func (b *Blobs) path(ns, id string) (string, error) {
	if !blobName.MatchString(ns) || !blobName.MatchString(id) {
		return "", fmt.Errorf("invalid blob name %q/%q", ns, id)
	}
	return filepath.Join(b.dir, ns, id), nil
}

// Put stores data under ns/id, replacing any previous value.
func (b *Blobs) Put(ns, id string, data []byte) error {
	p, err := b.path(ns, id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- validated name under the data dir
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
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
	return os.Rename(tmp, p)
}

// Get returns ns/id, or (nil, nil) when it does not exist.
func (b *Blobs) Get(ns, id string) ([]byte, error) {
	p, err := b.path(ns, id)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p) // #nosec G304 -- validated name under the data dir
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// Delete removes ns/id (no error if it is already gone).
func (b *Blobs) Delete(ns, id string) error {
	p, err := b.path(ns, id)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
