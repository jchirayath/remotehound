package store

import (
	"bytes"
	"errors"
	"fmt"
	"io"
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
	return b.PutFrom(ns, id, bytes.NewReader(data), int64(len(data)), nil)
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

// Delete removes ns/id (no error if it is already gone), and what a write cut
// off by a crash may have left of it.
func (b *Blobs) Delete(ns, id string) error {
	p, err := b.path(ns, id)
	if err != nil {
		return err
	}
	for _, f := range []string{p + ".tmp", p} {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// List returns the IDs stored under ns, sorted (none when ns does not exist).
// Temporary files of an interrupted write are not values and are left out.
func (b *Blobs) List(ns string) ([]string, error) {
	if !blobName.MatchString(ns) {
		return nil, fmt.Errorf("invalid blob namespace %q", ns)
	}
	entries, err := os.ReadDir(filepath.Join(b.dir, ns)) // sorted by name
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() && blobName.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// ErrTooLarge: PutFrom's reader went past its limit; nothing was stored.
var ErrTooLarge = errors.New("blob larger than its limit")

// PutFrom streams r into ns/id, for values too large to hold in memory (the
// IP location databases). At most max bytes are taken (ErrTooLarge past
// that). check, when set, sees the complete temporary file before it
// replaces the old value; an error from it leaves the old value in place.
func (b *Blobs) PutFrom(ns, id string, r io.Reader, max int64, check func(f *os.File) error) error {
	p, err := b.path(ns, id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o600) // #nosec G304 -- validated name under the data dir
	if err != nil {
		return err
	}
	fail := func(err error) error { f.Close(); os.Remove(tmp); return err }
	n, err := io.Copy(f, io.LimitReader(r, max+1))
	if err != nil {
		return fail(err)
	}
	if n > max {
		return fail(ErrTooLarge)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if check != nil {
		if err := check(f); err != nil {
			return fail(err)
		}
	}
	err = f.Close()
	if err == nil {
		err = os.Rename(tmp, p)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// Open opens ns/id for reading, or returns (nil, nil) when it does not
// exist. A value replaced later stays readable through the open file.
func (b *Blobs) Open(ns, id string) (*os.File, error) {
	p, err := b.path(ns, id)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p) // #nosec G304 -- validated name under the data dir
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return f, err
}
