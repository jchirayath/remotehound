package store

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestBlobsList(t *testing.T) {
	dir := t.TempDir()
	b := NewBlobs(dir)
	if got, err := b.List("none"); err != nil || len(got) != 0 {
		t.Fatalf("missing namespace: %v %v", got, err)
	}
	if _, err := b.List("../state"); err == nil {
		t.Fatal("a path was accepted as a namespace")
	}
	for _, id := range []string{"b", "a"} {
		if err := b.Put("ns", id, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	// A temp file from an interrupted write and a folder are not values.
	if err := os.WriteFile(filepath.Join(dir, "blobs", "ns", "c.tmp"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "blobs", "ns", "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := b.List("ns"); err != nil || !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("list: %v %v", got, err)
	}
}

// Neither a failed write nor a deletion leaves part of a value on the disk.
func TestBlobsLeaveNoTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	b := NewBlobs(dir)
	tmp := filepath.Join(dir, "blobs", "ns", "a.tmp")
	gone := func(when string) {
		t.Helper()
		if _, err := os.Stat(tmp); !os.IsNotExist(err) {
			t.Fatalf("%s: temporary file is still there (%v)", when, err)
		}
	}
	// A folder with content in the value's place makes the rename fail.
	if err := os.MkdirAll(filepath.Join(dir, "blobs", "ns", "a", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := b.Put("ns", "a", []byte("secret")); err == nil {
		t.Fatal("replaced a folder")
	}
	gone("failed write")
	if err := os.RemoveAll(filepath.Join(dir, "blobs", "ns", "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmp, []byte("half a val"), 0o600); err != nil { // a crash during a write
		t.Fatal(err)
	}
	if err := b.Delete("ns", "a"); err != nil {
		t.Fatal(err)
	}
	gone("deleted")
}
