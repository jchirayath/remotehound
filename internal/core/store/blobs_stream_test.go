package store

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func TestPutFromLimitAndCheck(t *testing.T) {
	b := NewBlobs(t.TempDir())
	if err := b.PutFrom("geo", "country", strings.NewReader("v1"), 10, nil); err != nil {
		t.Fatal(err)
	}
	// Over the limit, or refused by check: the old value stays, no temp file.
	if err := b.PutFrom("geo", "country", strings.NewReader("01234567890"), 10, nil); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over the limit: %v", err)
	}
	refuse := errors.New("bad file")
	var seen string
	err := b.PutFrom("geo", "country", strings.NewReader("v2"), 10, func(f *os.File) error {
		buf := make([]byte, 8)
		n, _ := f.ReadAt(buf, 0)
		seen = string(buf[:n])
		return refuse
	})
	if !errors.Is(err, refuse) || seen != "v2" {
		t.Fatalf("check: %v, saw %q", err, seen)
	}
	if got, _ := b.Get("geo", "country"); string(got) != "v1" {
		t.Fatalf("old value lost: %q", got)
	}
	if _, err := os.Stat(b.dir + "/geo/country.tmp"); !os.IsNotExist(err) {
		t.Fatal("temp file left behind")
	}
	// An open file keeps reading the value it opened after a replacement.
	f, _ := b.Open("geo", "country")
	defer f.Close()
	if err := b.PutFrom("geo", "country", strings.NewReader("v3"), 10, nil); err != nil {
		t.Fatal(err)
	}
	old, _ := io.ReadAll(f)
	now, _ := b.Get("geo", "country")
	if string(old) != "v1" || string(now) != "v3" {
		t.Fatalf("open %q, stored %q", old, now)
	}
	if f, err := b.Open("geo", "missing"); f != nil || err != nil {
		t.Fatal("missing blob")
	}
	if _, err := b.Open("../x", "y"); err == nil {
		t.Fatal("path in namespace accepted")
	}
}
