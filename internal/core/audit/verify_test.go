package audit

// @feature:audit

import (
	"context"
	"sync"
	"testing"
)

// Verify reads without holding the log's lock: records written while it runs
// neither wait for it nor make it report a broken chain.
func TestVerifyWhileRecording(t *testing.T) {
	l, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for i := 0; i < 2000; i++ {
		l.Record(context.Background(), "test.before", Success, "x", nil)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			l.Record(context.Background(), "test.during", Success, "x", nil)
		}
	}()
	n, err := l.Verify()
	wg.Wait()
	if err != nil || n < 2000 {
		t.Fatalf("Verify during writes: %d records, %v", n, err)
	}
	if n, err := l.Verify(); err != nil || n < 2500 {
		t.Fatalf("Verify after: %d records, %v", n, err)
	}
}
