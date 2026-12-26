package audit

// @feature:audit

import (
	"context"
	"testing"

	"github.com/jchirayath/remotehound/internal/core/apierr"
)

// Page pages like List, and a cursor that is no longer among the recent
// events (pruned, or never one) is BAD_PAGE_TOKEN instead of an empty page
// that looks like the end of the log.
func TestPageRefusesUnknownCursor(t *testing.T) {
	l, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for range 3 {
		l.Record(context.Background(), "a.one", Success, "", nil)
	}
	first, next, err := l.Page(Query{Limit: 2})
	if err != nil || len(first) != 2 || next == "" {
		t.Fatalf("first page: %d %q %v", len(first), next, err)
	}
	rest, next, err := l.Page(Query{Limit: 2, Before: next})
	if err != nil || len(rest) != 1 || next != "" {
		t.Fatalf("second page: %d %q %v", len(rest), next, err)
	}
	evs, next, err := l.Page(Query{Limit: 2, Before: "aud_gone"})
	if e := apierr.As(err); err == nil || e.Code != apierr.CodeBadPageToken || e.Status != 400 || evs != nil || next != "" {
		t.Fatalf("unknown cursor: %v %q %v", evs, next, err)
	}
}
