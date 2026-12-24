package audit

// @feature:audit

import (
	"context"
	"testing"

	"github.com/jchirayath/remotehound/internal/core/authz"
)

// Invalid UTF-8 in a User-Agent, a string attr or a nested value still
// verifies: chainHash and the written line both go through json.Marshal,
// which writes the same replacement characters in both.
func TestInvalidUTF8RecordVerifies(t *testing.T) {
	l, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx := authz.WithActor(context.Background(), &authz.Actor{UserID: "usr_a", Email: "a\xff@example.com", Role: "admin"})
	ctx = WithOrigin(ctx, Origin{ClientAddress: "192.0.2.1", UserAgent: "agent\xff\xfe/1.0 \xe2\x82"})
	l.Record(ctx, "test.utf8", Success, "device:dev_1", map[string]any{
		"name": "caf\xe9", "list": []string{"\xc3"}, "nested": map[string]any{"k\xff": "v\xff"},
	})
	l.Record(ctx, "test.after", Success, "", nil)
	if n, err := l.Verify(); err != nil || n != 2 {
		t.Fatalf("verify: %d records, %v", n, err)
	}
}
