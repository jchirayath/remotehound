package api

// @feature:audit

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// A User-Agent cut for logs and audit records never ends mid-character.
func TestTruncateKeepsUTF8(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{
		{"Mozilla", 10, "Mozilla"},
		{"Mozilla", 7, "Mozilla"},
		{"Mozilla", 3, "Moz"},
		{"abé", 3, "ab"},  // é is 2 bytes: cut before it
		{"abé", 4, "abé"}, // fits
		{"a€", 3, "a"},    // € is 3 bytes
		{"a😀b", 4, "a"},   // 😀 is 4 bytes
		{"a😀b", 5, "a😀"},
		{"", 0, ""},
	} {
		got := truncate(c.in, c.n)
		if got != c.want || !utf8.ValidString(got) {
			t.Errorf("truncate(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
	long := strings.Repeat("é", 200) // 400 bytes
	if got := truncate(long, 255); len(got) != 254 || !utf8.ValidString(got) {
		t.Fatalf("long: %d bytes, valid=%v", len(got), utf8.ValidString(got))
	}
}
