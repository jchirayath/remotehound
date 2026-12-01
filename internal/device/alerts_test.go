package device

// @feature:device-alerts

import (
	"strings"
	"testing"
)

func TestAuditIDIsBounded(t *testing.T) {
	for in, want := range map[string]string{
		"dev_0123456789abcdef":  "dev_0123456789abcdef",
		"":                      "invalid",
		strings.Repeat("a", 65): "invalid",
		"dev_x\nforged line":    "invalid",
		"dev_<script>":          "invalid",
		"../../etc":             "invalid",
		strings.Repeat("b", 64): strings.Repeat("b", 64),
	} {
		if got := auditID(in); got != want {
			t.Errorf("auditID(%q) = %q, want %q", in, got, want)
		}
	}
}
