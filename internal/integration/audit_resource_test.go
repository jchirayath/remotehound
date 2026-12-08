package integration

// @kind:integration
// @feature:audit

import (
	"net/url"
	"strings"
	"testing"
)

// A refused request names its target from the URL path; the audit trail
// records that ID only when it looks like one, so a caller cannot write their
// own text into it (here a forged second line), on any refusal path.
func TestRefusalsDoNotAuditRawPathText(t *testing.T) {
	h := start(t)
	forged := "dev_x\nAudit: user.delete success"
	h.do("PATCH", "/api/v1/devices/"+url.PathEscape(forged), map[string]any{"name": "x"}, 404, nil, "If-Match", `"x"`)
	var aud struct {
		Data []struct{ Event, Outcome, Resource string }
	}
	h.do("GET", "/api/v1/audit?page_size=200", nil, 200, &aud)
	found := false
	for _, e := range aud.Data {
		if strings.Contains(e.Resource, "\n") || strings.Contains(e.Resource, "Audit:") {
			t.Fatalf("raw path text in the audit trail: %+v", e)
		}
		if e.Event == "device.update" && e.Resource == "device:invalid" {
			found = true
		}
	}
	if !found {
		t.Fatal("the refused update is not audited as device:invalid")
	}
}
