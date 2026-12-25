package api

// @feature:audit

import (
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/metrics"
)

// Refused web-page links come from anyone who knows a host name: a loop of
// them writes a burst of audit records per address, not one each, while
// every refusal is still counted. Another address has its own allowance.
func TestWebDeniedAuditIsBoundedPerAddress(t *testing.T) {
	log, err := audit.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Audit: log}
	h := WebHooks{S: s}
	const reason = "bad_link" // a refusal anyone can cause without a secret
	before := metrics.Default.Value("remotehound_web_denied_total", "reason", reason)
	deny := func(addr string) {
		r := httptest.NewRequest("GET", "/__remotehound/open?token=x", nil)
		r.RemoteAddr = addr
		h.Denied(r, reason, nil)
	}
	for i := 0; i < 200; i++ {
		deny("203.0.113.7:4000")
	}
	evs, _ := log.List(audit.Query{Event: "session.web_denied"})
	if n := len(evs); n < webDeniedBurst || n > webDeniedBurst+2 {
		t.Fatalf("one address: %d audit records for 200 refusals, want about %d", n, webDeniedBurst)
	}
	if got := metrics.Default.Value("remotehound_web_denied_total", "reason", reason) - before; got != 200 {
		t.Fatalf("counted %v refusals, want 200", got)
	}
	deny("198.51.100.9:4000")
	evs2, _ := log.List(audit.Query{Event: "session.web_denied"})
	if len(evs2) != len(evs)+1 {
		t.Fatal("another address was held back by the first")
	}
	// A leaked link used from the flooding address: always audited.
	r := httptest.NewRequest("GET", "/__remotehound/open?token=x", nil)
	r.RemoteAddr = "203.0.113.7:4000"
	h.Denied(r, "wrong_browser", map[string]any{"service": "svc_1", "owner": "usr_1"})
	if evs3, _ := log.List(audit.Query{Event: "session.web_denied"}); len(evs3) != len(evs2)+1 {
		t.Fatal("a wrong_browser refusal was hidden by a flood of cheap ones")
	}
}

// IPv6: the bound is per /64, so a flood from fresh addresses of one /64
// shares one allowance.
func TestWebDeniedAuditIsBoundedPerIPv6Prefix(t *testing.T) {
	log, err := audit.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := WebHooks{S: &Server{Audit: log}}
	for i := 0; i < 100; i++ {
		r := httptest.NewRequest("GET", "/__remotehound/open?token=x", nil)
		r.RemoteAddr = fmt.Sprintf("[2001:db8:1:2::%x]:4000", i+1)
		h.Denied(r, "bad_link", nil)
	}
	if evs, _ := log.List(audit.Query{Event: "session.web_denied"}); len(evs) > webDeniedBurst+2 {
		t.Fatalf("one /64: %d audit records for 100 refusals from distinct addresses", len(evs))
	}
}

// Spreading the refusals over the /64s of one /48 does not reset the bound:
// the site shares netShare clients' allowance.
func TestWebDeniedAuditIsBoundedPerIPv6Site(t *testing.T) {
	log, err := audit.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := WebHooks{S: &Server{Audit: log}}
	for i := 0; i < 1000; i++ {
		r := httptest.NewRequest("GET", "/__remotehound/open?token=x", nil)
		r.RemoteAddr = fmt.Sprintf("[2001:db8:1:%x::1]:4000", i) // a new /64 each time
		h.Denied(r, "bad_link", nil)
	}
	if evs, _ := log.List(audit.Query{Event: "session.web_denied"}); len(evs) > webDeniedBurst*netShare+2 {
		t.Fatalf("one /48: %d audit records for 1000 refusals from distinct /64s", len(evs))
	}
}
