package notify

// @feature:security

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
)

// @kind:unit
// Every integrity signal is mailed at once, in its own category that nobody
// can opt out of, with its own hourly budget: a flood of them folds into the
// digest without taking other alerts' budget, and other alerts cannot take
// theirs.
func TestIntegritySignalsAreMailedWithTheirOwnBudget(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	n, m := newN(&now)
	var asked []string
	n.Recipients = func(cat string) []string { asked = append(asked, cat); return []string{"ada@example.com"} }
	if slices.Contains(Categories, CatIntegrity) {
		t.Fatal("integrity is a category people can opt out of")
	}
	events := []audit.Event{
		{Event: "integrity.session_unclaimed", Outcome: audit.Failure, Resource: "device:dev_a", Attrs: map[string]any{"service": "rdp", "reason": "not_guacd", "origin": "10.0.0.9"}},
		{Event: "integrity.guac_link_forged", Outcome: audit.Failure, ClientAddress: "203.0.113.9"},
		{Event: "integrity.session_forged", Outcome: audit.Failure, Attrs: map[string]any{"claimed_email": "ada@example.com"}},
		{Event: "integrity.state_changed", Outcome: audit.Failure, Attrs: map[string]any{"when": "stopped"}},
		{Event: "integrity.state_changed", Outcome: audit.Failure, Attrs: map[string]any{"when": "checksum_missing"}},
		{Event: "integrity.state_changed", Outcome: audit.Failure, Attrs: map[string]any{"when": "future_times"}},
		{Event: "integrity.state_changed", Outcome: audit.Failure, Attrs: map[string]any{"when": "history_stopped", "error": "line 3: chain broken"}},
		{Event: "integrity.restart_changed", Outcome: audit.Success, Attrs: map[string]any{"version_to": "b", "first_start": true}},
		{Event: "integrity.audit_broken", Outcome: audit.Failure, Attrs: map[string]any{"error": "record 12"}},
		{Event: "integrity.restart_changed", Outcome: audit.Success, Attrs: map[string]any{"version_from": "a", "version_to": "b", "changed": []string{"RH_SMTP_HOST"}}},
	}
	for _, e := range events {
		n.OnAudit(e)
	}
	if err := n.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.msgs) != len(events) {
		t.Fatalf("%d e-mails for %d signals", len(m.msgs), len(events))
	}
	for _, want := range []string{"Connection nobody asked for", "Forged connect link refused", "Forged sign-in refused",
		"State file changed while RemoteHound was stopped", "State file checksum was deleted",
		"State file holds sign-in times in the future", "Session history was edited", "RemoteHound started without a record of earlier starts", "Audit log was edited", "RemoteHound restarted with changes"} {
		if !slices.ContainsFunc(m.msgs, func(s sent) bool { return strings.Contains(s.subject, want) }) {
			t.Fatalf("no e-mail %q in %+v", want, m.msgs)
		}
	}
	if !slices.ContainsFunc(m.msgs, func(s sent) bool {
		return strings.Contains(s.body, "RH_SMTP_HOST") && strings.Contains(s.body, "a → b")
	}) {
		t.Fatal("restart e-mail does not name the changed setting and version")
	}
	if !slices.Contains(asked, CatIntegrity) {
		t.Fatalf("recipients asked for %v", asked)
	}

	// The budget: beyond integrityPerHour they fold into the digest...
	m.msgs = nil
	for i := 0; i < integrityPerHour+5; i++ {
		n.OnAudit(audit.Event{Event: "integrity.session_forged", Outcome: audit.Failure})
	}
	_ = n.SendQueued(context.Background())
	if len(m.msgs) != integrityPerHour-len(events) {
		t.Fatalf("%d integrity e-mails sent past the budget", len(m.msgs))
	}
	// ...and the shared budget other alerts use is untouched.
	m.msgs = nil
	n.OnAudit(audit.Event{Event: "device.create", Outcome: audit.Success, Resource: "device:dev_b"})
	_ = n.SendQueued(context.Background())
	if len(m.msgs) != 1 {
		t.Fatal("integrity signals used up the shared budget")
	}
}
