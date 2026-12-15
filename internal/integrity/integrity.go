// Package integrity raises integrity signals (ADR-0018): signs that the
// server's secrets or files are being misused — a connection nobody asked
// for, a link or session cookie RemoteHound never issued, its state file or
// audit log edited, a restart with another version or configuration.
//
// Contract:
//   - Signal is the one way to raise one: one audit record (integrity.<name>),
//     one log line and one metric. internal/notify turns the record into an
//     instant e-mail that admins cannot opt out of.
//   - The detectors live with what they watch (internal/device, internal/api,
//     internal/auth, internal/app); this package holds what they share: the
//     names, the signal, and the start fingerprint (Fingerprint, Compare).
//   - It never blocks anything itself; refusing (a forged link or cookie) is
//     the detector's decision.
package integrity

import (
	"context"
	"log/slog"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
)

// The signals (audit event names).
const (
	SessionUnclaimed = "integrity.session_unclaimed"
	GuacLinkForged   = "integrity.guac_link_forged"
	SessionForged    = "integrity.session_forged"
	StateChanged     = "integrity.state_changed"
	AuditBroken      = "integrity.audit_broken"
	RestartChanged   = "integrity.restart_changed"
)

// Recorder is the audit log (audit.Log), or a test double.
type Recorder interface {
	Record(ctx context.Context, event, outcome, resource string, attrs map[string]any)
}

// Signal records one integrity signal. A restart with changes is expected
// after a deploy, so it is recorded as a success and logged as a warning; the
// others are failures, logged as errors.
func Signal(ctx context.Context, rec Recorder, event, resource string, attrs map[string]any) {
	outcome, level := audit.Failure, slog.LevelError
	if event == RestartChanged {
		outcome, level = audit.Success, slog.LevelWarn
	}
	metrics.Default.Inc("remotehound_integrity_signals_total", "Integrity signals raised (ADR-0018), by signal.", "signal", event)
	logx.L().Log(ctx, level, "Integrity signal", logx.Event(event), slog.String("app.resource", resource))
	if rec != nil {
		rec.Record(ctx, event, outcome, resource, attrs)
	}
}
