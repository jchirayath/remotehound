package device

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/guac"
	"github.com/jchirayath/remotehound/internal/health"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/posture"
)

// InheritPosture puts d at risk when it is a re-enrolment of a quarantined
// machine (same serial, or SameMachine), so re-enrolling cannot clear a
// quarantine (ADR-0015 decision 9). It returns the quarantined device, or nil.
// Called inside a store transaction: at redeem (before replace removes the
// old entry) and at each agent login (the serial arrives then).
func InheritPosture(st *model.State, d *model.Device, now time.Time) *model.Device {
	return posture.Inherit(st, d, SameMachine, now)
}

// AuditInherited records that d started at risk because it matched the
// quarantined device o.
func AuditInherited(ctx context.Context, log *audit.Log, deviceID string, o *model.Device) {
	log.Record(ctx, "device.posture_at_risk", audit.Success, "device:"+deviceID, map[string]any{"device_id": deviceID, "by": "system",
		"findings": []string{posture.ReasonReenrolled}, "matched_device_id": o.ID, "matched_device_name": o.Name})
}

// atRisk is the session refusal for a quarantined device (ADR-0015 §7).
func atRiskDetail(name string) string {
	return name + " is at risk (its malware protection reported a threat, or an admin marked it), so new sessions are refused until an admin checks it and clears it on the device's page. Tasks still run, so an admin can fix it."
}

type postureOverrideKey struct{}

// WithPostureOverride marks a connect request as an admin's "connect anyway"
// to a device at risk (ADR-0015 decision 2). The HTTP layer adds it only after
// the admin confirmed a passkey; connectTarget still checks the permission.
func WithPostureOverride(ctx context.Context) context.Context {
	return context.WithValue(ctx, postureOverrideKey{}, true)
}

func postureOverride(ctx context.Context) bool {
	v, _ := ctx.Value(postureOverrideKey{}).(bool)
	return v
}

// AdmitSession implements tunnel.SessionGate (ADR-0015 §7): a connection to a
// device at risk is closed before it reaches the device, unless an admin's
// "connect anyway" link for that device and service is still pending. This is
// what stops a Guacamole token minted before the quarantine (a reconnect, or
// the connection picked again from Guacamole's home page) from opening a new
// connection: the gate only sees the link once.
func (s *Service) AdmitSession(deviceID, kind string) bool {
	var risk bool
	s.Store.View(func(st *model.State) { risk = posture.AtRisk(st, deviceID) })
	if !risk {
		return true
	}
	now := time.Now()
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	for i, p := range s.pending {
		if p.deviceID == deviceID && p.kind == kind && p.postureOverride && p.until.After(now) {
			// One connection per override link: used up here, so another
			// token cannot ride on the admin's link while it is pending.
			// (The entry stays for session attribution.)
			s.pending[i].postureOverride = false
			s.pending[i].admitted = true
			return true
		}
	}
	return false
}

// BlobAllowed is the Guacamole gate's posture check (ADR-0015 §7): a connect
// link minted before the device was quarantined (valid up to the connect
// token lifetime) is refused, unless it was an admin's "connect anyway"; a
// join link into a session on a device at risk is refused too. A connect link
// this server run did not mint (or one past its life) is refused as invalid:
// fail closed, since its device cannot be known.
func (s *Service) BlobAllowed(d guac.AuthData) error {
	type want struct{ device, join string }
	var ws []want
	s.pendMu.Lock()
	for _, c := range d.Connections {
		switch {
		case c.Join != "":
			ws = append(ws, want{join: c.Join})
		case c.ID != "":
			m, ok := s.minted[c.ID]
			if !ok || !m.until.After(time.Now()) {
				// Fail closed: a link this server run did not mint (or one past
				// its life) cannot be checked, so it is refused.
				s.pendMu.Unlock()
				return fmt.Errorf("%w: connection not minted by this server run", guac.ErrBadBlob)
			}
			if !m.postureOverride {
				ws = append(ws, want{device: m.deviceID})
			}
		}
	}
	s.pendMu.Unlock()
	if len(ws) == 0 {
		return nil
	}
	var name string
	unknownJoin := false
	s.Store.View(func(st *model.State) {
		for _, w := range ws {
			id := w.device
			if w.join != "" {
				id = ""
				for _, ss := range st.Sessions {
					if ss.GuacConnID == w.join {
						id = ss.DeviceID
						break
					}
				}
				if id == "" { // fail closed: a join into no known session
					unknownJoin = true
					return
				}
			}
			if d := st.Devices[id]; d != nil && posture.AtRisk(st, id) {
				name = d.Name
				return
			}
		}
	})
	if unknownJoin {
		return fmt.Errorf("%w: join into an unknown session", guac.ErrBadBlob)
	}
	if name != "" {
		return apierr.Conflict(apierr.CodeDeviceAtRisk, atRiskDetail(name))
	}
	return nil
}

// postureFilter is the device list's ?posture= value for a device: at_risk,
// incomplete (the latest report could not read detections), weak (reporting,
// with a posture weakness at warning or worse), ok or unknown.
func postureFilter(b posture.Brief, rep health.Report) string {
	if b.State != "ok" {
		return b.State
	}
	for _, is := range rep.Issues {
		if strings.HasPrefix(is.Rule, "posture_") && health.Rank(is.Level) >= health.Rank(health.Warning) {
			return "weak"
		}
	}
	return "ok"
}
