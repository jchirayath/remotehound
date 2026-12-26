package device

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/guac"
	"github.com/jchirayath/remotehound/internal/health"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/posture"
)

// ErrNotMinted: a link that opened with the Guacamole key but that this server
// run never minted (ADR-0018 signals it). A join into a session that has since
// gone is refused with guac.ErrBadBlob too, but was minted here: not signaled.
var ErrNotMinted = fmt.Errorf("%w: connection not minted by this server run", guac.ErrBadBlob)

// InheritPosture puts d at risk when it is a re-enrollment of a quarantined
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

// overrideArm is how long an admin's "connect anyway" link, once the Guacamole
// gate has redeemed it, may admit its one connection: guacd connects to the
// device within seconds of the sign-in.
const overrideArm = 30 * time.Second

// OverrideRedeemed arms the "connect anyway" links in d: the Guacamole gate
// calls it once it has redeemed d for the admin it was minted for. Until then
// AdmitSession lets nothing in on them, so the tunnel's one admission (which
// cannot see which Guacamole token guacd is serving) is open for seconds after
// the admin's own sign-in, not for the link's whole life, and a token minted
// before the quarantine cannot take it while the admin has not opened the link.
func (s *Service) OverrideRedeemed(d guac.AuthData) {
	now := time.Now()
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	for _, c := range d.Connections {
		if c.ID == "" {
			continue
		}
		for i, p := range s.pending {
			if p.connID == c.ID && p.postureOverride && p.until.After(now) {
				s.pending[i].armedUntil = now.Add(overrideArm)
			}
		}
	}
}

// ForgetLinks drops the pending connect links for deviceID made by the users
// in lost (they can no longer reach it), so a connection guacd opens is never
// credited to them. Their minted entries stay: the gate refuses those links
// with a 404 (BlobAllowed) rather than as unknown. It returns how many links
// were dropped.
func (s *Service) ForgetLinks(deviceID string, lost map[string]bool) int {
	if len(lost) == 0 {
		return 0
	}
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	n := 0
	kept := s.pending[:0]
	for _, p := range s.pending {
		if p.deviceID == deviceID && lost[p.userID] {
			n++
			continue
		}
		kept = append(kept, p)
	}
	s.pending = kept
	return n
}

// AdmitSession implements tunnel.SessionGate (ADR-0015 §7): a connection to a
// device at risk is closed before it reaches the device, unless an admin's
// "connect anyway" link for that device and service was just redeemed by the
// Guacamole gate (OverrideRedeemed). This is what stops a Guacamole token
// minted before the quarantine (a reconnect, or the connection picked again
// from Guacamole's home page) from opening a new connection: the gate only
// sees the link once.
func (s *Service) AdmitSession(deviceID, kind string) bool {
	var risk, refused bool
	s.Store.View(func(st *model.State) {
		risk = posture.AtRisk(st, deviceID)
		// An added service (ADR-0020) admits only while it is approved: a
		// token minted before a refusal or a target change cannot ride on.
		if strings.HasPrefix(kind, model.ExtraServicePrefix+"_") {
			d := st.Devices[deviceID]
			ex := (*model.Service)(nil)
			if d != nil {
				ex = d.ExtraService(kind)
			}
			refused = ex == nil || ex.State != model.ServiceApproved
		}
	})
	if refused {
		return false
	}
	if !risk {
		return true
	}
	now := time.Now()
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	for i, p := range s.pending {
		if p.deviceID == deviceID && p.kind == kind && p.postureOverride && p.until.After(now) && p.armedUntil.After(now) {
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

// BlobAllowed is the Guacamole gate's check of a link at sign-in, against the
// device as it is now, not as it was when the link was minted (valid up to the
// connect token lifetime):
//   - a person who can no longer connect to the device (it moved to a group
//     they are not in, or their role or groups changed) is refused as for a
//     device they cannot see (404), and so is a join without a live share;
//   - a link to a device at risk is refused (ADR-0015 §7) unless it was an
//     admin's "connect anyway", and so is a join into a session on one.
//
// A connect link this server run did not mint (or one past its life) is
// refused as invalid: fail closed, since its device cannot be known.
func (s *Service) BlobAllowed(d guac.AuthData, a *authz.Actor) error {
	type want struct {
		device, join string
		override     bool
	}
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
				return ErrNotMinted
			}
			ws = append(ws, want{device: m.deviceID, override: m.postureOverride})
		}
	}
	s.pendMu.Unlock()
	if len(ws) == 0 {
		return nil
	}
	var name string
	unknownJoin, lost := "", false
	now := time.Now()
	// A join into a session that has ended: the history has it (read before
	// the state's lock is taken; only joins the state does not know about).
	endedJoin := map[string]*model.Session{}
	s.Store.View(func(st *model.State) {
		live := map[string]bool{}
		for _, ss := range st.Sessions {
			live[ss.GuacConnID] = true
		}
		for _, w := range ws {
			if w.join != "" && !live[w.join] {
				endedJoin[w.join] = nil
			}
		}
	})
	if h := s.Store.History(); len(endedJoin) > 0 && h != nil {
		_ = store.ScanSessions(h, true, func(_ store.HistoryRecord, ss *model.Session) bool {
			if x, want := endedJoin[ss.GuacConnID]; want && x == nil {
				endedJoin[ss.GuacConnID] = ss
			}
			return true
		})
	}
	s.Store.View(func(st *model.State) {
		for _, w := range ws {
			id := w.device
			if w.join != "" {
				var sess *model.Session
				for _, ss := range st.Sessions {
					if ss.GuacConnID == w.join {
						sess = ss
						break
					}
				}
				if sess == nil {
					sess = endedJoin[w.join]
				}
				if sess == nil { // fail closed: a join into no known session
					unknownJoin = w.join
					return
				}
				id = sess.DeviceID
				dev := st.Devices[id]
				if dev == nil || !authz.CanJoinSession(a, sess, dev.GroupID, now) {
					lost = true
					return
				}
			} else if dev := st.Devices[id]; dev == nil || !authz.Can(a, authz.DeviceConnect, authz.Resource{GroupID: dev.GroupID}) {
				lost = true
				return
			}
			// An override counts only while its person may still override (a
			// demoted admin's link is a plain link again).
			override := w.override && st.Devices[id] != nil && authz.Can(a, authz.DevicePosture, authz.Resource{GroupID: st.Devices[id].GroupID})
			if d := st.Devices[id]; d != nil && !override && posture.AtRisk(st, id) {
				name = d.Name
				return
			}
		}
	})
	if unknownJoin != "" {
		if s.joinMinted(unknownJoin, now) {
			return fmt.Errorf("%w: join into an unknown session", guac.ErrBadBlob) // minted here; its session is gone
		}
		return ErrNotMinted
	}
	if lost {
		return apierr.NotFound(apierr.CodeDeviceNotFound, "No device with that ID (or you cannot see it).")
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
