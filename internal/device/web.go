package device

// Web pages on devices (ADR-0020 §2): the device layer behind internal/svcproxy.
// The proxy asks here, from memory, which service a host label belongs to
// and whether a person may still use it; the console's Open mints the link.

import (
	"context"
	"log/slog"
	"net"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/posture"
	"github.com/jchirayath/remotehound/internal/svcproxy"
)

// webTarget is the proxy's view of an approved web service.
func webTarget(d *model.Device, ex *model.Service) svcproxy.Target {
	return svcproxy.Target{DeviceID: d.ID, ServiceID: ex.ID, Kind: ex.Kind, TargetHost: ex.TargetHost, TargetPort: ex.TargetPort,
		CertFingerprint: ex.CertFingerprint}
}

// WebResolve finds the approved web service of an active device whose host
// label is label (svcproxy.Hooks).
func (s *Service) WebResolve(label string) (svcproxy.Target, bool) {
	var t svcproxy.Target
	found := false
	s.Store.View(func(st *model.State) {
		for _, d := range st.Devices {
			for i := range d.ExtraServices {
				ex := &d.ExtraServices[i]
				if ex.WebHost == label && model.WebKind(ex.Kind) && ex.State == model.ServiceApproved && d.Status == model.DeviceActive {
					t, found = webTarget(d, ex), true
					return
				}
			}
		}
	})
	return t, found
}

// WebLive says why o may no longer use t ("" = may): the same checks as a
// Guacamole session's (user, sign-out generation, the session limits in
// Settings, with use of the page counting as activity), plus device.connect
// on the device's group, the service still approved with the same ID, and
// the device not at risk (svcproxy.Hooks).
func (s *Service) WebLive(o svcproxy.Owner, t svcproxy.Target, lastUsed, now time.Time) string {
	reason := ""
	s.Store.View(func(st *model.State) {
		u, ok := st.Users[o.UserID]
		switch {
		case !ok:
			reason = "user_deleted"
			return
		case u.Disabled:
			reason = "user_disabled"
			return
		case u.SessionGen != o.Gen:
			reason = "sessions_ended"
			return
		}
		if !o.IssuedAt.IsZero() { // behind a sign-in proxy the proxy times sessions
			abs := time.Duration(st.Settings.SessionAbsoluteHours) * time.Hour
			idle := time.Duration(st.Settings.SessionIdleMinutes) * time.Minute
			if abs > 0 && now.Sub(o.IssuedAt) > abs {
				reason = "absolute_timeout"
				return
			}
			if idle > 0 && now.Sub(lastUsed) > idle {
				reason = "idle_timeout"
				return
			}
		}
		d, ok := st.Devices[t.DeviceID]
		a := &authz.Actor{UserID: u.ID, Email: u.Email, Name: u.DisplayName, Role: u.Role, GroupIDs: append([]string{}, u.GroupIDs...)}
		if !ok || !authz.Can(a, authz.DeviceConnect, authz.Resource{GroupID: d.GroupID}) {
			reason = "no_access"
			return
		}
		if d.Status != model.DeviceActive {
			reason = "device_disabled"
			return
		}
		ex := d.ExtraService(t.ServiceID)
		if ex == nil || ex.State != model.ServiceApproved || !model.WebKind(ex.Kind) {
			reason = "not_approved"
			return
		}
		if posture.AtRisk(st, t.DeviceID) {
			reason = "device_at_risk"
		}
	})
	if reason == "" && s.WebDomain == "" {
		reason = "web_off"
	}
	return reason
}

// WebDial opens one connection to t through the device's tunnel.
func (s *Service) WebDial(ctx context.Context, t svcproxy.Target) (net.Conn, error) {
	if s.Tunnel == nil {
		return nil, apierr.Conflict(apierr.CodeDeviceOffline, "offline")
	}
	return s.Tunnel.DialService(ctx, t.DeviceID, t.ServiceID, "127.0.0.1") // an address: clients parse it
}

// WebOpened records a sign-in on a service host as one session in
// connection history, attributed to its owner.
func (s *Service) WebOpened(o svcproxy.Owner, t svcproxy.Target, clientAddr string) string {
	now := time.Now().UTC()
	sess := &model.Session{Meta: model.Meta{ID: ids.New("ses"), CreatedAt: now, UpdatedAt: now, Version: 1},
		DeviceID: t.DeviceID, Service: t.ServiceID, UserID: o.UserID, StartedAt: now, ClientAddress: clientAddr, Shares: []model.Share{},
		Via: model.ViaWeb}
	if err := s.Store.Update(func(st *model.State) error { st.Sessions[sess.ID] = sess; return nil }); err != nil {
		logx.L().Error("Could not record session", logx.Event("session.record_failed"), logx.Err(err))
		return ""
	}
	logx.L().Info("Session started", logx.Event("session.start"), slog.String("app.session.id", sess.ID),
		slog.String("app.device.id", t.DeviceID), slog.String("app.service", t.ServiceID), slog.String("user.id", o.UserID))
	return sess.ID
}

// OpenWeb checks that a person may open a web service now and returns what
// the proxy needs to mint a link: the same checks as Connect (device.connect,
// enabled, not at risk, approved, online and forwarding), for web kinds only.
// It is audited as session.open by the caller once the link exists.
func (s *Service) OpenWeb(ctx context.Context, a *authz.Actor, id, key string) (svcproxy.Target, string, error) {
	if s.WebDomain == "" {
		return svcproxy.Target{}, "", apierr.Conflict(apierr.CodeWebPagesOff, "Web pages on devices are off on this server: it has no service domain (RH_SERVICE_DOMAIN).")
	}
	t, err := s.connectTarget(ctx, a, id, key)
	if err != nil {
		if e := apierr.As(err); e.Code == apierr.CodeDeviceNotFound || e.Status == 403 || e.Code == apierr.CodeDeviceAtRisk {
			s.auditRefusedOpen(ctx, id, key, err)
		}
		return svcproxy.Target{}, "", err
	}
	if t.postureOverride || !model.WebKind(t.service.Kind) || t.service.WebHost == "" {
		// connect anyway is for desktops an admin watches; a web page is not one.
		if t.postureOverride {
			return svcproxy.Target{}, "", apierr.Conflict(apierr.CodeDeviceAtRisk, atRiskDetail(t.device.Name))
		}
		return svcproxy.Target{}, "", apierr.Conflict(apierr.CodeValidation, "This service is not a web page. Use Connect.")
	}
	return webTarget(t.device, t.service), t.service.WebHost, nil
}

// AuditWebOpen records an Open that minted a link.
func (s *Service) AuditWebOpen(ctx context.Context, t svcproxy.Target) {
	s.Audit.Record(ctx, "session.open", audit.Success, "device:"+t.DeviceID, map[string]any{"service": t.ServiceID, "kind": t.Kind,
		"target_host": t.TargetHost, "target_port": t.TargetPort, "web": true})
}
