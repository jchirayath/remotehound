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
		CertFingerprint: ex.CertFingerprint, CertAny: ex.CertAny}
}

// A page that keeps presenting new certificates gets certRecordBurst writes
// (changes and restores together), then one per certRecordEvery; admins are
// mailed at most once per certMailEvery.
const (
	certRecordBurst = 4
	certRecordEvery = 30 * time.Second
	certMailEvery   = 10 * time.Minute
)

// webCertService finds t's service as it is now (same ID, https, approved).
func webCertService(st *model.State, t svcproxy.Target) (*model.Device, *model.Service) {
	d, ok := st.Devices[t.DeviceID]
	if !ok {
		return nil, nil
	}
	ex := d.ExtraService(t.ServiceID)
	if ex == nil || ex.Kind != model.KindHTTPS || ex.State != model.ServiceApproved {
		return nil, nil
	}
	return d, ex
}

// WebCertSeen remembers fp as t's certificate when none is remembered yet,
// and returns the remembered one (svcproxy.CertHooks, ADR-0021 5b).
func (s *Service) WebCertSeen(t svcproxy.Target, fp string) string {
	seen, changed := "", ""
	s.Store.View(func(st *model.State) {
		if _, ex := webCertService(st, t); ex != nil {
			seen, changed = ex.CertSeen, ex.CertChanged
		}
	})
	if seen != "" {
		if seen == fp && changed != "" {
			now := time.Now()
			s.certMu.Lock()
			if s.certBack == nil {
				s.certBack = map[string]time.Time{}
			}
			s.certBack[t.ServiceID] = now // at once, whatever the write limit: Accept checks it
			s.certMu.Unlock()
			if s.certRecordDue(t.ServiceID, now) {
				s.webCertRestored(t, fp)
			}
		}
		return seen
	}
	first := false
	err := s.Store.Update(func(st *model.State) error {
		d, ex := webCertService(st, t)
		if ex == nil {
			return nil
		}
		if ex.CertSeen == "" {
			now := time.Now().UTC()
			ex.CertSeen, ex.CertSeenAt, first = fp, &now, true
			d.Touch(now)
		}
		seen = ex.CertSeen
		return nil
	})
	if err != nil {
		logx.L().Error("Could not remember a page's certificate", logx.Event("webproxy.cert_store_failed"), logx.Err(err),
			slog.String("app.device.id", t.DeviceID), slog.String("app.service", t.ServiceID))
		return "" // accepted this once, as before ADR-0021; remembered next time
	}
	if first {
		s.Audit.Record(context.Background(), "device.service_certificate", audit.Success, "device:"+t.DeviceID,
			map[string]any{"service": t.ServiceID, "remembered": fp})
	}
	return seen
}

// webCertRestored: the page presents its remembered certificate again, so
// the change waiting for an admin is no longer current (it can no longer be
// accepted, and the next change is recorded and mailed afresh).
func (s *Service) webCertRestored(t svcproxy.Target, fp string) {
	was := ""
	err := s.Store.Update(func(st *model.State) error {
		d, ex := webCertService(st, t)
		if ex == nil || ex.CertSeen != fp || ex.CertChanged == "" {
			return nil
		}
		was, ex.CertChanged, ex.CertChangedAt = ex.CertChanged, "", nil
		d.Touch(time.Now().UTC())
		return nil
	})
	if err != nil {
		logx.L().Error("Could not record a page's certificate", logx.Event("webproxy.cert_store_failed"), logx.Err(err),
			slog.String("app.device.id", t.DeviceID), slog.String("app.service", t.ServiceID))
		return
	}
	if was != "" {
		s.Audit.Record(context.Background(), "service.cert_changed", audit.Success, "device:"+t.DeviceID,
			map[string]any{"service": t.ServiceID, "remembered": fp, "fingerprint": fp, "restored": true, "was": was, "mail": false})
	}
}

// certRecordDue: changes and restores of a service's certificate share a
// small budget (certRecordBurst, then one per certRecordEvery), so a page
// alternating between two certificates cannot make the server write on every
// connection, while an ordinary change and its restore are both written at
// once. certRecorded holds each service's next free slot (a GCRA).
func (s *Service) certRecordDue(serviceID string, now time.Time) bool {
	s.certMu.Lock()
	defer s.certMu.Unlock()
	next, ok := s.certRecorded[serviceID]
	if !ok || next.Before(now) {
		next = now
	}
	if next.Sub(now) > (certRecordBurst-1)*certRecordEvery {
		return false
	}
	if s.certRecorded == nil {
		s.certRecorded = map[string]time.Time{}
	}
	s.certRecorded[serviceID] = next.Add(certRecordEvery)
	return true
}

// WebCertChanged records that t presented fp instead of the remembered
// certificate: the device page shows the latest for an admin to accept, and
// admins are told (service.cert_changed). Each distinct certificate is
// recorded, at most once per certRecordEvery; the mail at most once per
// certMailEvery for one service.
func (s *Service) WebCertChanged(t svcproxy.Target, remembered, fp string) {
	now := time.Now().UTC()
	record := false
	var current string
	var at *time.Time
	s.Store.View(func(st *model.State) {
		if _, ex := webCertService(st, t); ex != nil {
			current, at = ex.CertChanged, ex.CertChangedAt
		}
	})
	// The same change again is nothing new, unless the remembered certificate
	// was seen since: then it is a new change (and current again for Accept).
	if (current == fp && !s.certStale(t.ServiceID, at)) || !s.certRecordDue(t.ServiceID, now) {
		return
	}
	err := s.Store.Update(func(st *model.State) error {
		d, ex := webCertService(st, t)
		if ex == nil || ex.CertSeen != remembered || (ex.CertChanged == fp && !s.certStale(t.ServiceID, ex.CertChangedAt)) {
			return nil
		}
		ex.CertChanged, ex.CertChangedAt, record = fp, &now, true
		d.Touch(now)
		return nil
	})
	if err != nil {
		logx.L().Error("Could not record a page's changed certificate", logx.Event("webproxy.cert_store_failed"), logx.Err(err),
			slog.String("app.device.id", t.DeviceID), slog.String("app.service", t.ServiceID))
		return
	}
	if !record {
		return
	}
	mail := false
	s.certMu.Lock()
	if last, ok := s.certMailed[t.ServiceID]; !ok || now.Sub(last) >= certMailEvery {
		if s.certMailed == nil {
			s.certMailed = map[string]time.Time{}
		}
		s.certMailed[t.ServiceID], mail = now, true
	}
	s.certMu.Unlock()
	s.Audit.Record(context.Background(), "service.cert_changed", audit.Success, "device:"+t.DeviceID,
		map[string]any{"service": t.ServiceID, "remembered": remembered, "fingerprint": fp, "mail": mail})
}

// WebCertContinued records that o opened t past the warning, for their own
// sign-in (session.web_cert_changed).
func (s *Service) WebCertContinued(ctx context.Context, o svcproxy.Owner, t svcproxy.Target, remembered, fp string) {
	s.Audit.Record(ctx, "session.web_cert_changed", audit.Success, "device:"+t.DeviceID,
		map[string]any{"service": t.ServiceID, "user": o.UserID, "remembered": remembered, "fingerprint": fp, "web": true})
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

// certStale: the page presented its remembered certificate again after the
// change recorded at changedAt, so that change is no longer current and must
// not be accepted, even before the restore is written.
func (s *Service) certStale(serviceID string, changedAt *time.Time) bool {
	s.certMu.Lock()
	defer s.certMu.Unlock()
	back, ok := s.certBack[serviceID]
	return ok && changedAt != nil && back.After(*changedAt)
}

// certReset forgets a service's limits once an admin decided (accepted a
// certificate): the next change is recorded and mailed at once.
func (s *Service) certReset(serviceID string) {
	s.certMu.Lock()
	defer s.certMu.Unlock()
	delete(s.certRecorded, serviceID)
	delete(s.certMailed, serviceID)
	delete(s.certBack, serviceID)
}
