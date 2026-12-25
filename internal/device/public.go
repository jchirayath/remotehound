package device

// Public links (ADR-0020 §5): an approved web service shared with anyone who
// has the link, for 1 hour to 7 days. Three parties must agree and keep
// agreeing: an admin (Settings.PublicLinks), root on the device (the
// service's Public consent, svc= ":public") and a person with device.update
// who made the link. The proxy (svcproxy/public.go) asks PublicLive on
// every request, so withdrawing any of them stops the next request; the
// sweep (ExpirePublicLinks) records the end and closes what is still open.

import (
	"context"
	"net/url"
	"slices"
	"strconv"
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

// PublicLinkView is a link as the API returns it. URL (with the key) is set
// only in the answer that created the link.
type PublicLinkView struct {
	ID            string     `json:"id"`
	DeviceID      string     `json:"device_id"`
	ServiceID     string     `json:"service_id"`
	ServiceName   string     `json:"service_name"`
	Host          string     `json:"host"`
	URL           string     `json:"url,omitempty"`
	CreatedBy     string     `json:"created_by"`
	CreatedByName string     `json:"created_by_name"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	Live          bool       `json:"live"`
	EndedAt       *time.Time `json:"ended_at,omitempty"`
	EndReason     string     `json:"end_reason,omitempty"`
}

func publicView(st *model.State, l *model.PublicLink, domain string, now time.Time) PublicLinkView {
	v := PublicLinkView{ID: l.ID, DeviceID: l.DeviceID, ServiceID: l.ServiceID, CreatedBy: l.CreatedBy, CreatedAt: l.CreatedAt,
		ExpiresAt: l.ExpiresAt, EndReason: l.EndReason}
	if domain != "" {
		v.Host = l.Host + "." + domain
	}
	if d, ok := st.Devices[l.DeviceID]; ok {
		if ex := d.ExtraService(l.ServiceID); ex != nil {
			v.ServiceName = ex.Name
		}
	}
	if u, ok := st.Users[l.CreatedBy]; ok {
		v.CreatedByName = u.DisplayName
		if v.CreatedByName == "" {
			v.CreatedByName = u.Email
		}
	}
	if !l.EndedAt.IsZero() {
		t := l.EndedAt
		v.EndedAt = &t
	}
	v.Live = publicLiveLocked(st, l, domain, now) == ""
	if !v.Live && v.EndReason == "" {
		v.EndReason = publicLiveLocked(st, l, domain, now)
	}
	return v
}

// publicLiveLocked says why l may not be used at now ("" = may).
func publicLiveLocked(st *model.State, l *model.PublicLink, domain string, now time.Time) string {
	switch {
	case !l.EndedAt.IsZero():
		if l.EndReason != "" {
			return l.EndReason
		}
		return "ended"
	case !now.Before(l.ExpiresAt):
		return "expired"
	case domain == "":
		return "web_off"
	case !st.Settings.PublicLinks:
		return "public_links_off"
	}
	d, ok := st.Devices[l.DeviceID]
	if !ok {
		return "device_deleted"
	}
	if d.Status != model.DeviceActive {
		return "device_disabled"
	}
	if posture.AtRisk(st, l.DeviceID) {
		return "device_at_risk"
	}
	ex := d.ExtraService(l.ServiceID)
	switch {
	case ex == nil:
		return "service_gone" // removed, or changed (a new ID)
	case ex.State != model.ServiceApproved || !model.WebKind(ex.Kind):
		return "not_approved"
	case !ex.Public:
		return "consent_withdrawn"
	}
	u, ok := st.Users[l.CreatedBy]
	if !ok || u.Disabled {
		return "creator_gone"
	}
	a := &authz.Actor{UserID: u.ID, Role: u.Role, GroupIDs: append([]string{}, u.GroupIDs...)}
	if !authz.Can(a, authz.DeviceUpdate, authz.Resource{GroupID: d.GroupID}) {
		return "creator_no_access"
	}
	return ""
}

func liveCounts(st *model.State, serviceID, domain string, now time.Time) (perService, total int) {
	for _, l := range st.PublicLinks {
		if publicLiveLocked(st, l, domain, now) != "" {
			continue
		}
		total++
		if l.ServiceID == serviceID {
			perService++
		}
	}
	return perService, total
}

// publicGate finds a service a person may share: 404 for a device they
// cannot see or a service it does not have, 403 without device.update, 409
// when sharing is off or not allowed for this service.
func (s *Service) publicGate(a *authz.Actor, id, key string) (*model.Device, *model.Service, error) {
	d, err := s.Load(a, authz.DeviceUpdate, id)
	if err != nil {
		return nil, nil, err
	}
	ex := d.ExtraService(key)
	if ex == nil {
		return nil, nil, apierr.NotFound(apierr.CodeServiceMissing, "This device has no such service. The device may have removed it.")
	}
	if s.WebDomain == "" {
		return nil, nil, apierr.Conflict(apierr.CodeWebPagesOff, "Web pages on devices are off on this server: it has no service domain (RH_SERVICE_DOMAIN).")
	}
	var on, atRisk bool
	s.Store.View(func(st *model.State) { on, atRisk = st.Settings.PublicLinks, posture.AtRisk(st, id) })
	switch {
	case !on:
		return nil, nil, apierr.Conflict(apierr.CodePublicLinksOff, "Public links are off on this server. An admin turns them on in Settings.")
	case !model.WebKind(ex.Kind):
		return nil, nil, apierr.Conflict(apierr.CodeServiceNotPublic, "Only web pages can be shared with a public link.")
	case ex.State != model.ServiceApproved:
		return nil, nil, apierr.Conflict(apierr.CodeServiceNotApproved, "Approve this service before you share it.")
	case !ex.Public:
		return nil, nil, apierr.Conflict(apierr.CodeServiceNotPublic,
			"The device does not allow public links to this service. Root on the device allows them with: sudo remotehound-services public "+
				strconv.Itoa(ex.RemotePort)+" on")
	case d.Status != model.DeviceActive:
		return nil, nil, apierr.Conflict(apierr.CodeDeviceDisabled, "This device is disabled. Enable it first.")
	case atRisk:
		return nil, nil, apierr.Conflict(apierr.CodeDeviceAtRisk, atRiskDetail(d.Name))
	}
	return d, ex, nil
}

// CheckCreatePublic runs every check of CreatePublic but the confirmation,
// so a person is not asked for a passkey for a link that cannot be made.
func (s *Service) CheckCreatePublic(a *authz.Actor, id, key string) error {
	if _, _, err := s.publicGate(a, id, key); err != nil {
		return err
	}
	var err error
	s.Store.View(func(st *model.State) { err = limitErr(liveCounts(st, key, s.WebDomain, time.Now().UTC())) })
	return err
}

func limitErr(perService, total int) error {
	if perService >= model.PublicLinksPerSvc {
		return apierr.Conflict(apierr.CodePublicLinkLimit, "This service already has 5 live public links. Revoke one first.")
	}
	if total >= model.PublicLinksPerServer {
		return apierr.Conflict(apierr.CodePublicLinkLimit, "This server already has 50 live public links. Revoke some first.")
	}
	return nil
}

// CreatePublic makes a link for hours (1–168) and returns it with its URL,
// the only time the key is shown. The caller has confirmed a passkey.
func (s *Service) CreatePublic(ctx context.Context, a *authz.Actor, id, key string, hours int, share func(label, key string) string) (PublicLinkView, error) {
	if hours < 1 || hours > model.PublicLinkMaxHours {
		return PublicLinkView{}, apierr.Validation([]apierr.FieldError{{Pointer: "/hours", Code: "OUT_OF_RANGE", Detail: "A public link lasts 1 to 168 hours (7 days)."}})
	}
	if _, _, err := s.publicGate(a, id, key); err != nil {
		return PublicLinkView{}, err
	}
	now := time.Now().UTC()
	secret, keyHash := svcproxy.NewPublicKey()
	l := &model.PublicLink{ID: ids.New(model.PublicLinkPrefix), DeviceID: id, ServiceID: key, Host: ids.Label(svcproxy.PublicLabelLen),
		KeyHash: keyHash, CreatedBy: a.UserID, CreatedAt: now, ExpiresAt: now.Add(time.Duration(hours) * time.Hour).Truncate(time.Second)}
	var v PublicLinkView
	err := s.Store.Update(func(st *model.State) error {
		// Again, in the same update as the insert: the setting or the device's
		// consent may have gone since publicGate, and their end was recorded
		// without this link.
		if reason := publicLiveLocked(st, l, s.WebDomain, now); reason != "" {
			return apierr.Conflict(apierr.CodeServiceNotPublic, "This page can no longer be shared ("+reason+"). Reload and try again.")
		}
		if err := limitErr(liveCounts(st, key, s.WebDomain, now)); err != nil {
			return err
		}
		st.PublicLinks[l.ID] = l
		v = publicView(st, l, s.WebDomain, now)
		return nil
	})
	if err != nil {
		return PublicLinkView{}, err
	}
	v.URL = share(l.Host, secret)
	s.Audit.Record(ctx, "service.public_create", audit.Success, "device:"+id, map[string]any{"link": l.ID, "service": key,
		"service_name": v.ServiceName, "hours": hours, "expires_at": l.ExpiresAt, "host": v.Host})
	return v, nil
}

// ListPublic lists a device's links, live first, newest first (device.read).
func (s *Service) ListPublic(a *authz.Actor, id string) ([]PublicLinkView, error) {
	if _, err := s.Load(a, authz.DeviceRead, id); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	out := []PublicLinkView{}
	s.Store.View(func(st *model.State) {
		for _, l := range st.PublicLinks {
			if l.DeviceID == id {
				out = append(out, publicView(st, l, s.WebDomain, now))
			}
		}
	})
	slices.SortFunc(out, func(x, y PublicLinkView) int {
		if x.Live != y.Live {
			if x.Live {
				return -1
			}
			return 1
		}
		return y.CreatedAt.Compare(x.CreatedAt)
	})
	return out, nil
}

// RevokePublic ends a link now (device.update). The caller also stops the
// proxy serving it.
func (s *Service) RevokePublic(ctx context.Context, a *authz.Actor, id, linkID string) (PublicLinkView, error) {
	if _, err := s.Load(a, authz.DeviceUpdate, id); err != nil {
		return PublicLinkView{}, err
	}
	now := time.Now().UTC()
	var v PublicLinkView
	already := false
	err := s.Store.Update(func(st *model.State) error {
		l, ok := st.PublicLinks[linkID]
		if !ok || l.DeviceID != id {
			return apierr.NotFound(apierr.CodePublicLinkNotFound, "This device has no such public link.")
		}
		if !l.EndedAt.IsZero() {
			already = true
		} else {
			l.EndedAt, l.EndedBy, l.EndReason = now, a.UserID, "revoked"
		}
		v = publicView(st, l, s.WebDomain, now)
		return nil
	})
	if err != nil {
		return PublicLinkView{}, err
	}
	if !already {
		s.Audit.Record(ctx, "service.public_revoke", audit.Success, "device:"+id, map[string]any{"link": linkID, "service": v.ServiceID})
	}
	return v, nil
}

// PublicResolve finds the link whose host label is label, while it has
// not ended or expired (svcproxy.PublicHooks).
func (s *Service) PublicResolve(label string) (svcproxy.PublicTarget, bool) {
	var pt svcproxy.PublicTarget
	found := false
	now := time.Now().UTC()
	s.Store.View(func(st *model.State) {
		for _, l := range st.PublicLinks {
			if l.Host != label || !l.Live(now) {
				continue
			}
			d, ok := st.Devices[l.DeviceID]
			if !ok {
				return
			}
			ex := d.ExtraService(l.ServiceID)
			if ex == nil || !model.WebKind(ex.Kind) {
				return
			}
			pt = svcproxy.PublicTarget{Target: webTarget(d, ex), LinkID: l.ID, KeyHash: l.KeyHash, Expires: l.ExpiresAt,
				ServerName: serverName(st.Settings.PublicURL)}
			found = true
			return
		}
	})
	return pt, found
}

// PublicLive says why the link may no longer be used ("" = may).
func (s *Service) PublicLive(linkID string, now time.Time) string {
	reason := "ended"
	s.Store.View(func(st *model.State) {
		if l, ok := st.PublicLinks[linkID]; ok {
			reason = publicLiveLocked(st, l, s.WebDomain, now)
		}
	})
	return reason
}

// PublicEnded adds the bytes the proxy moved for a link to its record and,
// when the link may no longer be used, ends it for good: a device cleared
// after being at risk, or a creator given access back, brings no link back.
// The server stopping (the link still live) ends nothing.
func (s *Service) PublicEnded(linkID, _ string, in, out int64) {
	ctx := context.Background()
	var ended []PublicEnd
	now := time.Now().UTC()
	err := s.Store.Update(func(st *model.State) error {
		l, ok := st.PublicLinks[linkID]
		if !ok {
			return nil
		}
		l.BytesIn += in
		l.BytesOut += out
		if reason := publicLiveLocked(st, l, s.WebDomain, now); reason != "" {
			ended = endPublicLocked(st, func(x *model.PublicLink) bool { return x == l }, reason, now)
		}
		return nil
	})
	if err != nil {
		logx.L().WarnContext(ctx, "Public link traffic not saved", logx.Event("service.public_end"), logx.Err(err))
	}
	s.auditPublicEnds(ctx, ended, err)
}

// PublicEnd is one link the sweep ended, for the audit trail and the API.
type PublicEnd struct {
	LinkID, DeviceID, ServiceID, Reason string
}

// ExpirePublicLinks records the end of every link that may no longer be
// used (expired, setting off, consent withdrawn, device or creator gone...)
// and forgets links that ended more than PublicLinkKeep ago. One audit
// record per link ended.
func (s *Service) ExpirePublicLinks(ctx context.Context, now time.Time) []PublicEnd {
	work := false
	s.Store.View(func(st *model.State) {
		for _, l := range st.PublicLinks {
			if (!l.EndedAt.IsZero() && now.Sub(l.EndedAt) > model.PublicLinkKeep) || (l.EndedAt.IsZero() && publicLiveLocked(st, l, s.WebDomain, now) != "") {
				work = true
				return
			}
		}
	})
	if !work {
		return nil
	}
	var ended []PublicEnd
	err := s.Store.Update(func(st *model.State) error {
		ended = nil
		for id, l := range st.PublicLinks {
			if !l.EndedAt.IsZero() {
				if now.Sub(l.EndedAt) > model.PublicLinkKeep {
					delete(st.PublicLinks, id)
				}
				continue
			}
			if reason := publicLiveLocked(st, l, s.WebDomain, now); reason != "" {
				end := now
				if reason == "expired" {
					end = l.ExpiresAt
				}
				l.EndedAt, l.EndReason = end, reason
				ended = append(ended, PublicEnd{LinkID: id, DeviceID: l.DeviceID, ServiceID: l.ServiceID, Reason: reason})
			}
		}
		return nil
	})
	s.auditPublicEnds(ctx, ended, err)
	if err != nil {
		logx.L().ErrorContext(ctx, "Public links not ended", logx.Event("service.public_end"), logx.Err(err))
		// Still hand them back: these links are past their end either way, so the caller closes their
		// live connections now rather than leaving that to the proxy's own expiry check alone.
	}
	return ended
}

// endPublicLocked ends, in the store, every link not yet ended for which
// match is true (inside an Update).
func endPublicLocked(st *model.State, match func(*model.PublicLink) bool, reason string, now time.Time) []PublicEnd {
	var out []PublicEnd
	for id, l := range st.PublicLinks {
		if l.EndedAt.IsZero() && match(l) {
			l.EndedAt, l.EndReason = now, reason
			out = append(out, PublicEnd{LinkID: id, DeviceID: l.DeviceID, ServiceID: l.ServiceID, Reason: reason})
		}
	}
	return out
}

// auditPublicEnds records each end; with err (the store write failed) each
// is a failure: the link was not ended in the store. A link already audited
// as a failure is not audited again until its end lands (the sweep retries
// every tick while the store cannot be written).
func (s *Service) auditPublicEnds(ctx context.Context, ended []PublicEnd, err error) {
	for _, e := range ended {
		attrs := map[string]any{"link": e.LinkID, "service": e.ServiceID, "reason": e.Reason}
		if err != nil {
			if _, seen := s.endFailed.LoadOrStore(e.LinkID, struct{}{}); seen {
				continue
			}
			attrs["error"] = err.Error()
			s.Audit.Record(ctx, "service.public_end", audit.Failure, "device:"+e.DeviceID, attrs)
			continue
		}
		s.endFailed.Delete(e.LinkID)
		s.Audit.Record(ctx, "service.public_end", audit.Success, "device:"+e.DeviceID, attrs)
	}
}

// EndAllPublicLinks ends every link now (public links turned off), so that
// turning them on again brings none of them back.
func (s *Service) EndAllPublicLinks(ctx context.Context, reason string) []PublicEnd {
	var ended []PublicEnd
	err := s.Store.Update(func(st *model.State) error {
		ended = endPublicLocked(st, func(*model.PublicLink) bool { return true }, reason, time.Now().UTC())
		return nil
	})
	s.auditPublicEnds(ctx, ended, err)
	if err != nil {
		logx.L().ErrorContext(ctx, "Public links not ended", logx.Event("service.public_end"), logx.Err(err))
		return nil
	}
	return ended
}

// endWithdrawnLocked ends d's links whose service is gone, changed (a new
// ID) or no longer allowed to be shared: consent given again later makes no
// old link work again.
func endWithdrawnLocked(st *model.State, d *model.Device, now time.Time) []PublicEnd {
	return endPublicLocked(st, func(l *model.PublicLink) bool {
		if l.DeviceID != d.ID {
			return false
		}
		ex := d.ExtraService(l.ServiceID)
		return ex == nil || !ex.Public
	}, "consent_withdrawn", now)
}

// LivePublicLinks counts the links live now, for the security digest.
func (s *Service) LivePublicLinks() int {
	n := 0
	now := time.Now().UTC()
	s.Store.View(func(st *model.State) {
		for _, l := range st.PublicLinks {
			if publicLiveLocked(st, l, s.WebDomain, now) == "" {
				n++
			}
		}
	})
	return n
}

// serverName is the host of the console's public URL: what the banner names.
func serverName(publicURL string) string {
	if u, err := url.Parse(publicURL); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return ""
}
