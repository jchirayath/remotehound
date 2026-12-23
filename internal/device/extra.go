package device

// Extra services (ADR-0020 phase 1, CLIENT_PROTOCOL §14): what root on a
// device added with remotehound-services, reported in svc=, and decided here
// by a person. The device chooses every target; the server only approves or
// refuses, and binds a listener for an approved one (tunnel.SyncExtra).

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/model"
)

// extraChange is one change a svc= report made: reported (a new entry),
// changed (same identity, another kind or target: a new service), removed.
type extraChange struct {
	Step string
	Svc  model.Service
}

// reconcileExtra applies a device's svc= report to d (CLIENT_PROTOCOL §14.3).
// reported is already checked (tunnel.parseExtra). An entry the device no
// longer reports is removed whatever its state; an unchanged entry keeps
// everything; a changed one becomes a new waiting service with a new ID, so
// no setting or saved login meant for the old target reaches the new one.
func reconcileExtra(d *model.Device, reported []model.Service, now time.Time) []extraChange {
	var changes []extraChange
	byID := map[int]model.Service{}
	usable := make([]model.Service, 0, len(reported))
	for _, r := range reported {
		if d.ServiceByRemotePort(r.RemotePort) != nil {
			continue // a first SSH/RDP/VNC service already uses this port (set before ADR-0020)
		}
		byID[r.RemotePort] = r
		usable = append(usable, r)
	}
	kept := make([]model.Service, 0, len(reported))
	have := map[int]bool{}
	for _, ex := range d.ExtraServices {
		r, ok := byID[ex.RemotePort]
		switch {
		case !ok:
			changes = append(changes, extraChange{"removed", ex})
		case r.Kind != ex.Kind || r.TargetHost != ex.TargetHost || r.TargetPort != ex.TargetPort:
			n := newExtra(r, now)
			changes = append(changes, extraChange{"changed", n})
			kept = append(kept, n)
			have[ex.RemotePort] = true
		default:
			if r.Public != ex.Public { // consent to public links, kept in place (ADR-0020 §5)
				ex.Public = r.Public
				step := "public_allowed"
				if !r.Public {
					step = "public_withdrawn"
				}
				changes = append(changes, extraChange{step, ex})
			}
			kept = append(kept, ex)
			have[ex.RemotePort] = true
		}
	}
	for _, r := range usable {
		if !have[r.RemotePort] {
			n := newExtra(r, now)
			changes = append(changes, extraChange{"reported", n})
			kept = append(kept, n)
		}
	}
	d.ExtraServices = kept
	return changes
}

func newExtra(r model.Service, now time.Time) model.Service {
	t := now
	n := model.Service{ID: ids.New(model.ExtraServicePrefix), Kind: r.Kind, RemotePort: r.RemotePort, TargetHost: r.TargetHost,
		TargetPort: r.TargetPort, State: model.ServiceWaiting, Name: extraName(r), ReportedAt: &t}
	if model.WebKind(r.Kind) {
		n.WebHost = ids.Label(10)
		n.Public = r.Public
	}
	return n
}

// extraName is the name a new entry gets until someone renames it.
func extraName(r model.Service) string {
	if r.LocalTarget() {
		return strings.ToUpper(r.Kind) + " on port " + strconv.Itoa(r.TargetPort)
	}
	return strings.ToUpper(r.Kind) + " on " + r.TargetHost + ":" + strconv.Itoa(r.TargetPort)
}

// applyExtraReport runs inside Connected's store update.
func applyExtraReport(d *model.Device, reported []model.Service, now time.Time) []extraChange {
	if !d.ExtraSupported() {
		return nil
	}
	ch := reconcileExtra(d, reported, now)
	if len(ch) > 0 {
		d.Touch(now)
	}
	return ch
}

// auditExtraChanges records what a report changed (the device is the actor).
func (s *Service) auditExtraChanges(ctx context.Context, deviceID string, changes []extraChange) {
	for _, c := range changes {
		s.Audit.Record(ctx, "device.service_"+c.Step, audit.Success, "device:"+deviceID, extraAttrs(c.Svc, map[string]any{"source": "device"}))
	}
}

func extraAttrs(svc model.Service, more map[string]any) map[string]any {
	m := map[string]any{"service": svc.ID, "kind": svc.Kind, "identity": svc.RemotePort, "target_host": svc.TargetHost,
		"target_port": svc.TargetPort, "local": svc.LocalTarget()}
	if model.WebKind(svc.Kind) {
		m["public"] = svc.Public
	}
	for k, v := range more {
		m[k] = v
	}
	return m
}

// Extra-service decisions.
const (
	DecisionApprove = "approve"
	DecisionRefuse  = "refuse"
)

// extraGate finds an extra service a person may decide on: 404 when they
// cannot see the device or it has no such service, 403 when they may see but
// not change it.
func extraGate(st *model.State, a *authz.Actor, id, key string) (*model.Device, *model.Service, error) {
	d, ok := st.Devices[id]
	if !ok || !authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: d.GroupID}) {
		return nil, nil, apierr.NotFound(apierr.CodeDeviceNotFound, "No device with that ID (or you cannot see it).")
	}
	ex := d.ExtraService(key)
	if ex == nil {
		return nil, nil, apierr.NotFound(apierr.CodeServiceMissing, "This device has no such service. The device may have removed it.")
	}
	if !authz.Can(a, authz.DeviceUpdate, authz.Resource{GroupID: d.GroupID}) {
		return nil, nil, apierr.Forbidden("Only operators and admins of this device's group can approve or refuse its services.")
	}
	return d, ex, nil
}

// CheckDecideExtra makes DecideExtra's checks without changing anything and
// says whether a passkey confirmation is needed: always for approving a
// target that is not the device itself (ADR-0020), whatever the policy. The
// HTTP layer asks for it in between. A refusal is audited.
func (s *Service) CheckDecideExtra(ctx context.Context, a *authz.Actor, id, key, decision string) (needsPasskey bool, err error) {
	s.Store.View(func(st *model.State) {
		var ex *model.Service
		if _, ex, err = extraGate(st, a, id, key); err == nil {
			err = s.webApprovable(ex, decision)
			needsPasskey = decision == DecisionApprove && !ex.LocalTarget()
		}
	})
	if err != nil {
		s.Audit.Record(ctx, "device.service_"+decisionEvent(decision), outcomeOf(err), "device:"+id, map[string]any{"service": key})
	}
	return needsPasskey, err
}

// webApprovable refuses approving an http/https service on a server
// without a service domain: nothing could open it, so nothing should bind.
func (s *Service) webApprovable(ex *model.Service, decision string) error {
	if decision == DecisionApprove && model.WebKind(ex.Kind) && s.WebDomain == "" {
		return apierr.Conflict(apierr.CodeWebPagesOff, "Web pages on devices are off on this server: it has no service domain (RH_SERVICE_DOMAIN). An admin sets it, then approve again.")
	}
	return nil
}

func decisionEvent(decision string) string {
	if decision == DecisionApprove {
		return "approve"
	}
	return "refuse"
}

// DecideExtra approves or refuses an extra service, then makes the live
// tunnel match (bind or close its listener). Approving one that is approved,
// or refusing one that is refused, changes nothing and succeeds.
func (s *Service) DecideExtra(ctx context.Context, a *authz.Actor, id, key, decision string) (View, error) {
	var out *model.Device
	var was model.Service
	err := s.Store.Update(func(st *model.State) error {
		d, ex, err := extraGate(st, a, id, key)
		if err != nil {
			return err
		}
		if err := s.webApprovable(ex, decision); err != nil {
			return err
		}
		was = *ex
		want := model.ServiceRefused
		if decision == DecisionApprove {
			want = model.ServiceApproved
		}
		if ex.State != want {
			now := time.Now().UTC()
			ex.State, ex.DecidedBy, ex.DecidedAt = want, a.UserID, &now
			d.Touch(now)
		}
		cp := *d
		cp.ExtraServices = append([]model.Service(nil), d.ExtraServices...)
		out = &cp
		return nil
	})
	event := "device.service_" + decisionEvent(decision)
	if err != nil {
		s.Audit.Record(ctx, event, outcomeOf(err), "device:"+id, map[string]any{"service": key})
		return View{}, err
	}
	s.Audit.Record(ctx, event, audit.Success, "device:"+id, extraAttrs(was, map[string]any{"previous_state": was.State}))
	if s.Tunnel != nil {
		s.Tunnel.SyncExtra(logx.WithScope(ctx, logx.Scope{DeviceID: id}), id)
	}
	return s.ToView(out), nil
}

// serviceLabel is how a service key reads in the console: the kind in capitals
// for the primary services, the name of an extra one.
func serviceLabel(d *model.Device, key string) string {
	if ex := d.ExtraService(key); ex != nil {
		return ex.Name
	}
	if _, ok := model.DefaultRemotePort[key]; ok {
		return strings.ToUpper(key)
	}
	return "(removed service)"
}

// purgeExtraLogins deletes saved logins for extra services the device no
// longer has (removed, or replaced by a new ID because the target changed),
// so a password typed for one machine never reaches another.
func purgeExtraLogins(st *model.State, d *model.Device) int {
	n := 0
	for k, c := range st.Credentials {
		if c.DeviceID == d.ID && strings.HasPrefix(c.Service, model.ExtraServicePrefix+"_") && d.ExtraService(c.Service) == nil {
			delete(st.Credentials, k)
			n++
		}
	}
	return n
}

// ExtraServiceView is an added service (ADR-0020). The target is the device's
// own claim. Forwarded: a listener is bound for it now (approved and online).
type ExtraServiceView struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Kind          string            `json:"kind"`
	Identity      int               `json:"identity"`
	TargetHost    string            `json:"target_host"`
	TargetPort    int               `json:"target_port"`
	Local         bool              `json:"local"`
	State         string            `json:"state"`
	Forwarded     bool              `json:"forwarded"`
	Username      string            `json:"username"`
	HasCredential bool              `json:"has_credential"`
	Options       map[string]string `json:"options"`
	ReportedAt    *time.Time        `json:"reported_at,omitempty"`
	DecidedAt     *time.Time        `json:"decided_at,omitempty"`
	DecidedBy     string            `json:"decided_by,omitempty"`
	// Web kinds only: the page's own origin (empty while web pages are off)
	// and the pinned certificate of an https target.
	WebURL          string `json:"web_url,omitempty"`
	CertFingerprint string `json:"cert_fingerprint,omitempty"`
	// https only (ADR-0021 5b): the certificate remembered on first use, a
	// changed one waiting for an admin to accept it, and "any certificate".
	CertSeen      string     `json:"cert_seen,omitempty"`
	CertChanged   string     `json:"cert_changed,omitempty"`
	CertChangedAt *time.Time `json:"cert_changed_at,omitempty"`
	CertAny       bool       `json:"cert_any"`
	// Public: the device allows public links to this web service (ADR-0020 §5).
	Public bool `json:"public"`
}

func (s *Service) extraViews(d *model.Device, fwd map[int]int) []ExtraServiceView {
	out := make([]ExtraServiceView, 0, len(d.ExtraServices))
	for _, ex := range d.ExtraServices {
		opts := map[string]string{}
		for k, v := range ex.Options {
			opts[k] = v
		}
		_, bound := fwd[ex.RemotePort]
		out = append(out, ExtraServiceView{ID: ex.ID, Name: ex.Name, Kind: ex.Kind, Identity: ex.RemotePort, TargetHost: ex.TargetHost,
			TargetPort: ex.TargetPort, Local: ex.LocalTarget(), State: ex.State, Forwarded: bound && ex.State == model.ServiceApproved,
			Username: ex.Username, HasCredential: ex.CredentialSealed != "", Options: opts, ReportedAt: ex.ReportedAt,
			DecidedAt: ex.DecidedAt, DecidedBy: ex.DecidedBy, CertFingerprint: ex.CertFingerprint, Public: ex.Public,
			CertSeen: ex.CertSeen, CertChanged: ex.CertChanged, CertChangedAt: ex.CertChangedAt, CertAny: ex.CertAny})
		if model.WebKind(ex.Kind) && ex.WebHost != "" && s.WebDomain != "" {
			out[len(out)-1].WebURL = "https://" + ex.WebHost + "." + s.WebDomain
		}
	}
	return out
}

// CheckExtraCertificate makes SetExtraCertificate's checks without changing
// anything (the HTTP layer asks for step-up in between). A refusal is audited.
func (s *Service) CheckExtraCertificate(ctx context.Context, a *authz.Actor, id, key string) error {
	var err error
	s.Store.View(func(st *model.State) { _, _, err = extraCertGate(st, a, id, key) })
	if err != nil {
		s.Audit.Record(ctx, "device.service_certificate", outcomeOf(err), "device:"+id, map[string]any{"service": key})
	}
	return err
}

func extraCertGate(st *model.State, a *authz.Actor, id, key string) (*model.Device, *model.Service, error) {
	d, ok := st.Devices[id]
	if !ok || !authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: d.GroupID}) {
		return nil, nil, apierr.NotFound(apierr.CodeDeviceNotFound, "No device with that ID (or you cannot see it).")
	}
	ex := d.ExtraService(key)
	if ex == nil {
		return nil, nil, apierr.NotFound(apierr.CodeServiceMissing, "This device has no such service. The device may have removed it.")
	}
	if !authz.Can(a, authz.DeviceCertificates, authz.Resource{GroupID: d.GroupID}) {
		return nil, nil, apierr.Forbidden("Only admins can pin a service's certificate.")
	}
	if ex.Kind != model.KindHTTPS {
		return nil, nil, apierr.Conflict(apierr.CodeValidation, "Only https services have a certificate to pin.")
	}
	return d, ex, nil
}

// CertChange is one change to how an https service's certificate is checked
// (exactly one field set; fingerprints already normalized by
// validate.CertFingerprint).
type CertChange struct {
	Pin    *string // pin this SHA-256; "" unpins
	Any    *bool   // accept any certificate (true) or remember the next one again (false); either forgets what was remembered
	Accept string  // make the changed certificate the page presented the remembered one
}

// SetExtraCertificate pins (or, with "", unpins) an https service's
// certificate, accepts any, or accepts the changed one (ADR-0021 5b).
// Admins only. Open sign-ins on the service end at their next request when
// the pin or "any" changes.
func (s *Service) SetExtraCertificate(ctx context.Context, a *authz.Actor, id, key string, ch CertChange) (View, error) {
	var out *model.Device
	var was model.Service
	err := s.Store.Update(func(st *model.State) error {
		d, ex, err := extraCertGate(st, a, id, key)
		if err != nil {
			return err
		}
		was = *ex
		now := time.Now().UTC()
		switch {
		case ch.Pin != nil:
			// Pinning settles any change; unpinning remembers the pinned
			// certificate, so the check goes on from what the admin knew.
			if *ch.Pin != "" {
				ex.CertAny = false
			} else if ex.CertFingerprint != "" {
				ex.CertSeen, ex.CertSeenAt = ex.CertFingerprint, &now
			}
			ex.CertFingerprint, ex.CertChanged, ex.CertChangedAt = *ch.Pin, "", nil
		case ch.Any != nil:
			// Either way, start over: the next certificate is remembered.
			ex.CertAny = *ch.Any
			if *ch.Any {
				ex.CertFingerprint = ""
			}
			if was.CertAny != *ch.Any {
				ex.CertSeen, ex.CertSeenAt, ex.CertChanged, ex.CertChangedAt = "", nil, "", nil
			}
		default:
			if ex.CertChanged == "" || ex.CertChanged != ch.Accept || s.certStale(ex.ID, ex.CertChangedAt) {
				return apierr.Conflict(apierr.CodeValidation, "The page presents no such changed certificate any more. Reload the device page to see the one it presents now.")
			}
			ex.CertSeen, ex.CertSeenAt, ex.CertChanged, ex.CertChangedAt = ch.Accept, &now, "", nil
		}
		d.Touch(now)
		cp := *d
		cp.ExtraServices = append([]model.Service(nil), d.ExtraServices...)
		out = &cp
		return nil
	})
	if err != nil {
		s.Audit.Record(ctx, "device.service_certificate", outcomeOf(err), "device:"+id, map[string]any{"service": key})
		return View{}, err
	}
	s.certReset(key) // an admin decided: the next change is recorded and mailed at once
	attrs := map[string]any{"service": key}
	switch {
	case ch.Pin != nil:
		attrs["fingerprint"], attrs["fingerprint_changed"] = *ch.Pin, was.CertFingerprint != *ch.Pin
	case ch.Any != nil:
		attrs["any"], attrs["any_changed"] = *ch.Any, was.CertAny != *ch.Any
	default:
		attrs["accepted"], attrs["fingerprint"], attrs["was"] = true, ch.Accept, was.CertSeen
	}
	s.Audit.Record(ctx, "device.service_certificate", audit.Success, "device:"+id, attrs)
	return s.ToView(out), nil
}

// ExtraInput is what a person may change on an added service: its name, the
// shared login and the options for its kind. Never its kind, identity or
// target: those are the device's.
type ExtraInput struct {
	Name     *string           `json:"name"`
	Username *string           `json:"username"`
	Password *string           `json:"password"`
	Options  map[string]string `json:"options"`
}

// CheckExtraInput makes UpdateExtra's checks that need no state, except the
// options, which depend on the service's kind.
func CheckExtraInput(in ExtraInput) error {
	var v validate.Collector
	if in.Name != nil {
		v.Name("/name", strings.TrimSpace(*in.Name))
	}
	if in.Username != nil {
		v.MaxLen("/username", *in.Username, 128)
	}
	if in.Password != nil {
		v.MaxLen("/password", *in.Password, 512)
	}
	return v.Err()
}

// UpdateExtra changes an added service's name, shared login or options. The
// shared password is sealed with AAD <device>/<service ID>, like a primary
// service's with <device>/<kind>.
func (s *Service) UpdateExtra(ctx context.Context, a *authz.Actor, id, key string, in ExtraInput) (View, error) {
	if err := CheckExtraInput(in); err != nil {
		return View{}, err
	}
	var sealed *string
	if in.Password != nil {
		v := ""
		if *in.Password != "" {
			var err error
			if v, err = s.Secrets.Seal(*in.Password, id+"/"+key); err != nil {
				return View{}, apierr.Internal(err)
			}
		}
		sealed = &v
	}
	var out *model.Device
	err := s.Store.Update(func(st *model.State) error {
		d, ex, err := extraGate(st, a, id, key)
		if err != nil {
			return err
		}
		if model.WebKind(ex.Kind) && (in.Username != nil || in.Password != nil || len(in.Options) > 0) {
			return apierr.BadRequest(apierr.CodeValidation, "Web pages have no shared login or options: only the name can change.")
		}
		if in.Options != nil && !model.WebKind(ex.Kind) {
			if err := CheckServiceInput(ex.Kind, ServiceInput{Options: in.Options}); err != nil {
				return err
			}
			ex.Options = in.Options
		}
		if in.Name != nil {
			ex.Name = strings.TrimSpace(*in.Name)
		}
		if in.Username != nil {
			ex.Username = strings.TrimSpace(*in.Username)
		}
		if sealed != nil {
			ex.CredentialSealed = *sealed
		}
		d.Touch(time.Now().UTC())
		cp := *d
		cp.ExtraServices = append([]model.Service(nil), d.ExtraServices...)
		out = &cp
		return nil
	})
	attrs := map[string]any{"service": key, "credential_changed": in.Password != nil, "renamed": in.Name != nil}
	if err != nil {
		s.Audit.Record(ctx, "device.service.upsert", outcomeOf(err), "device:"+id, attrs)
		return View{}, err
	}
	s.Audit.Record(ctx, "device.service.upsert", audit.Success, "device:"+id, attrs)
	return s.ToView(out), nil
}
