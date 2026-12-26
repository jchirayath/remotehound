package api

import (
	"net/http"
	"strings"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/device"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/stepup"
)

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.DeviceRead) {
		return
	}
	q := r.URL.Query()
	var v validate.Collector
	v.MaxLen("/q", q.Get("q"), 100)
	v.OneOf("/status", q.Get("status"), model.DeviceActive, model.DeviceDisabled, "pending")
	v.OneOf("/os", q.Get("os"), "linux", "macos", "windows", "unknown")
	v.OneOf("/order_by", q.Get("order_by"), "name", "name desc", "last_seen_at", "last_seen_at desc", "created_at", "created_at desc", "health", "health desc")
	v.OneOf("/health", q.Get("health"), "ok", "info", "warning", "critical", "attention")
	v.OneOf("/posture", q.Get("posture"), "at_risk", "weak", "incomplete", "ok", "unknown")
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	size, token := pageParams(r)
	status, pending := q.Get("status"), false
	if status == "pending" {
		status, pending = "", true // pending = never seen, whatever the stored status
	}
	items, next, total, err := s.Devices.List(authz.ActorFrom(r.Context()), device.Filter{
		Q: q.Get("q"), Status: status, GroupID: q.Get("group_id"), OS: q.Get("os"), OrderBy: q.Get("order_by"), Health: q.Get("health"), Posture: q.Get("posture"),
		Online: boolParam(r, "online"), Pending: pending, PageSize: size, PageToken: token,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if items == nil {
		items = []device.View{}
	}
	writeJSON(w, http.StatusOK, items, &meta{NextPageToken: next, Total: total})
}

func (s *Server) getDevice(w http.ResponseWriter, r *http.Request) {
	d, err := s.Devices.Load(authz.ActorFrom(r.Context()), authz.DeviceRead, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	v := s.Devices.ToView(d)
	if authz.ActorFrom(r.Context()).IsAdmin() { // serial numbers: admins only
		v.Serial = d.Serial
	}
	s.Store.View(func(st *model.State) { v.GeoCountry = s.geoDeviceWarning(d, st) })
	if s.Enroll != nil {
		v.InstallCommand = s.Enroll.InstallCommand(d)
	}
	w.Header().Set("ETag", v.ETag)
	writeJSON(w, http.StatusOK, v, nil)
}

func (s *Server) createDevice(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.DeviceCreate) {
		return
	}
	var in struct {
		Name      string `json:"name"`
		GroupID   string `json:"group_id"`
		PublicKey string `json:"public_key"`
		OS        string `json:"os"`
		Notes     string `json:"notes"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var v validate.Collector
	v.Name("/name", in.Name)
	v.ID("/group_id", in.GroupID, "grp")
	v.Required("/public_key", in.PublicKey)
	v.OneOf("/os", in.OS, "linux", "macos", "windows", "unknown")
	v.MaxLen("/notes", in.Notes, 2000)
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	d, err := s.Devices.Create(r.Context(), in.Name, in.GroupID, in.PublicKey, in.OS, in.Notes, "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d.Services = []model.Service{{Kind: model.ServiceSSH, RemotePort: 22}}
	err = s.Store.Update(func(st *model.State) error {
		if in.GroupID != "" {
			if _, ok := st.Groups[in.GroupID]; !ok {
				return apierr.BadRequest(apierr.CodeGroupNotFound, "That group does not exist.")
			}
		}
		for _, o := range st.Devices {
			if o.KeyFingerprint == d.KeyFingerprint {
				return apierr.Conflict(apierr.CodeEnrollKeyInvalid, "This key already belongs to another device.")
			}
		}
		st.Devices[d.ID] = d
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "device.create", audit.Success, "device:"+d.ID, nil)
	writeJSON(w, http.StatusCreated, s.Devices.ToView(d), nil)
}

func (s *Server) patchDevice(w http.ResponseWriter, r *http.Request) {
	etag, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var p device.Patch
	if err := decode(r, &p); err != nil {
		s.fail(w, r, err)
		return
	}
	var v validate.Collector
	if p.Name != nil {
		v.Name("/name", *p.Name)
	}
	if p.GroupID != nil {
		v.ID("/group_id", *p.GroupID, "grp")
	}
	if p.Notes != nil {
		v.MaxLen("/notes", *p.Notes, 2000)
	}
	if p.Tags != nil {
		v.Tags("/tags", *p.Tags)
	}
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	oldGroup := ""
	if d := s.Devices.Device(r.PathValue("id")); d != nil {
		oldGroup = d.GroupID
	}
	out, err := s.Devices.Update(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id"), etag, p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if p.GroupID != nil && out.GroupID != oldGroup { // who may reach it changed
		s.EndDeviceAccessLost(r.Context(), out.ID, oldGroup, "device_moved")
	}
	w.Header().Set("ETag", out.ETag)
	writeJSON(w, http.StatusOK, out, nil)
}

// deviceGate answers as the service would — 404 for a device the actor
// cannot see, 403 for one they can see but may not do action on (device.Gate)
// — and only then asks for step-up confirmation (ADR-0009), so nobody is
// asked for a passkey for an action that would be refused anyway.
func (s *Server) deviceGate(w http.ResponseWriter, r *http.Request, action, stepAction string) bool {
	if err := device.Gate(authz.ActorFrom(r.Context()), action, s.Devices.Device(r.PathValue("id"))); err != nil {
		s.fail(w, r, err)
		return false
	}
	return s.stepUp(w, r, stepAction)
}

func (s *Server) deleteDevice(w http.ResponseWriter, r *http.Request) {
	if !s.deviceGate(w, r, authz.DeviceDelete, stepup.ActDeviceDelete) {
		return
	}
	if err := s.Devices.Delete(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id")); err != nil {
		s.fail(w, r, err)
		return
	}
	s.kickFirewall(r) // its allowlist entries went with it
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) putService(w http.ResponseWriter, r *http.Request) {
	var in device.ServiceInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var v validate.Collector
	v.MaxLen("/username", in.Username, 128)
	if in.Password != nil {
		v.MaxLen("/password", *in.Password, 512)
	}
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := device.CheckServiceInput(r.PathValue("kind"), in); err != nil {
		s.fail(w, r, err)
		return
	}
	// The shared login is sent to whatever answers on that port: changing it,
	// the port or the options is a dangerous action (ADR-0009).
	if !s.deviceGate(w, r, authz.DeviceUpdate, stepup.ActDeviceService) {
		return
	}
	out, err := s.Devices.UpsertService(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id"), r.PathValue("kind"), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out, nil)
}

// putExtraService changes an added service's name, shared login or options
// (ADR-0020). Like putService, a dangerous action (ADR-0009): the shared login
// is sent to whatever answers on that port.
func (s *Server) putExtraService(w http.ResponseWriter, r *http.Request) {
	var in device.ExtraInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := device.CheckExtraInput(in); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.deviceGate(w, r, authz.DeviceUpdate, stepup.ActDeviceService) {
		return
	}
	out, err := s.Devices.UpdateExtra(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id"), r.PathValue("svc"), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out, nil)
}

// decideExtraService approves or refuses an added service (ADR-0020). 404 and
// 403 come before any passkey prompt. Approving a target that is another
// machine on the device's network is always confirmed with a passkey,
// whatever the step-up policy.
func (s *Server) decideExtraService(decision string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a := authz.ActorFrom(r.Context())
		needsPasskey, err := s.Devices.CheckDecideExtra(r.Context(), a, r.PathValue("id"), r.PathValue("svc"), decision)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if needsPasskey && !s.stepUpGate(w, r, stepup.ActServiceApproveNetwork, true) {
			return
		}
		if !needsPasskey && decision == device.DecisionApprove && !s.stepUpGate(w, r, stepup.ActDeviceService, false) {
			return
		}
		out, err := s.Devices.DecideExtra(r.Context(), a, r.PathValue("id"), r.PathValue("svc"), decision)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, out, nil)
	}
}

// putRDPCertificate sets how a device's RDP certificate is checked (inherit
// the server's Settings, verify, ignore) and its pinned SHA-256 fingerprint.
// Admins only (device.certificates), step-up confirmed, audited by the service.
func (s *Server) putRDPCertificate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Mode        *string `json:"mode"`
		Fingerprint *string `json:"fingerprint"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var v validate.Collector
	fp := ""
	if in.Mode == nil {
		v.Add("/mode", "REQUIRED", "inherit, verify or ignore.")
	} else {
		v.Required("/mode", *in.Mode)
		v.OneOf("/mode", *in.Mode, model.RDPCertInherit, model.RDPCertVerify, model.RDPCertIgnore)
	}
	if in.Fingerprint == nil {
		v.Add("/fingerprint", "REQUIRED", "The pinned SHA-256 fingerprint, or \"\" for none.")
	} else if strings.TrimSpace(*in.Fingerprint) != "" {
		var ok bool
		if fp, ok = validate.CertFingerprint(*in.Fingerprint); !ok {
			v.Add("/fingerprint", "INVALID", "A SHA-256 fingerprint: 64 hex digits, run together or in 32 pairs separated by : or -.")
		}
	}
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	a := authz.ActorFrom(r.Context())
	if err := s.Devices.CheckRDPCertificate(r.Context(), a, r.PathValue("id")); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.stepUp(w, r, stepup.ActRDPCertificate) {
		return
	}
	out, err := s.Devices.SetRDPCertificate(r.Context(), a, r.PathValue("id"), *in.Mode, fp)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", out.ETag)
	writeJSON(w, http.StatusOK, out, nil)
}

// putPasskeyLogin sets who may sign in to a device over SSH with a passkey
// (ADR-0012): admins, operators, or off, which deletes the device's CA key. It
// can never turn the feature on. Admins only (device.passkey_login), step-up
// confirmed, audited by the service.
func (s *Server) putPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Who string `json:"who"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var v validate.Collector
	v.Required("/who", in.Who)
	v.OneOf("/who", in.Who, model.LoginWhoOff, model.LoginWhoAdmins, model.LoginWhoOperators)
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	a := authz.ActorFrom(r.Context())
	if err := s.Devices.CheckPasskeyLogin(r.Context(), a, r.PathValue("id"), in.Who); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.stepUp(w, r, stepup.ActPasskeyLoginPolicy) {
		return
	}
	out, err := s.Devices.SetPasskeyLogin(r.Context(), a, r.PathValue("id"), in.Who)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", out.ETag)
	writeJSON(w, http.StatusOK, out, nil)
}

// reinstallDevice opens a reinstall in place and returns the command to run on
// the device (ADR-0019). The command holds no secret: only the device's key works.
func (s *Server) reinstallDevice(w http.ResponseWriter, r *http.Request) {
	if s.Enroll == nil {
		s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeUnavailable, "This server does not enroll devices."))
		return
	}
	out, err := s.Enroll.OpenReinstall(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out, nil)
}

// loginMoves lists older entries of this device's machine whose saved logins
// the caller may move to it (ADR-0017). Usernames, never secrets.
func (s *Server) loginMoves(w http.ResponseWriter, r *http.Request) {
	out, err := s.Devices.LoginMoves(authz.ActorFrom(r.Context()), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out, nil)
}

// moveLogins moves the caller's saved logins (and, for admins, the shared
// ones) from an older entry of the same machine. The logins
// are then sent to the new device, so it is step-up confirmed.
func (s *Server) moveLogins(w http.ResponseWriter, r *http.Request) {
	var in struct {
		From string `json:"from"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var v validate.Collector
	v.Required("/from", in.From)
	v.MaxLen("/from", in.From, 64)
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	a := authz.ActorFrom(r.Context())
	if err := s.Devices.CheckMoveLogins(r.Context(), a, r.PathValue("id"), in.From); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.stepUp(w, r, stepup.ActLoginsMove) {
		return
	}
	out, err := s.Devices.MoveLogins(r.Context(), a, r.PathValue("id"), in.From)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out, nil)
}

func (s *Server) deleteService(w http.ResponseWriter, r *http.Request) {
	out, err := s.Devices.DeleteService(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id"), r.PathValue("kind"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out, nil)
}

func (s *Server) connectDevice(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Service string `json:"service"`
		Login   string `json:"login"`
		// PostureOverride: an admin connects to a device at risk anyway
		// (ADR-0015); a passkey is asked for every time.
		PostureOverride bool `json:"posture_override"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var v validate.Collector
	v.Required("/service", in.Service)
	if _, primary := model.DefaultRemotePort[in.Service]; !primary && in.Service != "" {
		// An added service (ADR-0020) by its ID; Connect checks it exists and is approved.
		v.ID("/service", in.Service, model.ExtraServicePrefix)
	}
	if in.Login == "" {
		in.Login = device.LoginAuto
	}
	v.OneOf("/login", in.Login, device.LoginAuto, device.LoginPasskey, device.LoginPassword)
	if in.Login == device.LoginPasskey && in.Service != model.ServiceSSH {
		v.Add("/login", "NOT_ALLOWED", "Sign-in with a passkey is for SSH only.")
	}
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	a := authz.ActorFrom(r.Context())
	ctx := r.Context()
	if in.PostureOverride {
		// connectTarget checks the permission again; the passkey is asked
		// below, after the device checks, forced whatever the policy.
		if a.Role != model.RoleAdmin {
			s.Audit.Record(ctx, "session.open", audit.Denied, "device:"+r.PathValue("id"), map[string]any{"service": in.Service, "posture_override": true, "reason": "not an admin"})
			s.fail(w, r, apierr.Forbidden("Only admins can connect to a device that is at risk."))
			return
		}
		ctx = device.WithPostureOverride(ctx)
	}
	passkey, err := s.Devices.PlanConnect(ctx, a, r.PathValue("id"), in.Service, in.Login, s.StepUp.CanConfirm(a.UserID, stepup.ActPasskeyLogin))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Only once the device exists and may be connected to: nobody is asked
	// to confirm an action that would fail anyway.
	if in.PostureOverride && !s.stepUpGate(w, r, stepup.ActPostureOverride, true) {
		return
	}
	// Forced: the passkey stands in for the machine's password, so neither the
	// step-up policy nor RH_STEPUP_RECOVERY can skip it (ADR-0012).
	if passkey && !s.stepUpGate(w, r, stepup.ActPasskeyLogin, true) {
		return
	}
	res, err := s.Devices.Connect(ctx, a, r.PathValue("id"), in.Service, passkey)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res, nil)
}

func (s *Server) reconnectDevice(w http.ResponseWriter, r *http.Request) {
	if err := s.Devices.Reconnect(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id")); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) setStatus(w http.ResponseWriter, r *http.Request, status string) {
	out, err := s.Devices.SetStatus(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id"), status)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.kickFirewall(r) // a disabled device's allowlist entries stop applying now, not in a minute
	writeJSON(w, http.StatusOK, out, nil)
}

func (s *Server) disableDevice(w http.ResponseWriter, r *http.Request) {
	if !s.deviceGate(w, r, authz.DeviceUpdate, stepup.ActDeviceDisable) {
		return
	}
	s.setStatus(w, r, model.DeviceDisabled)
}

// enableDevice lets a disabled device's key back in: a dangerous action like
// disabling it (ADR-0009), under the same step-up policy.
func (s *Server) enableDevice(w http.ResponseWriter, r *http.Request) {
	if !s.deviceGate(w, r, authz.DeviceUpdate, stepup.ActDeviceEnable) {
		return
	}
	s.setStatus(w, r, model.DeviceActive)
}

func (s *Server) probeDevice(w http.ResponseWriter, r *http.Request) {
	res, err := s.Devices.Probe(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res, nil)
}

func (s *Server) deviceLogs(w http.ResponseWriter, r *http.Request) {
	a := authz.ActorFrom(r.Context())
	id := r.PathValue("id")
	// Group-scoped: operators read client logs of devices in their groups only.
	// The cross-device Logs screen (/api/v1/logs) is admin-only (logs.read).
	if _, err := s.Devices.Load(a, authz.DeviceUpdate, id); err != nil {
		s.fail(w, r, err)
		return
	}
	lines := s.Devices.ClientLogs(id)
	if lines == nil {
		lines = []device.LogLine{}
	}
	writeJSON(w, http.StatusOK, lines, nil)
}

// lower-cases and trims a free-text query param.
func qparam(r *http.Request, k string) string { return strings.TrimSpace(r.URL.Query().Get(k)) }
