package api

import (
	"net/http"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/health"
)

// Device health (ADR-0010). Read-only: device.read, group-scoped (another
// group's device is 404). Collection is switched in Settings (admins).

func (s *Server) deviceHealth(w http.ResponseWriter, r *http.Request) {
	if s.Health == nil {
		s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeUnavailable, "Device health is not available on this server."))
		return
	}
	if !s.can(w, r, authz.DeviceRead) {
		return
	}
	rep, err := s.Health.Device(authz.ActorFrom(r.Context()), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rep, nil)
}

func (s *Server) healthSummary(w http.ResponseWriter, r *http.Request) {
	if s.Health == nil {
		s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeUnavailable, "Device health is not available on this server."))
		return
	}
	if !s.can(w, r, authz.DeviceRead) {
		return
	}
	writeJSON(w, http.StatusOK, s.Health.Summary(authz.ActorFrom(r.Context())), nil)
}

// muteHealth hides one finding on one device (device.update, group-scoped):
// POST /api/v1/devices/{id}/health/mutes {rule}. Answers the device's report.
func (s *Server) muteHealth(w http.ResponseWriter, r *http.Request) {
	if s.Health == nil {
		s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeUnavailable, "Device health is not available on this server."))
		return
	}
	if !s.can(w, r, authz.DeviceUpdate) {
		return
	}
	var in struct {
		Rule string `json:"rule"`
		Days int    `json:"days"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var v validate.Collector
	if v.Required("/rule", in.Rule) && !health.Known(in.Rule) {
		v.Add("/rule", "unknown", "Not a health rule this server knows.")
	}
	if in.Days == 0 {
		in.Days = health.MuteDaysDefault
	}
	v.Range("/days", in.Days, 1, health.MuteDaysMax)
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	rep, err := s.Health.Mute(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id"), in.Rule, in.Days)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rep, nil)
}

// unmuteHealth shows a muted finding again (idempotent, 204):
// DELETE /api/v1/devices/{id}/health/mutes/{rule}.
func (s *Server) unmuteHealth(w http.ResponseWriter, r *http.Request) {
	if s.Health == nil {
		s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeUnavailable, "Device health is not available on this server."))
		return
	}
	if !s.can(w, r, authz.DeviceUpdate) {
		return
	}
	if err := s.Health.Unmute(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id"), r.PathValue("rule")); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
