package api

import (
	"net/http"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/authz"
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
