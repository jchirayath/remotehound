package api

import (
	"net/http"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/device"
)

// patchDeviceAlerts turns a device's online/offline alert switches on or off
// (internal/presence). A role without device.update gets 403; a device in a
// group the actor cannot edit is 404 (the service decides, SEC-7). No
// If-Match: each switch is an idempotent set, so the device list can apply
// one choice to a selection without fetching every device first.
func (s *Server) patchDeviceAlerts(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.DeviceUpdate) {
		return
	}
	var p device.AlertsPatch
	if err := decode(r, &p); err != nil {
		s.fail(w, r, err)
		return
	}
	if p.NotifyOnline == nil && p.NotifyOffline == nil {
		s.fail(w, r, apierr.Validation([]apierr.FieldError{{Pointer: "/notify_online", Code: "REQUIRED", Detail: "Send notify_online, notify_offline or both."}}))
		return
	}
	v, err := s.Devices.SetAlerts(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id"), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", v.ETag)
	writeJSON(w, http.StatusOK, v, nil)
}
