package api

import (
	"net/http"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/posture"
	"github.com/jchirayath/remotehound/internal/stepup"
)

// Device posture (ADR-0015): the report and quarantine state of one device,
// an admin's Clear (passkey always) and Mark at risk.

func (s *Server) postureReady(w http.ResponseWriter, r *http.Request) bool {
	if s.Posture == nil {
		s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeUnavailable, "Device posture is not available on this server."))
		return false
	}
	return true
}

func (s *Server) devicePosture(w http.ResponseWriter, r *http.Request) {
	if !s.postureReady(w, r) || !s.can(w, r, authz.DeviceRead) {
		return
	}
	v, err := s.Posture.Device(authz.ActorFrom(r.Context()), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v, nil)
}

type postureNote struct {
	Note string `json:"note"`
}

// clearPosture lifts a quarantine. The passkey is asked for every time,
// whatever the step-up policy (like signing in with a passkey): a stolen
// admin session must not be able to wave a device through.
func (s *Server) clearPosture(w http.ResponseWriter, r *http.Request) {
	if !s.postureReady(w, r) {
		return
	}
	var in postureNote
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	a := authz.ActorFrom(r.Context())
	// 404 / 403 before the passkey prompt, so nobody is asked to confirm an
	// action they may not take.
	v, err := s.Posture.Device(a, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.can(w, r, authz.DevicePosture) {
		return
	}
	// A missing note or a device that is not at risk fails before the prompt
	// too (Clear checks both again inside its transaction).
	if _, err := posture.CheckNote(in.Note, true); err != nil {
		s.fail(w, r, err)
		return
	}
	if !v.AtRisk {
		s.fail(w, r, posture.ErrNotAtRisk())
		return
	}
	if !s.stepUpGate(w, r, stepup.ActPostureClear, true) {
		return
	}
	v, err = s.Posture.Clear(r.Context(), a, r.PathValue("id"), in.Note)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v, nil)
}

// quarantinePosture marks a device at risk by hand (step-up per policy).
func (s *Server) quarantinePosture(w http.ResponseWriter, r *http.Request) {
	if !s.postureReady(w, r) {
		return
	}
	var in postureNote
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	a := authz.ActorFrom(r.Context())
	if _, err := s.Posture.Device(a, r.PathValue("id")); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.can(w, r, authz.DevicePosture) {
		return
	}
	if _, err := posture.CheckNote(in.Note, false); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.stepUpGate(w, r, stepup.ActPostureMark, false) {
		return
	}
	v, err := s.Posture.Quarantine(r.Context(), a, r.PathValue("id"), in.Note)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v, nil)
}
