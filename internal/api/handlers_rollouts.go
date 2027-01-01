package api

import (
	"net/http"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/rollout"
	"github.com/jchirayath/remotehound/internal/stepup"
)

// Automatic client updates (ADR-0023): where each rollout and device stands,
// and an admin's pause and resume. The switch, the canaries, the soak time and
// the batch size are ordinary fields of PATCH /settings. Rollouts are
// fleet-wide, so only admins (who see every group) see or change them.

func (s *Server) rolloutsAvailable(w http.ResponseWriter, r *http.Request) bool {
	if s.Rollouts == nil {
		s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeUnavailable, "Automatic client updates are not available on this server."))
		return false
	}
	return true
}

func (s *Server) rolloutStatus(a *authz.Actor) rollout.StatusView {
	var v rollout.StatusView
	online := func(id string) bool { return s.Tunnel != nil && s.Tunnel.Online(id) }
	s.Store.View(func(st *model.State) { v = rollout.Status(st, a, time.Now().UTC(), online) })
	return v
}

func (s *Server) getRollouts(w http.ResponseWriter, r *http.Request) {
	if !s.rolloutsAvailable(w, r) || !s.can(w, r, authz.SettingsRead) {
		return
	}
	writeJSON(w, http.StatusOK, s.rolloutStatus(authz.ActorFrom(r.Context())), nil)
}

func (s *Server) pauseRollout(w http.ResponseWriter, r *http.Request)  { s.rolloutAction(w, r, false) }
func (s *Server) resumeRollout(w http.ResponseWriter, r *http.Request) { s.rolloutAction(w, r, true) }

// rolloutAction: every check first (404, 409), then the step-up prompt, then
// the change (audited client_update.rollout_pause / rollout_resume).
func (s *Server) rolloutAction(w http.ResponseWriter, r *http.Request, resume bool) {
	if !s.rolloutsAvailable(w, r) || !s.can(w, r, authz.SettingsWrite) {
		return
	}
	a, id := authz.ActorFrom(r.Context()), r.PathValue("id")
	if err := s.Rollouts.Check(a, id, resume); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.stepUp(w, r, stepup.ActClientUpdates) {
		return
	}
	var err error
	if resume {
		err = s.Rollouts.Resume(r.Context(), a, id)
	} else {
		err = s.Rollouts.Pause(r.Context(), a, id)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.rolloutStatus(a), nil)
}
