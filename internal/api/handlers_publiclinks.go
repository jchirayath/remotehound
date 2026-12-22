package api

// Public links (ADR-0020 §5): a device's approved web page shared with
// anyone who has the link. The device package decides and records; the
// proxy (svcproxy/public.go) serves.

import (
	"net/http"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/stepup"
)

// createPublicLink: POST /api/v1/devices/{id}/extra-services/{svc}/public-links
// {hours}. device.update; always confirmed with a passkey at least a day old,
// one confirmation per link. The answer's url (with the key) is shown once.
func (s *Server) createPublicLink(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Hours int `json:"hours"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if in.Hours == 0 {
		in.Hours = model.PublicLinkDefHours
	}
	if in.Hours < 1 || in.Hours > model.PublicLinkMaxHours {
		s.fail(w, r, apierr.Validation([]apierr.FieldError{{Pointer: "/hours", Code: "OUT_OF_RANGE", Detail: "A public link lasts 1 to 168 hours (7 days)."}}))
		return
	}
	a := authz.ActorFrom(r.Context())
	id, svc := r.PathValue("id"), r.PathValue("svc")
	if s.WebProxy == nil {
		s.fail(w, r, apierr.Conflict(apierr.CodeWebPagesOff, "Web pages on devices are off on this server: it has no service domain (RH_SERVICE_DOMAIN)."))
		return
	}
	if err := s.Devices.CheckCreatePublic(a, id, svc); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.stepUpGate(w, r, stepup.ActPublicLinkCreate, true) {
		return
	}
	out, err := s.Devices.CreatePublic(r.Context(), a, id, svc, in.Hours, s.WebProxy.ShareURL)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, out, nil)
}

// listPublicLinks: GET /api/v1/devices/{id}/public-links (device.read).
func (s *Server) listPublicLinks(w http.ResponseWriter, r *http.Request) {
	out, err := s.Devices.ListPublic(authz.ActorFrom(r.Context()), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out, nil)
}

// revokePublicLink: DELETE /api/v1/devices/{id}/public-links/{link}
// (device.update). Ends the link and its open connections at once.
func (s *Server) revokePublicLink(w http.ResponseWriter, r *http.Request) {
	out, err := s.Devices.RevokePublic(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id"), r.PathValue("link"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if s.WebProxy != nil {
		s.WebProxy.EndPublic(out.ID, "revoked")
	}
	writeJSON(w, http.StatusOK, out, nil)
}
