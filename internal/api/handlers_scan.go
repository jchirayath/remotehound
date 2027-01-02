package api

import (
	"net/http"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/secscan"
)

// Security scans (ADR-0025): reading a device's report, and the levels and
// approved tools. Scans are started as tasks (handlers_tasks.go).

func (s *Server) deviceScan(w http.ResponseWriter, r *http.Request) {
	if s.Scans == nil {
		s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeUnavailable, "Security scans are not available on this server."))
		return
	}
	if !s.can(w, r, authz.DeviceRead) {
		return
	}
	// The device first: 404 for one the caller cannot see, before the 403
	// (which can records as a denial).
	v, err := s.Scans.Device(authz.ActorFrom(r.Context()), r.PathValue("id"))
	if refusedStatus(err) == http.StatusForbidden && !s.can(w, r, authz.DeviceScan) {
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v, nil)
}

func (s *Server) scanCatalog(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.DeviceScan) {
		return
	}
	var v secscan.CatalogView
	s.Store.View(func(st *model.State) { v = secscan.Catalog(&st.Settings) })
	writeJSON(w, http.StatusOK, v, nil)
}
