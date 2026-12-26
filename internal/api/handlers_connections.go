package api

import (
	"net/http"
	"time"

	"github.com/jchirayath/remotehound/internal/connections"
	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/device"
)

// Connection history (ADR-0016). Read-only: device.read, group-scoped (another
// group's device is 404, and the fleet view leaves it out).

// timelinePage bounds the fleet view: each device is one file read.
const timelinePage = 50

func (s *Server) historyReady(w http.ResponseWriter, r *http.Request) bool {
	if s.History == nil {
		s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeUnavailable, "Connection history is not available on this server."))
		return false
	}
	return s.can(w, r, authz.DeviceRead)
}

// timelineSpan reads ?range= (default 24h) and checks q's length with it.
func timelineSpan(r *http.Request) (time.Duration, error) {
	q := r.URL.Query()
	var v validate.Collector
	v.OneOf("/range", q.Get("range"), connections.RangeNames...)
	v.MaxLen("/q", q.Get("q"), 100)
	if err := v.Err(); err != nil {
		return 0, err
	}
	if q.Get("range") == "" {
		return connections.Span(connections.RangeNames[0]), nil
	}
	return connections.Span(q.Get("range")), nil
}

func (s *Server) deviceTimeline(w http.ResponseWriter, r *http.Request) {
	if !s.historyReady(w, r) {
		return
	}
	d, err := s.Devices.Load(authz.ActorFrom(r.Context()), authz.DeviceRead, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	span, err := timelineSpan(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.History.Timelines([]connections.Device{{ID: d.ID, CreatedAt: d.CreatedAt}}, span)[0], nil)
}

func (s *Server) deviceConnections(w http.ResponseWriter, r *http.Request) {
	if !s.historyReady(w, r) {
		return
	}
	d, err := s.Devices.Load(authz.ActorFrom(r.Context()), authz.DeviceRead, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	size, token := pageParams(r)
	items, next, total, err := s.History.Connections(d.ID, size, token)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, items, &meta{NextPageToken: next, Total: total})
}

// fleetRow is a device's timeline with what the fleet view shows beside it.
type fleetRow struct {
	connections.Timeline
	Name    string `json:"name"`
	GroupID string `json:"group_id"`
	Online  bool   `json:"online"`
	Status  string `json:"status"`
}

func (s *Server) fleetTimeline(w http.ResponseWriter, r *http.Request) {
	if !s.historyReady(w, r) {
		return
	}
	span, err := timelineSpan(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	size, token := pageParams(r)
	q := r.URL.Query()
	views, next, total, err := s.Devices.List(authz.ActorFrom(r.Context()), device.Filter{
		Q: q.Get("q"), GroupID: q.Get("group_id"), OrderBy: "name", PageSize: min(size, timelinePage), PageToken: token,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	devs := make([]connections.Device, len(views))
	for i, v := range views {
		devs[i] = connections.Device{ID: v.ID, CreatedAt: v.CreatedAt}
	}
	rows := make([]fleetRow, len(views))
	for i, t := range s.History.Timelines(devs, span) {
		rows[i] = fleetRow{Timeline: t, Name: views[i].Name, GroupID: views[i].GroupID, Online: views[i].Online, Status: views[i].Status}
	}
	writeJSON(w, http.StatusOK, rows, &meta{NextPageToken: next, Total: total})
}
