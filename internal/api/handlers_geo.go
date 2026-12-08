package api

import (
	"net/http"
	"net/netip"

	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/geo"
	"github.com/jchirayath/remotehound/internal/geoblock"
	"github.com/jchirayath/remotehound/internal/model"
)

// Country rules (ADR-0014): status, the would-block list, and "which country
// is this address in". Admins only (settings.read): they show addresses.

type geoStatusView struct {
	// State: off | disabled (RH_GEO_DISABLE) | no_data | active.
	State     string     `json:"state"`
	Mode      string     `json:"mode"`
	Countries []string   `json:"countries"` // listed
	Web       bool       `json:"web"`
	Data      geo.Status `json:"data"`
	// You: the caller's address and whether the rule as saved would block it.
	You       geoLookupView `json:"you"`
	Hits      int           `json:"hits"`  // remembered blocked / would-block addresses
	Known     []string      `json:"known"` // every code a list may hold
	Credit    string        `json:"credit"`
	CreditURL string        `json:"credit_url"`
}

type geoLookupView struct {
	Addr    string `json:"addr"`
	Country string `json:"country,omitempty"` // "" when unknown or not public
	Listed  bool   `json:"listed"`
	Exempt  string `json:"exempt,omitempty"`
	Blocked bool   `json:"blocked"` // refused now (enforce) or would be (monitor)
	// Lasting: the exemption does not run out (break-glass, an allowlist entry
	// with no expiry or device, or a knock opening while knock bypass is on).
	Lasting bool `json:"lasting"`
}

type geoHitView struct {
	geoblock.Hit
	DeviceID   string `json:"device_id,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
}

func (s *Server) lookupView(ip string, set model.Settings, st *model.State) geoLookupView {
	v := geoLookupView{Addr: ip}
	if s.Geo != nil {
		v.Country, _ = s.Geo.Country(ip)
	}
	// Ask as the tunnel would: the console may be left out of the rule.
	d := s.GeoGate.Evaluate(geoblock.SurfaceTunnel, ip, set, st)
	v.Listed, v.Exempt, v.Blocked = d.Listed(), d.Exempt, d.Counts()
	v.Lasting = d.Exempt != "" && s.GeoGate.Lasting(ip, set, st)
	return v
}

func (s *Server) geoStatus(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.SettingsRead) {
		return
	}
	out := geoStatusView{Known: geoblock.Countries, Credit: geo.Credit, CreditURL: geo.CreditURL, Data: geo.Status{State: "off", Files: []geo.File{}}}
	if s.Geo != nil {
		out.Data = s.Geo.Status()
	}
	ip := clientIP(r, s.TrustedProxies)
	s.Store.View(func(st *model.State) {
		set := st.Settings
		out.State, out.Mode, out.Countries, out.Web = s.GeoGate.StateOf(set), set.GeoMode, set.GeoCountries, set.GeoWeb
		out.You = s.lookupView(ip, set, st)
	})
	if out.Countries == nil {
		out.Countries = []string{}
	}
	out.Hits = s.GeoGate.Len()
	writeJSON(w, http.StatusOK, out, nil)
}

func (s *Server) geoBlocked(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.SettingsRead) {
		return
	}
	surface := qparam(r, "surface")
	var v validate.Collector
	if surface != "" {
		v.OneOf("/surface", surface, geoblock.SurfaceWeb, geoblock.SurfaceTunnel, geoblock.SurfaceKnock)
	}
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	hits := s.GeoGate.Hits(surface)
	out := make([]geoHitView, 0, len(hits))
	s.Store.View(func(st *model.State) {
		owner := map[string]*model.Device{} // address → the device last seen there
		for _, d := range st.Devices {
			for _, a := range d.SeenAddrs {
				owner[a.Addr] = d
			}
			if d.LastIP != "" {
				owner[d.LastIP] = d
			}
		}
		for _, kc := range st.KnockCreds {
			if d, ok := st.Devices[kc.DeviceID]; ok && kc.LastAddr != "" {
				owner[kc.LastAddr] = d
			}
		}
		for _, h := range hits {
			hv := geoHitView{Hit: h}
			if d := owner[h.Addr]; d != nil {
				hv.DeviceID, hv.DeviceName = d.ID, d.Name
			}
			out = append(out, hv)
		}
	})
	writeJSON(w, http.StatusOK, out, nil)
}

func (s *Server) geoLookup(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.SettingsRead) {
		return
	}
	raw := qparam(r, "ip")
	a, err := netip.ParseAddr(raw)
	if err != nil {
		var v validate.Collector
		v.Add("/ip", "INVALID", "An IPv4 or IPv6 address, e.g. 203.0.113.7.")
		s.fail(w, r, v.Err())
		return
	}
	var out geoLookupView
	s.Store.View(func(st *model.State) { out = s.lookupView(a.Unmap().String(), st.Settings, st) })
	writeJSON(w, http.StatusOK, out, nil)
}

// geoDeviceWarning is the listed country a device last connected from ("" =
// none): it got in through an exemption, or the rule only monitors. The
// device page shows it; tunnel logins log it (geo.device_location).
func (s *Server) geoDeviceWarning(d *model.Device, st *model.State) string {
	if d == nil || d.LastIP == "" {
		return ""
	}
	if dec := s.GeoGate.Evaluate(geoblock.SurfaceTunnel, d.LastIP, st.Settings, st); dec.Listed() {
		return dec.Country
	}
	return ""
}
