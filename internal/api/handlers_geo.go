package api

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/firewall"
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
	// Firewall: the host firewall's side (country sets and kernel limits in
	// rh-firewall); nil when no helper is configured.
	Firewall *geoFirewallView `json:"firewall,omitempty"`
}

// geoFirewallView is what rh-firewall holds of the country rule and the
// kernel limits, against what Settings want.
type geoFirewallView struct {
	// Supported: the helper takes country sets and limits (an older one does
	// not: only RemoteHound's own checks apply).
	Supported bool `json:"supported"`
	// InSync: the helper holds the policy and the sets Settings want.
	InSync    bool     `json:"in_sync"`
	Profiles  []string `json:"profiles"`  // the profiles the rules apply to
	Available []string `json:"available"` // every profile the helper has (for the picker)
	RateMode  string   `json:"rate_mode"`
	V4        int      `json:"v4"` // ranges in the country sets the helper holds
	V6        int      `json:"v6"`
	GeoError  string   `json:"geo_error,omitempty"`
	PushError string   `json:"push_error,omitempty"`
	// Packets caught since the table was last rebuilt: by the country sets
	// (dropped in enforce, counted in monitor), by the per-source new
	// connection and open connection limits, and on the knock range.
	GeoPackets     int64     `json:"geo_packets"`
	RateNewPackets int64     `json:"rate_new_packets"`
	ConnPackets    int64     `json:"rate_conns_packets"`
	KnockGeo       int64     `json:"knock_geo_packets"`
	KnockLimited   int64     `json:"knock_limited_packets"`
	CheckedAt      time.Time `json:"checked_at,omitzero"`
}

func (s *Server) geoFirewall(set model.Settings) *geoFirewallView {
	if !s.Firewall.Configured() {
		return nil
	}
	snap, rules := s.Firewall.Snapshot(), s.Firewall.Rules()
	st := snap.Status
	v := &geoFirewallView{Supported: st.Policy != nil && st.Geo != nil, RateMode: set.RateLimitMode, Profiles: []string{},
		Available: []string{}, GeoError: rules.GeoError, PushError: rules.PushError, CheckedAt: snap.StatusAt}
	for _, p := range st.Profiles {
		v.Available = append(v.Available, p.Name)
	}
	if !v.Supported {
		return v
	}
	pol := firewall.PolicyFrom(set, st, s.Firewall.GeoDisabled)
	v.Profiles = pol.Profiles
	v.V4, v.V6 = st.Geo.V4, st.Geo.V6
	v.InSync = st.Policy.Hash == pol.Hash() && (rules.GeoHash == "" || rules.GeoHash == st.Geo.Hash)
	for _, p := range st.Profiles {
		v.GeoPackets += p.GeoPackets
		v.RateNewPackets += p.RateNewPkts
		v.ConnPackets += p.RateConnPkts
	}
	v.KnockGeo, v.KnockLimited = st.KnockGeoPkts, st.KnockLimitPkts
	return v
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
	// Source: "app" (RemoteHound's own check) or "firewall" (rh-firewall's
	// country sets; no count, last seen from the set's timeout).
	Source     string `json:"source"`
	Profile    string `json:"profile,omitempty"`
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
		out.Firewall = s.geoFirewall(set)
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
	var fwHits []geoHitView
	if surface == "" || surface == geoblock.SurfaceTunnel {
		fwHits = s.firewallGeoHits()
	}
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
			hv := geoHitView{Hit: h, Source: "app"}
			if d := owner[h.Addr]; d != nil {
				hv.DeviceID, hv.DeviceName = d.ID, d.Name
			}
			out = append(out, hv)
		}
		for _, hv := range fwHits {
			if d := owner[hv.Addr]; d != nil {
				hv.DeviceID, hv.DeviceName = d.ID, d.Name
			}
			out = append(out, hv)
		}
	})
	writeJSON(w, http.StatusOK, out, nil)
}

// firewallGeoHits lists the sources rh-firewall's country sets caught in the
// last 7 days (from the helper's last status). Each element reads
// "addr (Ns left)": the timeout restarts on every packet, so the last packet
// was 7 days minus what is left ago.
func (s *Server) firewallGeoHits() []geoHitView {
	if !s.Firewall.Configured() {
		return nil
	}
	snap := s.Firewall.Snapshot()
	blocked := false
	s.Store.View(func(st *model.State) { blocked = st.Settings.GeoMode == model.GeoEnforce })
	var out []geoHitView
	for _, p := range snap.Status.Profiles {
		for _, e := range p.GeoSources {
			addr, rest, _ := strings.Cut(e, " (")
			a, err := netip.ParseAddr(addr)
			if err != nil {
				continue
			}
			last := snap.StatusAt
			if left, err := strconv.Atoi(strings.TrimSuffix(rest, "s left)")); err == nil && left >= 0 && left <= 7*86400 {
				last = snap.StatusAt.Add(-(7*24*time.Hour - time.Duration(left)*time.Second))
			}
			h := geoHitView{Source: "firewall", Profile: p.Name,
				Hit: geoblock.Hit{Surface: geoblock.SurfaceTunnel, Addr: a.String(), Blocked: blocked, First: last, Last: last}}
			if s.Geo != nil {
				h.Country, _ = s.Geo.Country(h.Addr)
			}
			out = append(out, h)
		}
	}
	return out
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
