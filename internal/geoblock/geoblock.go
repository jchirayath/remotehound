// Package geoblock is the country rule of ADR-0014: it decides whether an
// address may reach the web console, the device tunnel, or open itself with a
// knock, from the Settings' mode and country list and the address's country
// (internal/geo). The break-glass list (RH_FIREWALL_ALWAYS_ALLOW), live
// allowlist entries and knock openings always win, and an address whose
// country is unknown is never blocked. In monitor mode nothing is blocked:
// the would-be-blocked addresses are counted and listed.
package geoblock

import (
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/model"
)

// Surfaces a rule applies to.
const (
	SurfaceWeb    = "web"    // console, API, enrolment over HTTPS, Guacamole
	SurfaceTunnel = "tunnel" // the device SSH port, before the handshake
	SurfaceKnock  = "knock"  // a correct knock that would open its address
)

// Bounds.
const (
	MaxCountries = 250
	MaxHits      = 4096             // remembered would-block/blocked addresses
	logEvery     = 10 * time.Minute // one log line per address and surface
)

// Locator answers "which country is this address in?" (internal/geo).
type Locator interface {
	Country(addr string) (code string, ok bool)
	Ready() bool
}

// Gate applies the rule. A nil Gate allows everything.
type Gate struct {
	Geo         Locator
	Store       store.Store
	AlwaysAllow []netip.Prefix // RH_FIREWALL_ALWAYS_ALLOW
	Disabled    bool           // RH_GEO_DISABLE
	Now         func() time.Time

	mu   sync.Mutex
	hits map[hitKey]*Hit
}

type hitKey struct{ surface, addr string }

// Hit is an address the rule blocked (enforce) or would have (monitor).
type Hit struct {
	Surface string    `json:"surface"`
	Addr    string    `json:"addr"`
	Country string    `json:"country"`
	Count   int64     `json:"count"`
	Blocked bool      `json:"blocked"` // the last time: refused (enforce) or only counted (monitor)
	First   time.Time `json:"first_seen"`
	Last    time.Time `json:"last_seen"`
	logged  time.Time
}

// Decision is the rule's answer for one address.
type Decision struct {
	Country string // the address's country when it is on the list ("" = not listed)
	Exempt  string // why a listed address is let in anyway ("" = it is not)
	Block   bool   // refuse it now (enforce, listed, not exempt)
	Mode    string
}

// Listed reports whether the address is in a listed country.
func (d Decision) Listed() bool { return d.Country != "" }

// Counts reports whether the rule would refuse it (listed and not exempt),
// whether or not the mode lets it through.
func (d Decision) Counts() bool { return d.Country != "" && d.Exempt == "" }

func (g *Gate) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// State is why the rule is or is not in force.
const (
	StateOff      = "off"      // mode off, or no countries listed
	StateDisabled = "disabled" // RH_GEO_DISABLE on the host
	StateNoData   = "no_data"  // no country database loaded: fail open
	StateActive   = "active"   // monitor or enforce, with data
)

// StateOf reports the rule's state for the given settings.
func (g *Gate) StateOf(set model.Settings) string {
	switch {
	case g == nil || set.GeoMode == model.GeoOff || set.GeoMode == "" || len(set.GeoCountries) == 0:
		return StateOff
	case g.Disabled:
		return StateDisabled
	case g.Geo == nil || !g.Geo.Ready():
		return StateNoData
	}
	return StateActive
}

// Evaluate decides for addr on surface under set and st, recording nothing.
// The settings handler uses it to refuse a change that would lock the admin
// out; Check uses it for every request and connection.
func (g *Gate) Evaluate(surface, addr string, set model.Settings, st *model.State) Decision {
	if g.StateOf(set) != StateActive || (surface == SurfaceWeb && !set.GeoWeb) {
		return Decision{}
	}
	code, ok := g.Geo.Country(addr)
	if !ok || !slices.Contains(set.GeoCountries, code) {
		return Decision{}
	}
	d := Decision{Country: code, Mode: set.GeoMode}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return Decision{}
	}
	a = a.Unmap()
	for _, p := range g.AlwaysAllow {
		if p.Contains(a) {
			d.Exempt = "always allowed (break-glass)"
		}
	}
	if d.Exempt == "" && st != nil {
		d.Exempt = firewall.Opened(a, st, g.now())
	}
	if d.Exempt == "" && surface == SurfaceKnock && set.GeoKnockBypass {
		d.Exempt = "knock bypass"
	}
	d.Block = d.Exempt == "" && set.GeoMode == model.GeoEnforce
	return d
}

// Check decides for addr on surface now, and remembers, counts and logs
// (sampled) an address the rule refuses or would refuse.
func (g *Gate) Check(surface, addr string) Decision {
	if g == nil || g.Store == nil {
		return Decision{}
	}
	var d Decision
	g.Store.View(func(st *model.State) { d = g.Evaluate(surface, addr, st.Settings, st) })
	if d.Counts() {
		g.record(surface, addr, d)
	}
	return d
}

func (g *Gate) record(surface, addr string, d Decision) {
	now := g.now().UTC()
	metrics.Default.Inc("remotehound_geo_blocked_total", "Requests and connections a country rule refused (mode=enforce) or would have (mode=monitor).",
		"surface", surface, "mode", d.Mode)
	g.mu.Lock()
	if g.hits == nil {
		g.hits = map[hitKey]*Hit{}
	}
	k := hitKey{surface, addr}
	h, ok := g.hits[k]
	if !ok {
		if len(g.hits) >= MaxHits { // forget the address seen longest ago
			var old hitKey
			var oldest time.Time
			for hk, x := range g.hits {
				if oldest.IsZero() || x.Last.Before(oldest) {
					old, oldest = hk, x.Last
				}
			}
			delete(g.hits, old)
		}
		h = &Hit{Surface: surface, Addr: addr, First: now}
		g.hits[k] = h
	}
	h.Country, h.Count, h.Blocked, h.Last = d.Country, h.Count+1, d.Block, now
	log := now.Sub(h.logged) >= logEvery
	if log {
		h.logged = now
	}
	g.mu.Unlock()
	if log {
		msg := "Country rule would block an address (monitor mode)"
		if d.Block {
			msg = "Country rule blocked an address"
		}
		logx.L().Warn(msg, logx.Event("geo."+surface+"_blocked"), slog.String("client.address", addr),
			slog.String("client.geo.country_iso_code", d.Country), slog.String("app.mode", d.Mode))
	}
}

// Hits lists the remembered addresses, most recent first; surface "" = all.
func (g *Gate) Hits(surface string) []Hit {
	out := []Hit{}
	if g == nil {
		return out
	}
	g.mu.Lock()
	for _, h := range g.hits {
		if surface == "" || h.Surface == surface {
			out = append(out, *h)
		}
	}
	g.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Last.Equal(out[j].Last) {
			return out[i].Last.After(out[j].Last)
		}
		return out[i].Addr < out[j].Addr
	})
	return out
}

// Known reports whether code is an ISO 3166-1 alpha-2 country code (or XK,
// Kosovo, which DB-IP uses).
func Known(code string) bool {
	_, ok := slices.BinarySearch(Countries, code)
	return ok
}

// Countries are the codes a list may hold, sorted (the Settings screen names
// them with the browser's Intl.DisplayNames).
var Countries = []string{
	"AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX", "AZ",
	"BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ", "BR", "BS", "BT", "BV", "BW", "BY", "BZ",
	"CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN", "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ",
	"DE", "DJ", "DK", "DM", "DO", "DZ",
	"EC", "EE", "EG", "EH", "ER", "ES", "ET",
	"FI", "FJ", "FK", "FM", "FO", "FR",
	"GA", "GB", "GD", "GE", "GF", "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS", "GT", "GU", "GW", "GY",
	"HK", "HM", "HN", "HR", "HT", "HU",
	"ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR", "IS", "IT",
	"JE", "JM", "JO", "JP",
	"KE", "KG", "KH", "KI", "KM", "KN", "KP", "KR", "KW", "KY", "KZ",
	"LA", "LB", "LC", "LI", "LK", "LR", "LS", "LT", "LU", "LV", "LY",
	"MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK", "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ",
	"NA", "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR", "NU", "NZ",
	"OM",
	"PA", "PE", "PF", "PG", "PH", "PK", "PL", "PM", "PN", "PR", "PS", "PT", "PW", "PY",
	"QA",
	"RE", "RO", "RS", "RU", "RW",
	"SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS", "ST", "SV", "SX", "SY", "SZ",
	"TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO", "TR", "TT", "TV", "TW", "TZ",
	"UA", "UG", "UM", "US", "UY", "UZ",
	"VA", "VC", "VE", "VG", "VI", "VN", "VU",
	"WF", "WS",
	"XK",
	"YE", "YT",
	"ZA", "ZM", "ZW",
}
