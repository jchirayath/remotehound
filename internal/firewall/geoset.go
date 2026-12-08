package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// MaxGeoElements bounds each country set (per family). RemoteHound refuses
// to push more; the helper refuses to accept more (ADR-0014).
const MaxGeoElements = 250000

// geoChunk: elements per "add element" line (one transaction either way).
const geoChunk = 5000

// GeoSet is PUT /v1/geo: the networks of every blocked country, as sorted,
// non-overlapping ranges ("a" or "a-b"). RemoteHound builds it from the
// location database; the helper never parses a downloaded file (TB-7).
type GeoSet struct {
	Generation int64    `json:"generation"`
	V4         []string `json:"v4"`
	V6         []string `json:"v6"`
}

// geoRange is one validated element.
type geoRange struct{ lo, hi netip.Addr }

func (r geoRange) String() string {
	if r.lo == r.hi {
		return r.lo.String()
	}
	return r.lo.String() + "-" + r.hi.String()
}

// GeoRanges turns country networks into the fewest ranges: prefixes inside
// others dropped, touching ones merged. Linear after the sort, so a few
// hundred thousand networks take milliseconds.
// IPv4-mapped IPv6 prefixes are left out: the helper refuses them (an IPv4
// source never arrives as one), and one would sink the whole push.
func GeoRanges(ps []netip.Prefix) (v4, v6 []string) {
	kept := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		if !p.Addr().Is4In6() {
			kept = append(kept, p)
		}
	}
	a4, a6 := Aggregate(kept)
	return mergeRanges(a4), mergeRanges(a6)
}

func mergeRanges(ps []netip.Prefix) []string {
	rs := make([]geoRange, len(ps))
	for i, p := range ps {
		rs[i] = geoRange{p.Masked().Addr(), lastAddr(p)}
	}
	return joinRanges(rs)
}

// joinRanges sorts ranges of one family and merges those that overlap or
// touch, rendering "a" / "a-b".
func joinRanges(rs []geoRange) []string {
	slices.SortFunc(rs, func(a, b geoRange) int { return a.lo.Compare(b.lo) })
	out := []string{}
	var cur geoRange
	for _, r := range rs {
		lo, hi := r.lo, r.hi
		if cur.lo.IsValid() && (cur.hi.Next() == lo || !cur.hi.Less(lo)) {
			if cur.hi.Less(hi) {
				cur.hi = hi
			}
			continue
		}
		if cur.lo.IsValid() {
			out = append(out, cur.String())
		}
		cur = geoRange{lo, hi}
	}
	if cur.lo.IsValid() {
		out = append(out, cur.String())
	}
	return out
}

// lastAddr is the highest address in p.
func lastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	if p.Addr().Is4() {
		a := p.Addr().As4()
		for i := p.Bits(); i < 32; i++ {
			a[i/8] |= 1 << (7 - uint(i%8))
		}
		return netip.AddrFrom4(a)
	}
	a := p.Addr().As16()
	for i := p.Bits(); i < 128; i++ {
		a[i/8] |= 1 << (7 - uint(i%8))
	}
	return netip.AddrFrom16(a)
}

// GeoHash identifies a country set's content. Both sides compute it over the
// canonical element strings, so RemoteHound knows when the helper already
// holds what it would push.
func GeoHash(v4, v6 []string) string {
	h := sha256.New()
	h.Write([]byte(strings.Join(v4, "\n")))
	h.Write([]byte("\n--\n"))
	h.Write([]byte(strings.Join(v6, "\n")))
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// compiledGeo is a validated GeoSet.
type compiledGeo struct {
	v4, v6 []geoRange
	hash   string
}

// compileGeo validates g: addresses only (a single address or lo-hi of one
// family), sorted and not overlapping, at most MaxGeoElements per family.
// Elements are re-rendered from the parsed addresses: no pushed text reaches
// an nft script.
func compileGeo(g GeoSet) (*compiledGeo, error) {
	v4, err := parseGeoElems(g.V4, false)
	if err != nil {
		return nil, fmt.Errorf("v4: %w", err)
	}
	v6, err := parseGeoElems(g.V6, true)
	if err != nil {
		return nil, fmt.Errorf("v6: %w", err)
	}
	c := &compiledGeo{v4: v4, v6: v6}
	c.hash = GeoHash(c.strings())
	return c, nil
}

func (c *compiledGeo) strings() (v4, v6 []string) {
	v4, v6 = make([]string, len(c.v4)), make([]string, len(c.v6))
	for i, r := range c.v4 {
		v4[i] = r.String()
	}
	for i, r := range c.v6 {
		v6[i] = r.String()
	}
	return v4, v6
}

func parseGeoElems(in []string, v6 bool) ([]geoRange, error) {
	if len(in) > MaxGeoElements {
		return nil, fmt.Errorf("%d elements, more than %d", len(in), MaxGeoElements)
	}
	out := make([]geoRange, 0, len(in))
	for i, s := range in {
		var r geoRange
		var err error
		if lo, hi, ok := strings.Cut(s, "-"); ok {
			r.lo, err = netip.ParseAddr(lo)
			if err == nil {
				r.hi, err = netip.ParseAddr(hi)
			}
		} else {
			r.lo, err = netip.ParseAddr(s)
			r.hi = r.lo
		}
		if err != nil || r.lo.Zone() != "" || r.hi.Zone() != "" || r.lo.Is4In6() || r.hi.Is4In6() ||
			r.lo.Is6() != v6 || r.hi.Is6() != v6 || r.hi.Less(r.lo) {
			return nil, fmt.Errorf("element %d %q is not an address or a range of one family", i, s)
		}
		if len(out) > 0 && !out[len(out)-1].hi.Less(r.lo) {
			return nil, errors.New("elements are not sorted or overlap (element " + fmt.Sprint(i) + ")")
		}
		out = append(out, r)
	}
	return out, nil
}

// script fills both country sets in one transaction (flush + add: never an
// empty moment for traffic, since the batch is atomic).
func (c *compiledGeo) script() string {
	var b strings.Builder
	for _, fam := range []struct {
		name string
		rs   []geoRange
	}{{"geo_v4", c.v4}, {"geo_v6", c.v6}} {
		fmt.Fprintf(&b, "flush set %s %s\n", tableRef, fam.name)
		b.WriteString(geoAddLines(fam.name, fam.rs))
	}
	return b.String()
}

// geoAddLines renders the add-element lines for one country set.
func geoAddLines(set string, rs []geoRange) string {
	var b strings.Builder
	for i := 0; i < len(rs); i += geoChunk {
		end := min(i+geoChunk, len(rs))
		fmt.Fprintf(&b, "add element %s %s { ", tableRef, set)
		for j := i; j < end; j++ {
			if j > i {
				b.WriteString(", ")
			}
			b.WriteString(rs[j].String())
		}
		b.WriteString(" }\n")
	}
	return b.String()
}
