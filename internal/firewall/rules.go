package firewall

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/model"
)

// RulesJobName is the background job that pushes the country sets and the
// policy (ADR-0014) to the helper. Separate from the allowlist sync, which
// runs after every console change and must stay quick.
const RulesJobName = "firewall-rules"

// GeoSource is the location data the country sets are built from.
type GeoSource interface {
	Ready() bool
	Generation() uint64
	Networks(codes []string) ([]netip.Prefix, error)
}

// Settings defaults and bounds of the kernel limits (ADR-0014).
const (
	DefaultNewPerMinute   = 120
	DefaultConnsPerSource = 64
	DefaultKnockPerSecond = 10
)

// PolicyFrom turns Settings into the helper's policy. Profiles: the ones
// Settings name that the helper has, or, when Settings name none, the
// profile holding only the tunnel port. geoDisabled is RH_GEO_DISABLE.
func PolicyFrom(set model.Settings, st Status, geoDisabled bool) Policy {
	p := Policy{GeoMode: RuleOff, KnockGeoMode: RuleOff, RateMode: RuleOff, Profiles: []string{},
		NewPerMinute:   bound(set.RateLimitTunnelNewPerMinute, DefaultNewPerMinute, MinNewPerMinute, MaxNewPerMinute),
		ConnsPerSource: bound(set.RateLimitTunnelConnsPerSource, DefaultConnsPerSource, MinConnsPerSource, MaxConnsPerSource),
		KnockPerSecond: bound(set.RateLimitKnockPerSecond, DefaultKnockPerSecond, MinKnockPerSecond, MaxKnockPerSecond)}
	if len(set.GeoProfiles) == 0 {
		p.Profiles = append(p.Profiles, TunnelProfiles(st, set.SSHPublicPort)...)
	} else {
		for _, sp := range st.Profiles {
			if slices.Contains(set.GeoProfiles, sp.Name) {
				p.Profiles = append(p.Profiles, sp.Name)
			}
		}
	}
	slices.Sort(p.Profiles)
	if mode := set.GeoMode; !geoDisabled && len(set.GeoCountries) > 0 && validRuleMode(mode) {
		p.GeoMode = mode
		if !set.GeoKnockBypass {
			p.KnockGeoMode = mode
		}
	}
	// RH_GEO_DISABLE is the host's kill switch for every ADR-0014 rule,
	// the kernel limits included.
	if !geoDisabled && validRuleMode(set.RateLimitMode) {
		p.RateMode = set.RateLimitMode
	}
	return p
}

func bound(v, def, lo, hi int) int {
	if v == 0 {
		return def
	}
	return max(lo, min(hi, v))
}

// RulesState is what the last rules sync did, for the API.
type RulesState struct {
	At time.Time `json:"at"`
	// Supported: the helper takes a policy and country sets (an older helper
	// does not; nothing is sent to it).
	Supported  bool   `json:"supported"`
	PolicyHash string `json:"policy_hash,omitempty"` // what RemoteHound wants
	GeoHash    string `json:"geo_hash,omitempty"`    // "" while there is nothing to push (no data)
	GeoV4      int    `json:"geo_v4"`
	GeoV6      int    `json:"geo_v6"`
	// GeoError: the country sets could not be built (too large, unreadable
	// data); PushError: the helper refused or failed a push.
	GeoError  string `json:"geo_error,omitempty"`
	PushError string `json:"push_error,omitempty"`
}

// geoBuild is a cached country-set build: rebuilt only when the location
// file or the country list changes.
type geoBuild struct {
	key    string
	v4, v6 []string
	hash   string
	err    error
}

// SyncRules pushes the country sets, then the policy, when the helper's
// hashes differ from what Settings want. Sets go first, so a switch to
// enforce never meets half-filled sets. Missing location data leaves the
// helper's sets as they are (fail open on the RemoteHound side, keep the last
// good sets on the helper's).
func (s *Service) SyncRules(ctx context.Context) error {
	if !s.Configured() {
		return nil
	}
	s.rulesMu.Lock()
	defer s.rulesMu.Unlock()
	st, err := s.Client.Status(ctx)
	s.mu.Lock()
	s.statusAt, s.statusErr = s.now(), err
	if err == nil {
		s.status = st
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	rs := RulesState{At: s.now(), Supported: st.Policy != nil && st.Geo != nil}
	if !rs.Supported {
		s.setRules(rs)
		return nil
	}
	var set model.Settings
	s.Store.View(func(x *model.State) { set = x.Settings })
	pol := PolicyFrom(set, st, s.GeoDisabled)
	rs.PolicyHash = pol.Hash()

	var errs []string
	pushed := false
	if b, ok := s.wantedGeo(set); b.err != nil {
		rs.GeoError = b.err.Error()
	} else if ok {
		rs.GeoHash, rs.GeoV4, rs.GeoV6 = b.hash, len(b.v4), len(b.v6)
		if b.hash != st.Geo.Hash {
			pushed = true
			start := time.Now()
			if _, err := s.Client.PushGeo(ctx, GeoSet{Generation: s.nextGen(), V4: b.v4, V6: b.v6}); err != nil {
				errs = append(errs, "country sets: "+err.Error())
				logx.L().Error("Country sets not pushed to the firewall", logx.Event("geo.apply"), logx.Err(err))
			} else {
				logx.L().Info("Country sets pushed to the firewall", logx.Event("geo.apply"), slog.Int("app.v4", len(b.v4)),
					slog.Int("app.v6", len(b.v6)), slog.String("app.hash", b.hash), slog.Int64("app.duration_ms", time.Since(start).Milliseconds()))
			}
		}
	}
	if rs.PolicyHash != st.Policy.Hash {
		pushed = true
		pol.Generation = s.nextGen()
		if _, err := s.Client.PushPolicy(ctx, pol); err != nil {
			errs = append(errs, "policy: "+err.Error())
			logx.L().Error("Firewall policy not pushed", logx.Event("geo.apply"), logx.Err(err))
		} else {
			logx.L().Info("Firewall policy pushed", logx.Event("geo.apply"), slog.String("app.geo_mode", pol.GeoMode),
				slog.String("app.knock_geo_mode", pol.KnockGeoMode), slog.String("app.rate_mode", pol.RateMode), slog.Any("app.profiles", pol.Profiles))
		}
	}
	if len(errs) > 0 {
		rs.PushError = strings.Join(errs, "; ")
	}
	if pushed { // status again, so the screen shows what was just applied
		if st2, err := s.Client.Status(ctx); err == nil {
			s.mu.Lock()
			s.status, s.statusAt, s.statusErr = st2, s.now(), nil
			s.mu.Unlock()
		}
	}
	s.setRules(rs)
	if len(errs) > 0 {
		return fmt.Errorf("firewall rules: %s", rs.PushError)
	}
	if rs.GeoError != "" {
		return fmt.Errorf("country sets: %s", rs.GeoError)
	}
	return nil
}

// wantedGeo is the country sets Settings ask for. ok is false when there is
// nothing to push: the rule needs data that is not loaded yet.
func (s *Service) wantedGeo(set model.Settings) (geoBuild, bool) {
	if s.GeoDisabled || set.GeoMode == model.GeoOff || set.GeoMode == "" || len(set.GeoCountries) == 0 {
		v4, v6 := []string{}, []string{}
		return geoBuild{v4: v4, v6: v6, hash: GeoHash(v4, v6)}, true
	}
	if s.Geo == nil || !s.Geo.Ready() {
		return geoBuild{}, false
	}
	key := strconv.FormatUint(s.Geo.Generation(), 10) + ":" + strings.Join(set.GeoCountries, ",")
	if s.geoCache.key == key {
		return s.geoCache, s.geoCache.err == nil
	}
	b := geoBuild{key: key}
	ps, err := s.Geo.Networks(set.GeoCountries)
	if err != nil {
		b.err = err
		return b, false // not cached: a file swapped in mid-read is retried
	}
	b.v4, b.v6 = GeoRanges(ps)
	if len(b.v4) > MaxGeoElements || len(b.v6) > MaxGeoElements {
		b.err = fmt.Errorf("these countries need %d IPv4 and %d IPv6 ranges; the firewall takes at most %d of each: list fewer countries",
			len(b.v4), len(b.v6), MaxGeoElements)
		b.v4, b.v6 = nil, nil
	} else if n := geoBodySize(b.v4, b.v6); n > geoBodyMax {
		b.err = fmt.Errorf("these countries' ranges come to %d MiB; the firewall takes at most %d MiB: list fewer countries", n>>20, geoBodyMax>>20)
		b.v4, b.v6 = nil, nil
	} else {
		b.hash = GeoHash(b.v4, b.v6)
	}
	s.geoCache = b
	return b, b.err == nil
}

// geoBodySize is the size of the JSON push of v4 and v6 (an upper bound:
// each element quoted, with a comma), checked against the helper's limit so
// a too-large list is a clear error here rather than a 413 there.
func geoBodySize(v4, v6 []string) int {
	n := 256
	for _, e := range v4 {
		n += len(e) + 3
	}
	for _, e := range v6 {
		n += len(e) + 3
	}
	return n
}

// nextGen is a push generation: wall-clock nanoseconds, strictly increasing
// in this process, so a restart never goes below what the helper applied.
func (s *Service) nextGen() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	gen := s.now().UnixNano()
	if gen <= s.generation {
		gen = s.generation + 1
	}
	s.generation = gen
	return gen
}

func (s *Service) setRules(rs RulesState) {
	s.mu.Lock()
	s.rules = rs
	s.mu.Unlock()
}

// Rules returns what the last rules sync did.
func (s *Service) Rules() RulesState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rules
}
