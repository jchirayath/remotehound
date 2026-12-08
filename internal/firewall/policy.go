package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
)

// Rule modes of the country rule and the kernel rate limits (ADR-0014). They
// are separate from the helper's own allowlist mode: an operator can block
// countries while the allowlist is still in monitor mode.
const (
	RuleOff     = "off"
	RuleMonitor = "monitor" // count (and, for countries, remember the source); drop nothing
	RuleEnforce = "enforce" // drop
)

// Bounds of the pushed limits (the helper checks them too).
const (
	MinNewPerMinute   = 10
	MaxNewPerMinute   = 100000
	MinConnsPerSource = 1
	MaxConnsPerSource = 10000
	MinKnockPerSecond = 1
	MaxKnockPerSecond = 10000
	// KnockTotalPerSecond caps every knock datagram together (ADR-0014).
	KnockTotalPerSecond = 5000
)

// Policy is what RemoteHound pushes besides the address sets: which profiles
// the country sets and the per-source limits apply to, and how. Changing it
// rebuilds the table (rules change); the allowlist, knocks, bans and country
// sets are carried across in the same transaction.
type Policy struct {
	Generation int64 `json:"generation"`
	// GeoMode applies the country sets to Profiles.
	GeoMode string `json:"geo_mode"`
	// KnockGeoMode applies them to the knock port range (ADR-0014 "knock
	// bypass" off); off while bypass is on.
	KnockGeoMode string `json:"knock_geo_mode"`
	// RateMode applies the per-source limits to Profiles and to the knock range.
	RateMode       string   `json:"rate_mode"`
	Profiles       []string `json:"profiles"`
	NewPerMinute   int      `json:"new_per_minute"`
	ConnsPerSource int      `json:"conns_per_source"`
	KnockPerSecond int      `json:"knock_per_second"`
}

// Hash identifies the policy's content (not its generation). The helper
// reports the hash it applied; RemoteHound pushes only on a mismatch.
func (p Policy) Hash() string {
	c := p
	c.Generation = 0
	c.Profiles = append([]string{}, p.Profiles...)
	sort.Strings(c.Profiles)
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// applies reports whether profile is one the policy covers.
func (p *Policy) applies(profile string) bool {
	return p != nil && slices.Contains(p.Profiles, profile)
}

func validRuleMode(m string) bool { return m == RuleOff || m == RuleMonitor || m == RuleEnforce }

// check validates p against the helper's profiles.
func (t TableSpec) checkPolicy(p Policy) error {
	for name, m := range map[string]string{"geo_mode": p.GeoMode, "knock_geo_mode": p.KnockGeoMode, "rate_mode": p.RateMode} {
		if !validRuleMode(m) {
			return fmt.Errorf("%s %q: want off, monitor or enforce", name, m)
		}
	}
	known := map[string]bool{}
	for _, pr := range t.Profiles {
		known[pr.Name] = true
	}
	seen := map[string]bool{}
	for _, name := range p.Profiles {
		if !known[name] {
			return fmt.Errorf("unknown profile %q", name)
		}
		if seen[name] {
			return fmt.Errorf("profile %q listed twice", name)
		}
		seen[name] = true
	}
	if p.NewPerMinute < MinNewPerMinute || p.NewPerMinute > MaxNewPerMinute {
		return fmt.Errorf("new_per_minute %d: want %d–%d", p.NewPerMinute, MinNewPerMinute, MaxNewPerMinute)
	}
	if p.ConnsPerSource < MinConnsPerSource || p.ConnsPerSource > MaxConnsPerSource {
		return fmt.Errorf("conns_per_source %d: want %d–%d", p.ConnsPerSource, MinConnsPerSource, MaxConnsPerSource)
	}
	if p.KnockPerSecond < MinKnockPerSecond || p.KnockPerSecond > MaxKnockPerSecond {
		return fmt.Errorf("knock_per_second %d: want %d–%d", p.KnockPerSecond, MinKnockPerSecond, MaxKnockPerSecond)
	}
	return nil
}
