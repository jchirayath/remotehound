package firewall

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

// MaxEntries bounds the stored allowlist.
const MaxEntries = 2000

// JobName is the background job that pushes the allowlist.
const JobName = "firewall-sync"

// ErrNotConfigured: RH_FIREWALL_URL is empty.
var ErrNotConfigured = errors.New("the host firewall is not configured (RH_FIREWALL_URL is empty)")

// Service is RemoteHound's side of the firewall: it turns stored entries into
// the helper's desired state, pushes it, and caches the helper's status.
type Service struct {
	Store   store.Store
	Client  *Client // nil when not configured
	Now     func() time.Time
	Secrets Sealer     // opens knock secrets
	Audit   *audit.Log // knock openings and refusals
	// NeverBan: addresses automatic bans never touch besides the break-glass
	// list (RH_TRUSTED_PROXIES: a misattributed failure must not ban the proxy).
	NeverBan []netip.Prefix
	// KnockGeo, when set, gives the country rule's answer for a correct
	// knock's source (ADR-0014): the country when it is listed, and refuse
	// when the rule enforces with knock bypass off (no opening is made).
	KnockGeo func(addr string) (country string, refuse bool)
	// Geo builds the helper's country sets; GeoDisabled is RH_GEO_DISABLE
	// (every country rule off, the helper's sets emptied).
	Geo         GeoSource
	GeoDisabled bool

	knock knockState
	bans  banState

	syncMu  sync.Mutex // one Sync at a time: read-the-store and push are one step
	rulesMu sync.Mutex // one SyncRules at a time (guards geoCache)

	geoCache geoBuild

	mu         sync.Mutex
	status     Status
	statusAt   time.Time
	statusErr  error
	push       ApplyResult
	pushErr    error
	generation int64
	// planStatusAt: when PlanAutoKnock last asked the helper for a status it
	// had not cached (rate limit for enrollments while the helper is down).
	planStatusAt time.Time
	rules        RulesState
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Configured reports whether a helper is configured.
func (s *Service) Configured() bool { return s != nil && s.Client.Configured() }

// Desired builds the helper's desired state from the store. Entries that are
// expired, belong to a deleted or disabled device, or name a profile the
// helper does not have are left out (unknown profiles would make the helper
// refuse the whole state).
func (s *Service) Desired(known map[string]bool) DesiredState {
	now := s.now()
	d := DesiredState{Profiles: map[string]ProfileState{}}
	for name := range known {
		d.Profiles[name] = ProfileState{Static: []string{}, Temp: []TempEntry{}}
	}
	s.Store.View(func(st *model.State) {
		ids := make([]string, 0, len(st.FirewallEntries))
		for id := range st.FirewallEntries {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			e := st.FirewallEntries[id]
			if e.Expired(now) {
				continue
			}
			if e.DeviceID != "" {
				dev, ok := st.Devices[e.DeviceID]
				if !ok || dev.Status != model.DeviceActive {
					continue
				}
			}
			if e.GroupID != "" {
				if _, ok := st.Groups[e.GroupID]; !ok {
					continue
				}
			}
			for _, p := range e.Profiles {
				if ps, ok := d.Profiles[p]; ok {
					ps.Static = append(ps.Static, e.CIDR)
					d.Profiles[p] = ps
				}
			}
		}
		// Knocked openings: temporary, single addresses. Openings of a deleted
		// credential, or of a disabled/deleted device, are not applied.
		oids := make([]string, 0, len(st.KnockOpenings))
		for id := range st.KnockOpenings {
			oids = append(oids, id)
		}
		sort.Strings(oids)
		for _, id := range oids {
			o := st.KnockOpenings[id]
			if !now.Before(o.ExpiresAt) {
				continue
			}
			kc, ok := st.KnockCreds[o.CredID]
			if !ok {
				continue
			}
			if kc.DeviceID != "" {
				if dev, ok := st.Devices[kc.DeviceID]; !ok || dev.Status != model.DeviceActive {
					continue
				}
			}
			for _, p := range o.Profiles {
				if ps, ok := d.Profiles[p]; ok {
					ps.Temp = append(ps.Temp, TempEntry{Addr: o.Addr, ExpiresAt: o.ExpiresAt})
					d.Profiles[p] = ps
				}
			}
		}
		// Bans apply to every protected port — sent only to a helper that
		// reports ban sets (an older helper refuses the field, which would
		// block every push while a ban is active).
		if bans := activeBans(st, now); len(bans) > 0 && s.helperBans() {
			for name, ps := range d.Profiles {
				ps.Bans = bans
				d.Profiles[name] = ps
			}
		}
	})
	return d
}

// helperBans reports whether the helper's last status shows ban support
// (its profiles carry a "banned" list; an older helper omits it).
func (s *Service) helperBans() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.status.Profiles {
		if p.Banned == nil {
			return false
		}
	}
	return len(s.status.Profiles) > 0
}

// Sync refreshes the helper's status (for its profile list) and pushes the
// desired state. Runs as the firewall-sync job and after every change.
func (s *Service) Sync(ctx context.Context) error {
	if !s.Configured() {
		return nil
	}
	// Serialized, and each push carries a generation the helper only accepts
	// if it is newer than the last: a slow sync can never undo a later change.
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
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
	known := map[string]bool{}
	for _, p := range st.Profiles {
		known[p.Name] = true
	}
	gen := s.nextGen()
	d := s.Desired(known)
	d.Generation = gen
	res, err := s.Client.Push(ctx, d)
	s.mu.Lock()
	s.push, s.pushErr = res, err
	if err != nil {
		s.push = ApplyResult{At: s.now(), Generation: gen, Error: err.Error()}
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	// Status again so the screen shows what was just applied.
	if st2, err := s.Client.Status(ctx); err == nil {
		s.mu.Lock()
		s.status, s.statusAt, s.statusErr = st2, s.now(), nil
		s.mu.Unlock()
	}
	return nil
}

// Snapshot is the cached view for the API.
type Snapshot struct {
	Status    Status
	StatusAt  time.Time
	StatusErr error
	Push      ApplyResult
	PushErr   error
}

// Snapshot returns the last known status and push result.
func (s *Service) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Snapshot{Status: s.status, StatusAt: s.statusAt, StatusErr: s.statusErr, Push: s.push, PushErr: s.pushErr}
}

// Profiles returns the helper's profile names from the last status
// (fetching it if none is cached). ok=false: the helper has never answered.
func (s *Service) Profiles(ctx context.Context) (map[string]bool, bool) {
	s.mu.Lock()
	have := !s.statusAt.IsZero() && s.statusErr == nil
	st := s.status
	s.mu.Unlock()
	if !have {
		if !s.Configured() {
			return nil, false
		}
		fresh, err := s.Client.Status(ctx)
		s.mu.Lock()
		s.statusAt, s.statusErr = s.now(), err
		if err == nil {
			s.status = fresh
		}
		s.mu.Unlock()
		if err != nil {
			return nil, false
		}
		st = fresh
	}
	out := map[string]bool{}
	for _, p := range st.Profiles {
		out[p.Name] = true
	}
	return out, true
}
