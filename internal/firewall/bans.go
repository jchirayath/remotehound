package firewall

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/model"
)

// Automatic bans (ADR-0006, "fail2ban-like"). Sources that keep failing get
// a temporary deny on every protected port (the helper's bn_<p> sets, checked
// after the break-glass list and before the allowlist).
//
// Signals, per source address, counted over BanWindow:
//   - SignalTunnelAuth: a tunnel handshake that ended with a refused
//     credential (wrong key, unknown device, refused code) — over TCP, after
//     a full TCP handshake and SSH key exchange: the source is real.
//   - SignalWrongCode: a wrong enrollment code over HTTPS (or the SSH code
//     login) — TCP + TLS, address from the one client-address rule: real.
//   - SignalKnock: the knock verifier throttled the source (20 junk/forged
//     datagrams in 10 min). UDP: the source address can be SPOOFED, so a
//     knock signal alone NEVER bans. It only lowers the TCP threshold to
//     knockTCPEvidence for that address. An attacker spoofing a victim's
//     address can at most make the victim's own third real failure ban them.
//
// Decisions run in the firewall-bans job, which reads the settings; Signal
// itself never touches the store (it may be called from tunnel goroutines).

// BanJobName is the job that turns signals into bans and prunes old ones.
const BanJobName = "firewall-bans"

// Ban limits.
const (
	BanWindow        = 10 * time.Minute
	BanMemory        = 7 * 24 * time.Hour // a ban within this is a repeat offense
	MaxBans          = 2000
	knockTCPEvidence = 3 // TCP-verified failures that ban a knock-flagged source
	maxBanSources    = 8192
)

// SignalKind is what a source did.
type SignalKind int

// Signals.
const (
	SignalTunnelAuth SignalKind = iota
	SignalWrongCode
	SignalKnock
)

// banSource counts TCP-verified failures only. Knock flags (spoofable) live
// in their own bounded map, so a flood of forged knock sources can never
// evict or reset a source with real failures.
type banSource struct {
	since         time.Time // window start
	tunnel, codes int
	users         map[string]bool // tunnel usernames already counted this window
}

// maxUsersPerSource bounds banSource.users; beyond it every failure counts.
const maxUsersPerSource = 64

// SignalTunnelFailure records a refused tunnel login from ip. retryKey is
// set by the tunnel only for a handshake with exactly one refused attempt
// for an existing device ID (a watchdog with a stale key retrying forever):
// that key counts once per window, so a fleet cannot get its own NAT banned.
// Every other failure (retryKey "": unknown device IDs, codes, several
// attempts or usernames in one handshake) always counts — the key is never
// chosen freely by the client.
func (s *Service) SignalTunnelFailure(ip, retryKey string) {
	if retryKey == "" {
		s.Signal(SignalTunnelAuth, ip)
		return
	}
	user := retryKey
	if s == nil {
		return
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	a = a.Unmap().WithZone("")
	if !BannableAddr(a) {
		return
	}
	now := s.now()
	s.bans.mu.Lock() // check, count and remember under one lock
	defer s.bans.mu.Unlock()
	if b := s.bans.src[a]; b != nil && now.Sub(b.since) < BanWindow && b.users[user] {
		return
	}
	b := s.countLocked(a, SignalTunnelAuth, now)
	if b.users == nil {
		b.users = map[string]bool{}
	}
	if len(b.users) < maxUsersPerSource {
		b.users[user] = true
	}
}

type banState struct {
	mu    sync.Mutex
	src   map[netip.Addr]*banSource // TCP-verified failures
	knock map[netip.Addr]time.Time  // last knock flag per source (spoofable)
	// ignoreKnocks mirrors Settings (updated by the firewall-bans job):
	// knock signals are then dropped at once.
	ignoreKnocks atomic.Bool
}

// Signal records one failure from ip. Safe for concurrent use; cheap; never
// blocks on the store.
func (s *Service) Signal(kind SignalKind, ip string) {
	if s == nil {
		return
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	a = a.Unmap().WithZone("")
	if !BannableAddr(a) {
		return
	}
	if kind == SignalKnock && s.bans.ignoreKnocks.Load() {
		return
	}
	now := s.now()
	s.bans.mu.Lock()
	defer s.bans.mu.Unlock()
	if kind == SignalKnock {
		if s.bans.knock == nil {
			s.bans.knock = map[netip.Addr]time.Time{}
		}
		if _, ok := s.bans.knock[a]; !ok && len(s.bans.knock) >= maxBanSources {
			for k, t := range s.bans.knock { // drop expired flags
				if now.Sub(t) >= BanWindow {
					delete(s.bans.knock, k)
				}
			}
			if len(s.bans.knock) >= maxBanSources {
				return // full of live flags: refuse (fail closed for a spoofable signal)
			}
		}
		s.bans.knock[a] = now
		return
	}
	s.countLocked(a, kind, now)
}

// countLocked counts one TCP-verified failure for a (s.bans.mu held).
func (s *Service) countLocked(a netip.Addr, kind SignalKind, now time.Time) *banSource {
	if s.bans.src == nil {
		s.bans.src = map[netip.Addr]*banSource{}
	}
	b := s.bans.src[a]
	if b == nil || now.Sub(b.since) >= BanWindow {
		if b == nil && len(s.bans.src) >= maxBanSources {
			s.evictSourceLocked(now)
		}
		b = &banSource{since: now}
		s.bans.src[a] = b
	}
	switch kind {
	case SignalTunnelAuth:
		b.tunnel++
	case SignalWrongCode:
		b.codes++
	}
	return b
}

// evictSourceLocked makes room in the TCP table: a source whose window has
// passed if there is one, else the one with the fewest failures (only real,
// TCP-verified sources are in this table, so evicting needs that many real
// addresses).
func (s *Service) evictSourceLocked(now time.Time) {
	var victim netip.Addr
	best := -1
	for k, v := range s.bans.src {
		if now.Sub(v.since) >= BanWindow {
			delete(s.bans.src, k)
			return
		}
		if n := v.tunnel + v.codes; best < 0 || n < best {
			victim, best = k, n
		}
	}
	delete(s.bans.src, victim)
}

// BanPolicy is the part of Settings the decision needs.
type BanPolicy struct {
	TunnelFailures, WrongCodes int
	Minutes, RepeatMinutes     int
	Allowlisted, IgnoreKnocks  bool
}

func policyOf(st model.Settings) BanPolicy {
	p := BanPolicy{TunnelFailures: st.FirewallBanTunnelFailures, WrongCodes: st.FirewallBanWrongCodes, Minutes: st.FirewallBanMinutes,
		RepeatMinutes: st.FirewallBanRepeatMinutes, Allowlisted: st.FirewallBanAllowlisted, IgnoreKnocks: st.FirewallBanIgnoreKnocks}
	if p.TunnelFailures < 1 {
		p.TunnelFailures = 10
	}
	if p.WrongCodes < 1 {
		p.WrongCodes = 10
	}
	if p.Minutes < 1 {
		p.Minutes = 60
	}
	if p.RepeatMinutes < p.Minutes {
		p.RepeatMinutes = p.Minutes
	}
	if max := int(MaxBanTTL / time.Minute); p.RepeatMinutes > max {
		p.RepeatMinutes = max
	}
	return p
}

type banCandidate struct {
	addr   netip.Addr
	reason string
	counts string
}

// candidates takes the sources that crossed a threshold (their counters are
// reset) and drops sources whose window has passed.
func (s *Service) candidates(p BanPolicy, now time.Time) []banCandidate {
	s.bans.ignoreKnocks.Store(p.IgnoreKnocks)
	s.bans.mu.Lock()
	defer s.bans.mu.Unlock()
	for a, t := range s.bans.knock {
		if now.Sub(t) >= BanWindow || p.IgnoreKnocks {
			delete(s.bans.knock, a)
		}
	}
	var out []banCandidate
	for a, b := range s.bans.src {
		if now.Sub(b.since) >= BanWindow {
			delete(s.bans.src, a)
			continue
		}
		_, knocked := s.bans.knock[a]
		var c *banCandidate
		switch {
		case b.tunnel >= p.TunnelFailures:
			c = &banCandidate{a, model.BanTunnelAuth, fmt.Sprintf("%d failed tunnel logins in %d min", b.tunnel, int(BanWindow/time.Minute))}
		case b.codes >= p.WrongCodes:
			c = &banCandidate{a, model.BanWrongCodes, fmt.Sprintf("%d wrong enrollment codes in %d min", b.codes, int(BanWindow/time.Minute))}
		case knocked && b.tunnel+b.codes >= knockTCPEvidence:
			c = &banCandidate{a, model.BanKnockTCP, fmt.Sprintf("knock spray (throttled) plus %d failed tunnel logins / wrong codes in %d min", b.tunnel+b.codes, int(BanWindow/time.Minute))}
		}
		if c != nil {
			out = append(out, *c)
			delete(s.bans.src, a)
			delete(s.bans.knock, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].addr.Less(out[j].addr) })
	return out
}

// exempt reports why a may not be banned ("" = it may).
func (s *Service) exempt(a netip.Addr, p BanPolicy, st *model.State, alwaysAllow []netip.Prefix, now time.Time) string {
	for _, pf := range alwaysAllow {
		if pf.Contains(a) {
			return "always allowed (break-glass)"
		}
	}
	for _, pf := range s.NeverBan {
		if pf.Contains(a) {
			return "a trusted proxy"
		}
	}
	if p.Allowlisted {
		return ""
	}
	return Opened(a, st, now)
}

// Opened reports why the firewall lets a in whatever else applies ("" =
// nothing does): a live allowlist entry (of an active device, when it has
// one) or a knock opening. Bans (unless Settings say otherwise) and country
// rules (ADR-0014) skip such addresses.
func Opened(a netip.Addr, st *model.State, now time.Time) string {
	a = a.Unmap()
	for _, e := range st.FirewallEntries {
		if e.Expired(now) {
			continue
		}
		if e.DeviceID != "" {
			if d, ok := st.Devices[e.DeviceID]; !ok || d.Status != model.DeviceActive {
				continue
			}
		}
		if pf, err := netip.ParsePrefix(e.CIDR); err == nil && pf.Contains(a) {
			return "on the allowlist"
		}
	}
	for _, o := range st.KnockOpenings {
		kc, ok := st.KnockCreds[o.CredID]
		if !ok || !now.Before(o.ExpiresAt) || o.Addr != a.String() {
			continue
		}
		if kc.DeviceID != "" { // a device's credential counts only while the device is active, like its entries
			if d, ok := st.Devices[kc.DeviceID]; !ok || d.Status != model.DeviceActive {
				continue
			}
		}
		return "opened by a knock"
	}
	return ""
}

// ProcessBans turns signals into bans (when Settings turn automatic bans on)
// and forgets old ban records. Runs every 5 s as the firewall-bans job.
func (s *Service) ProcessBans(ctx context.Context) error {
	if !s.Configured() {
		return nil
	}
	now := s.now().UTC()
	var st model.Settings
	stale := false
	s.Store.View(func(x *model.State) {
		st = x.Settings
		for _, b := range x.FirewallBans {
			if now.Sub(b.ExpiresAt) > BanMemory {
				stale = true
			}
		}
	})
	if stale {
		_ = s.Store.Update(func(x *model.State) error {
			for k, b := range x.FirewallBans {
				if now.Sub(b.ExpiresAt) > BanMemory {
					delete(x.FirewallBans, k)
				}
			}
			return nil
		})
	}
	p := policyOf(st)
	cands := s.candidates(p, now)
	if !st.FirewallAutoBan || len(cands) == 0 {
		return nil
	}
	var always []netip.Prefix
	for _, a := range s.Snapshot().Status.AlwaysAllow {
		if pf, err := netip.ParsePrefix(a); err == nil {
			always = append(always, pf)
		}
	}
	var made []model.FirewallBan
	var skipped []string
	err := s.Store.Update(func(x *model.State) error {
		// One record per address (only this loop creates them): looked up
		// by address instead of scanning every ban per candidate.
		byAddr := make(map[string]*model.FirewallBan, len(x.FirewallBans))
		for _, b := range x.FirewallBans {
			byAddr[b.Addr] = b
		}
		for _, c := range cands {
			if why := s.exempt(c.addr, p, x, always, now); why != "" {
				skipped = append(skipped, c.addr.String()+": "+why)
				continue
			}
			rec := byAddr[c.addr.String()]
			if rec != nil && rec.Active(now) {
				continue // already banned
			}
			mins := p.Minutes
			if rec == nil {
				if len(x.FirewallBans) >= MaxBans {
					if gone := evictSoonestBan(x); gone != nil && byAddr[gone.Addr] == gone {
						delete(byAddr, gone.Addr)
					}
				}
				rec = &model.FirewallBan{ID: ids.New("ban"), Addr: c.addr.String()}
				x.FirewallBans[rec.ID] = rec
				byAddr[rec.Addr] = rec
			} else {
				mins = p.RepeatMinutes // a repeat offender (banned within BanMemory)
			}
			rec.Reason, rec.Counts, rec.CreatedAt = c.reason, c.counts, now
			rec.Offenses++
			rec.ExpiresAt = now.Add(time.Duration(mins) * time.Minute)
			made = append(made, *rec)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, sk := range skipped {
		logx.L().InfoContext(ctx, "Source not banned", logx.Event("firewall.ban"), slog.String("app.reason", sk))
	}
	for _, b := range made {
		if s.Audit != nil {
			s.Audit.Record(context.WithoutCancel(ctx), "firewall.ban", audit.Success, "firewall_ban:"+b.ID,
				map[string]any{"addr": b.Addr, "reason": b.Reason, "counts": b.Counts, "offences": b.Offenses,
					"expires_at": b.ExpiresAt, "minutes": int(b.ExpiresAt.Sub(b.CreatedAt) / time.Minute), "by": AutoAllowBy})
		}
		logx.L().WarnContext(ctx, "Source banned", logx.Event("firewall.ban"), slog.String("client.address", b.Addr),
			slog.String("app.reason", b.Reason), slog.Int("app.offences", b.Offenses), slog.Time("app.expires_at", b.ExpiresAt))
	}
	if len(made) > 0 {
		return s.Sync(ctx)
	}
	return nil
}

// evictSoonestBan drops the record that expires first (bounded table) and
// returns it (nil when there is none).
func evictSoonestBan(x *model.State) *model.FirewallBan {
	var first *model.FirewallBan
	for _, b := range x.FirewallBans {
		if first == nil || b.ExpiresAt.Before(first.ExpiresAt) {
			first = b
		}
	}
	if first != nil {
		delete(x.FirewallBans, first.ID)
	}
	return first
}

// activeBans lists bans in force at now (for the desired state).
func activeBans(st *model.State, now time.Time) []TempEntry {
	ids := make([]string, 0, len(st.FirewallBans))
	for id := range st.FirewallBans {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []TempEntry
	for _, id := range ids {
		b := st.FirewallBans[id]
		if !b.Active(now) {
			continue
		}
		if a, err := netip.ParseAddr(b.Addr); err != nil || !BannableAddr(a) {
			continue
		}
		// An hour under the helper's limit, so a helper clock running behind
		// cannot make it refuse the whole state.
		exp := b.ExpiresAt
		if max := now.Add(MaxBanTTL - time.Hour); exp.After(max) {
			exp = max
		}
		out = append(out, TempEntry{Addr: b.Addr, ExpiresAt: exp})
	}
	return out
}
