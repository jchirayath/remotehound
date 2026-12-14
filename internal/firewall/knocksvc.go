package firewall

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/model"
)

// KnockJobName is the background job that fetches and verifies knocks.
const KnockJobName = "firewall-knocks"

// Sealer seals and opens knock secrets (core/secrets' Set).
type Sealer interface {
	Seal(plain, aad string) (string, error)
	Open(sealed, aad string) (string, error)
}

// KnockAAD binds a sealed secret to its credential.
func KnockAAD(id string) string { return "knock/" + id }

// Knock limits.
const (
	DefaultOpenSeconds = 8 * 3600
	MaxOpenSeconds     = int(MaxKnockTTL / time.Second)
	MinOpenSeconds     = 300
	MaxKnockCreds      = 2000
)

type knockState struct {
	mu       sync.Mutex
	verifier *Verifier
	after    int64
	seeded   bool                    // the cursor was set from the helper (backlog skipped)
	secrets  map[string]cachedSecret // credID → opened secret, keyed by version
	refused  map[string]time.Time    // credID → last refusal audit (at most one a minute)
}

type cachedSecret struct {
	version int
	secret  string
}

// knockConfig returns the helper's knock range from the last status.
func (s *Service) knockConfig() (base, rng int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status.KnockBase, s.status.KnockRange
}

// PollKnocks fetches new datagrams from the helper, verifies them and opens
// the addresses of complete, fresh sequences. Runs every 2 s as a job.
func (s *Service) PollKnocks(ctx context.Context) error {
	if !s.Configured() {
		return nil
	}
	base, rng := s.knockConfig()
	if rng == 0 {
		if _, ok := s.Profiles(ctx); !ok { // no status yet: fetch it once
			return nil
		}
		if base, rng = s.knockConfig(); rng == 0 {
			return nil // knocking is off on the helper
		}
	}
	s.knock.mu.Lock()
	if s.knock.verifier == nil || s.knock.verifier.Base != base || s.knock.verifier.Range != rng {
		s.knock.verifier = &Verifier{Base: base, Range: rng}
		s.knock.secrets = map[string]cachedSecret{}
		s.knock.refused = map[string]time.Time{}
		s.knock.seeded = false
	}
	v, after, seeded := s.knock.verifier, s.knock.after, s.knock.seeded
	s.knock.mu.Unlock()

	page, err := s.Client.Knocks(ctx, after)
	if err != nil {
		return err
	}
	if !seeded {
		// A fresh verifier remembers no used windows: never process the
		// helper's backlog (it could hold a recent, already-used knock).
		// Start from what the helper has now; a device simply knocks again.
		s.knock.mu.Lock()
		s.knock.after, s.knock.seeded = page.Next, true
		s.knock.mu.Unlock()
		return nil
	}
	if page.Next < after { // the helper restarted: its sequence numbers began again
		after = 0
		if page, err = s.Client.Knocks(ctx, 0); err != nil {
			return err
		}
	}
	s.knock.mu.Lock()
	s.knock.after = page.Next
	s.knock.mu.Unlock()
	if len(page.Datagrams) == 0 {
		return s.pruneOpenings(ctx)
	}
	now := s.now()
	results := v.Feed(page.Datagrams, s.lookupKnock, now)
	for _, src := range v.TakeFlagged() {
		s.Signal(SignalKnock, src.String())
	}
	opened := false
	for _, r := range results {
		var country string
		if r.OK && s.KnockGeo != nil {
			var refuse bool
			if country, refuse = s.KnockGeo(r.Src.String()); refuse {
				r.OK, r.Reason = false, "country_blocked"
			}
		}
		if !r.OK {
			// Only known credentials reach here (a replayed sequence, or two
			// right ports and a wrong third). At most one audit record per
			// credential per minute, so forged traffic cannot flood the log.
			if s.Audit != nil && (r.Reason == "replay" || r.Reason == "bad_port" || r.Reason == "country_blocked") {
				s.knock.mu.Lock()
				last, ok := s.knock.refused[r.CredID]
				if !ok || now.Sub(last) >= time.Minute {
					s.knock.refused[r.CredID] = now
					ok = false
				}
				s.knock.mu.Unlock()
				if !ok {
					s.Audit.Record(ctx, "firewall.knock_refused", audit.Denied, "knock:"+r.CredID,
						map[string]any{"addr": r.Src.String(), "reason": r.Reason, "note": "at most one record per credential per minute"})
				}
			}
			continue
		}
		if s.open(ctx, r, now, country) {
			opened = true
		}
	}
	if opened {
		return s.Sync(ctx)
	}
	return nil
}

// lookupKnock returns a credential's secret (opened once, cached by version).
// Credentials of deleted or disabled devices are unknown.
func (s *Service) lookupKnock(id string) (KnockCred, bool) {
	var c model.KnockCredential
	found := false
	s.Store.View(func(st *model.State) {
		kc, ok := st.KnockCreds[id]
		if !ok {
			return
		}
		if kc.DeviceID != "" {
			d, ok := st.Devices[kc.DeviceID]
			if !ok || d.Status != model.DeviceActive {
				return
			}
		}
		c, found = *kc, true
	})
	if !found || s.Secrets == nil {
		return KnockCred{}, false
	}
	s.knock.mu.Lock()
	cached, ok := s.knock.secrets[id]
	s.knock.mu.Unlock()
	if ok && cached.version == c.Version {
		return KnockCred{ID: id, Secret: cached.secret}, true
	}
	secret, err := s.Secrets.Open(c.Sealed, KnockAAD(id))
	if err != nil {
		logx.L().Error("Knock secret could not be opened", logx.Event("firewall.knock"), slog.String("app.credential", id), logx.Err(err))
		return KnockCred{}, false
	}
	s.knock.mu.Lock()
	s.knock.secrets[id] = cachedSecret{version: c.Version, secret: secret}
	s.knock.mu.Unlock()
	return KnockCred{ID: id, Secret: secret}, true
}

// open records (or extends) an opening for a successful knock.
func (s *Service) open(ctx context.Context, r KnockResult, now time.Time, country string) bool {
	var op model.KnockOpening
	var deviceID, label, prevAddr string
	var auto, known bool
	err := s.Store.Update(func(st *model.State) error {
		kc, ok := st.KnockCreds[r.CredID]
		if !ok {
			return errGone
		}
		deviceID, label, prevAddr, auto = kc.DeviceID, kc.Label, kc.LastAddr, kc.Auto
		known = knownAddr(st, r.Src.String())
		noteKnockAddr(kc, r.Src.String())
		secs := kc.OpenSeconds
		if secs < MinOpenSeconds || secs > MaxOpenSeconds {
			secs = DefaultOpenSeconds
		}
		t := now.UTC()
		kc.LastUsedAt, kc.LastAddr = &t, r.Src.String()
		for _, o := range st.KnockOpenings {
			if o.CredID == r.CredID && o.Addr == r.Src.String() {
				o.ExpiresAt = t.Add(time.Duration(secs) * time.Second)
				o.Profiles = append([]string(nil), kc.Profiles...)
				op = *o
				return nil
			}
		}
		op = model.KnockOpening{ID: ids.New("ko"), CredID: r.CredID, Addr: r.Src.String(),
			Profiles: append([]string(nil), kc.Profiles...), OpenedAt: t, ExpiresAt: t.Add(time.Duration(secs) * time.Second)}
		// Bound the table: drop the opening that expires first.
		if len(st.KnockOpenings) >= MaxSetElements {
			var first *model.KnockOpening
			for _, o := range st.KnockOpenings {
				if first == nil || o.ExpiresAt.Before(first.ExpiresAt) {
					first = o
				}
			}
			delete(st.KnockOpenings, first.ID)
		}
		st.KnockOpenings[op.ID] = &op
		return nil
	})
	if err != nil {
		return false
	}
	if s.Audit != nil {
		attrs := map[string]any{"addr": op.Addr, "profiles": op.Profiles, "expires_at": op.ExpiresAt,
			"device_id": deviceID, "label": label, "auto": auto, "previous_addr": prevAddr, "known_addr": known}
		if country != "" { // from a blocked country, let in by knock bypass (ADR-0014)
			attrs["country"], attrs["geo_blocked"] = country, true
		}
		s.Audit.Record(ctx, "firewall.knock_open", audit.Success, "knock:"+r.CredID, attrs)
	}
	logx.L().Info("Knock opened an address", logx.Event("firewall.knock"), slog.String("app.credential", r.CredID),
		slog.String("client.address", op.Addr), slog.Time("app.expires_at", op.ExpiresAt))
	return true
}

// knownAddr reports whether addr (IPv6: its /64) is one that knocks or
// devices came from before, on any knock command or device: a second machine
// behind the same router is not news. Call it before recording the knock.
func knownAddr(st *model.State, addr string) bool {
	key := ids.ClientKey(addr)
	for _, kc := range st.KnockCreds {
		if kc.LastAddr != "" && ids.ClientKey(kc.LastAddr) == key || slices.ContainsFunc(kc.KnownAddrs, func(a string) bool { return ids.ClientKey(a) == key }) {
			return true
		}
	}
	for _, d := range st.Devices {
		if d.LastIP != "" && ids.ClientKey(d.LastIP) == key || slices.ContainsFunc(d.SeenAddrs, func(a model.SeenAddr) bool { return ids.ClientKey(a.Addr) == key }) {
			return true
		}
	}
	return false
}

// noteKnockAddr makes addr the newest of kc's known addresses. A credential
// from before this list existed starts with its last address.
func noteKnockAddr(kc *model.KnockCredential, addr string) {
	if len(kc.KnownAddrs) == 0 && kc.LastAddr != "" {
		kc.KnownAddrs = []string{kc.LastAddr}
	}
	key := ids.ClientKey(addr)
	kc.KnownAddrs = append(slices.DeleteFunc(kc.KnownAddrs, func(a string) bool { return ids.ClientKey(a) == key }), addr)
	if n := len(kc.KnownAddrs) - model.MaxSeenAddrs; n > 0 {
		kc.KnownAddrs = kc.KnownAddrs[n:]
	}
}

type gone struct{}

func (gone) Error() string { return "credential gone" }

var errGone = gone{}

// pruneOpenings deletes expired openings (the kernel already dropped them).
func (s *Service) pruneOpenings(ctx context.Context) error {
	now := s.now()
	any := false
	s.Store.View(func(st *model.State) {
		for _, o := range st.KnockOpenings {
			if !now.Before(o.ExpiresAt) {
				any = true
				return
			}
		}
	})
	if !any {
		return nil
	}
	return s.Store.Update(func(st *model.State) error {
		for k, o := range st.KnockOpenings {
			if !now.Before(o.ExpiresAt) {
				delete(st.KnockOpenings, k)
			}
		}
		return nil
	})
}

// TakeKnockStats returns the verifier's counters (zero before knocking ran).
func (s *Service) TakeKnockStats() KnockStats {
	s.knock.mu.Lock()
	v := s.knock.verifier
	s.knock.mu.Unlock()
	if v == nil {
		return KnockStats{}
	}
	return v.TakeStats()
}

// BlockedPackets returns the helper's blocked-packet counter per profile from
// the last status (nil when unknown).
func (s *Service) BlockedPackets() map[string]int64 {
	if !s.Configured() {
		return nil
	}
	snap := s.Snapshot()
	if snap.StatusAt.IsZero() || snap.StatusErr != nil {
		return nil
	}
	out := map[string]int64{}
	for _, p := range snap.Status.Profiles {
		out[p.Name] = p.Blocked
	}
	return out
}
