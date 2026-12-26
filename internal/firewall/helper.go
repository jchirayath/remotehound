package firewall

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/internal/core/logx"
)

// NFT runs nft. The real one execs the binary; tests use a fake.
type NFT interface {
	// Apply runs a script atomically (`nft -f -`).
	Apply(ctx context.Context, script string) error
	// List returns `nft -j list <kind> inet remotehound <name>` for one chain
	// or set (ok=false, no error, when it does not exist). The helper never
	// lists the whole table: that makes nft read every set, and the country
	// sets hold up to 250,000 elements each.
	List(ctx context.Context, kind, name string) (out []byte, ok bool, err error)
}

// ExecNFT is the real nft runner.
type ExecNFT struct{ Path string }

// Apply implements NFT.
func (e ExecNFT) Apply(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, e.Path, "-f", "-") // #nosec G204 -- fixed binary from config, script on stdin
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(firstLines(stderr.String(), 6)))
	}
	return nil
}

var nftNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// List implements NFT.
func (e ExecNFT) List(ctx context.Context, kind, name string) ([]byte, bool, error) {
	if (kind != "chain" && kind != "set") || !nftNameRe.MatchString(name) {
		return nil, false, fmt.Errorf("nft list: bad object %s %q", kind, name)
	}
	cmd := exec.CommandContext(ctx, e.Path, "-j", "list", kind, TableFamily, TableName, name) // #nosec G204 -- fixed binary, checked name
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if strings.Contains(stderr.String(), "No such file or directory") || strings.Contains(stderr.String(), "does not exist") {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("nft list: %v: %s", err, strings.TrimSpace(firstLines(stderr.String(), 4)))
	}
	return stdout.Bytes(), true, nil
}

func firstLines(s string, n int) string {
	lines := strings.SplitN(s, "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

// Helper is rh-firewall: it owns the table and applies RemoteHound's desired
// state. All methods are safe for concurrent use.
type Helper struct {
	Spec  TableSpec // static configuration (Policy is ignored: see policy)
	NFT   NFT
	Token []byte
	Now   func() time.Time

	// AllowFrom: the only client addresses the API answers (RemoteHound's own
	// address; the helper's own listen address is always allowed for its
	// healthcheck). Empty = no source check (tests).
	AllowFrom []netip.Addr
	// Knocks records datagrams on the knock port range (nil = knocking off).
	Knocks *KnockLog

	mu      sync.Mutex
	desired *DesiredState // last accepted state, re-applied after a table rebuild
	last    ApplyResult
	lastGen int64 // newest generation accepted: older pushes are refused

	// Pushed policy and country sets (ADR-0014), kept in memory only: after
	// a restart the helper keeps a matching live table (adopted: the hash of
	// the policy that built it) until RemoteHound pushes them again.
	policy      *Policy
	adopted     string
	policyGen   int64
	policyApply ApplyResult
	geo         *compiledGeo
	geoGen      int64
	geoApply    ApplyResult

	healthMu sync.Mutex
	healthAt time.Time
	healthOK bool

	// Status while an apply holds mu (a country-set push can take up to a
	// minute): the last full read, with the apply results published at the
	// end of every apply, so GET /v1/status never waits behind nft.
	statusMu   sync.Mutex
	statusLive *Status    // last successful full read (nil = never read)
	statusSeq  uint64     // start order of the read in statusLive
	statusNext uint64     // next read's start order
	meta       statusMeta // apply results as of the end of the last apply
}

// statusMeta is the part of Status that lives in memory (no nft).
type statusMeta struct {
	last   ApplyResult
	policy *PolicyStatus
	geo    *GeoStatus
}

// staleError: a push older than one already applied (an out-of-order sync
// must never undo a newer change, e.g. resurrect a deleted entry).
type staleError struct{ got, have int64 }

func (e staleError) Error() string {
	return fmt.Sprintf("stale desired state: generation %d is older than the applied %d", e.got, e.have)
}

// ApplyResult is the outcome of the last apply.
type ApplyResult struct {
	At         time.Time `json:"at"`
	Generation int64     `json:"generation"`
	Error      string    `json:"error,omitempty"`
	Rebuilt    bool      `json:"rebuilt,omitempty"` // the table was (re)created first
}

func (h *Helper) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// spec is the table as it should be: the static configuration plus the
// pushed policy.
func (h *Helper) spec() TableSpec {
	s := h.Spec
	s.Policy = h.policy
	return s
}

// readChains reads the table's chains (comment, rules, counters). present is
// false when the table, or its prerouting chain, does not exist.
func (h *Helper) readChains(ctx context.Context, spec TableSpec) (present bool, live liveTable, err error) {
	live = newLiveTable()
	for i, ch := range spec.chains() {
		out, ok, err := h.NFT.List(ctx, "chain", ch)
		if err != nil {
			return false, live, err
		}
		if !ok {
			if i == 0 {
				return false, live, nil
			}
			continue
		}
		live.parse(out)
	}
	return true, live, nil
}

// readSets adds the named sets' elements to live (missing sets are skipped).
func (h *Helper) readSets(ctx context.Context, live *liveTable, names []string) error {
	for _, n := range names {
		out, ok, err := h.NFT.List(ctx, "set", n)
		if err != nil {
			return err
		}
		if ok {
			live.parse(out)
		}
	}
	return nil
}

// Ensure creates (or recreates) the table when it is missing or differs
// from the configured spec, then re-applies the last desired state. Called
// at start and every minute, so a flushed or replaced table heals itself.
func (h *Helper) Ensure(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	defer h.publishLocked()
	return h.ensureLocked(ctx)
}

func (h *Helper) ensureLocked(ctx context.Context) error {
	spec := h.spec()
	present, live, err := h.readChains(ctx, spec)
	if err != nil {
		return err
	}
	if present {
		if current, adopted := spec.matches(live); current {
			if spec.Policy == nil {
				h.adopted = adopted
			}
			return nil
		}
	}
	// Carry the old table's allowlist, knocks and bans into the new one in
	// the same transaction (a mode or policy change, or a boot template, must
	// not drop every allowed address until RemoteHound pushes again), and the
	// country sets: from memory, or once after a restart from the live table.
	carry := map[string][]string{}
	if present {
		if err := h.readSets(ctx, &live, spec.carrySets()); err != nil {
			return err
		}
		for _, name := range spec.carrySets() {
			if elems := live.raw[name]; len(elems) > 0 {
				carry[name] = elems
			}
		}
		if h.geo == nil {
			h.geo = h.liveGeo(ctx)
		}
	}
	if h.geo != nil {
		v4, v6 := h.geo.strings()
		carry["geo_v4"], carry["geo_v6"] = v4, v6
	}
	if err := h.NFT.Apply(ctx, spec.CreateScript(carry)); err != nil {
		return err
	}
	if spec.Policy == nil {
		h.adopted = ""
	}
	logx.L().Warn("Firewall table created", logx.Event("firewall.table_created"), slog.String("app.mode", spec.Mode),
		slog.String("app.signature", spec.Signature()), slog.Bool("app.replaced", present), slog.Int("app.carried_sets", len(carry)))
	if h.desired != nil {
		return h.applyLocked(ctx, *h.desired, true)
	}
	return nil
}

// liveGeo reads the country sets of a live table the helper did not fill
// itself (it restarted), so a rebuild keeps them; nil when they are empty or
// unreadable (RemoteHound pushes them again within a minute).
func (h *Helper) liveGeo(ctx context.Context) *compiledGeo {
	lt := newLiveTable()
	if err := h.readSets(ctx, &lt, []string{"geo_v4", "geo_v6"}); err != nil {
		return nil
	}
	// Straight to ranges: splitting a misaligned range into prefixes first
	// could multiply a full set many times over.
	conv := func(elems []string) []string {
		rs := make([]geoRange, 0, len(elems))
		for _, e := range elems {
			var r geoRange
			if lo, hi, ok := strings.Cut(e, "-"); ok {
				l, err1 := netip.ParseAddr(lo)
				h, err2 := netip.ParseAddr(hi)
				if err1 != nil || err2 != nil || h.Less(l) || l.Is4() != h.Is4() {
					continue
				}
				r = geoRange{l, h}
			} else if p, err := netip.ParsePrefix(e); err == nil {
				r = geoRange{p.Masked().Addr(), lastAddr(p)}
			} else if a, err := netip.ParseAddr(e); err == nil {
				r = geoRange{a, a}
			} else {
				continue
			}
			rs = append(rs, r)
		}
		return joinRanges(rs)
	}
	v4, v6 := conv(lt.raw["geo_v4"]), conv(lt.raw["geo_v6"])
	if len(v4) == 0 && len(v6) == 0 {
		return nil
	}
	c, err := compileGeo(GeoSet{V4: v4, V6: v6})
	if err != nil {
		return nil
	}
	return c
}

// Apply validates and applies a desired state.
func (h *Helper) Apply(ctx context.Context, d DesiredState) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	defer h.publishLocked()
	if d.Generation < h.lastGen {
		return staleError{d.Generation, h.lastGen}
	}
	if err := h.ensureLocked(ctx); err != nil {
		h.last = ApplyResult{At: h.now(), Generation: d.Generation, Error: err.Error()}
		return err
	}
	return h.applyLocked(ctx, d, false)
}

func (h *Helper) applyLocked(ctx context.Context, d DesiredState, rebuilt bool) error {
	spec := h.spec()
	c, err := spec.Compile(d, h.now())
	if err != nil {
		err = compileError{err}
	} else {
		err = h.NFT.Apply(ctx, spec.ApplyScript(c))
	}
	h.last = ApplyResult{At: h.now(), Generation: d.Generation, Rebuilt: rebuilt}
	if err != nil {
		h.last.Error = err.Error()
		logx.L().Error("Firewall state not applied", logx.Event("firewall.apply"), slog.Int64("app.generation", d.Generation), logx.Err(err))
		return err
	}
	cp := d
	h.desired = &cp
	if d.Generation > h.lastGen {
		h.lastGen = d.Generation
	}
	if c.skipped > 0 {
		logx.L().Warn("Bans of always-allowed addresses left out", logx.Event("firewall.apply"), slog.Int("app.skipped", c.skipped))
	}
	logx.L().Info("Firewall state applied", logx.Event("firewall.apply"), slog.Int64("app.generation", d.Generation))
	return nil
}

// ApplyPolicy validates a policy and rebuilds the table for it (carrying
// every set across). The same policy again changes nothing.
func (h *Helper) ApplyPolicy(ctx context.Context, p Policy) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	defer h.publishLocked()
	if p.Generation < h.policyGen {
		return staleError{p.Generation, h.policyGen}
	}
	if err := h.Spec.checkPolicy(p); err != nil {
		h.policyApply = ApplyResult{At: h.now(), Generation: p.Generation, Error: err.Error()}
		return compileError{err}
	}
	p.Profiles = append([]string{}, p.Profiles...)
	sort.Strings(p.Profiles)
	old, oldAdopted := h.policy, h.adopted
	h.policy, h.adopted = &p, ""
	if err := h.ensureLocked(ctx); err != nil {
		h.policy, h.adopted = old, oldAdopted
		h.policyApply = ApplyResult{At: h.now(), Generation: p.Generation, Error: err.Error()}
		logx.L().Error("Firewall policy not applied", logx.Event("firewall.policy_apply"), logx.Err(err))
		return err
	}
	h.policyGen = max(h.policyGen, p.Generation)
	h.policyApply = ApplyResult{At: h.now(), Generation: p.Generation}
	logx.L().Info("Firewall policy applied", logx.Event("firewall.policy_apply"), slog.String("app.geo_mode", p.GeoMode),
		slog.String("app.knock_geo_mode", p.KnockGeoMode), slog.String("app.rate_mode", p.RateMode), slog.Any("app.profiles", p.Profiles))
	return nil
}

// ApplyGeo validates and loads the country sets (one transaction).
func (h *Helper) ApplyGeo(ctx context.Context, g GeoSet) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	defer h.publishLocked()
	if g.Generation < h.geoGen {
		return staleError{g.Generation, h.geoGen}
	}
	start := time.Now()
	c, err := compileGeo(g)
	if err != nil {
		h.geoApply = ApplyResult{At: h.now(), Generation: g.Generation, Error: err.Error()}
		logx.L().Error("Country sets refused", logx.Event("firewall.geo_apply"), logx.Err(err))
		return compileError{err}
	}
	if err = h.ensureLocked(ctx); err == nil {
		err = h.NFT.Apply(ctx, c.script())
	}
	h.geoApply = ApplyResult{At: h.now(), Generation: g.Generation}
	if err != nil {
		h.geoApply.Error = err.Error()
		logx.L().Error("Country sets not applied", logx.Event("firewall.geo_apply"), logx.Err(err))
		return err
	}
	h.geo, h.geoGen = c, max(h.geoGen, g.Generation)
	logx.L().Info("Country sets applied", logx.Event("firewall.geo_apply"), slog.Int("app.v4", len(c.v4)), slog.Int("app.v6", len(c.v6)),
		slog.String("app.hash", c.hash), slog.Int64("app.duration_ms", time.Since(start).Milliseconds()))
	return nil
}

// ProfileStatus is one profile's live view.
type ProfileStatus struct {
	Name       string   `json:"name"`
	Ports      []string `json:"ports"`
	Static     []string `json:"static"`
	Temporary  []string `json:"temporary"`
	Blocked    int64    `json:"blocked_packets"` // would-be-dropped in monitor mode
	BlockedFor []string `json:"blocked_sources"` // addresses seen in the last day, not allowed
	Banned     []string `json:"banned"`          // banned addresses (with time left)
	BannedPkts int64    `json:"banned_packets"`  // packets dropped by bans
	// Country rule and rate limits (ADR-0014): packets caught (dropped in
	// enforce, counted in monitor) and the sources the country sets caught
	// in the last 7 days.
	GeoPackets   int64    `json:"geo_packets"`
	GeoSources   []string `json:"geo_sources"`
	RateNewPkts  int64    `json:"rate_new_packets"`
	RateConnPkts int64    `json:"rate_conns_packets"`
}

// PolicyStatus is the policy the table was built with.
type PolicyStatus struct {
	// Hash of the policy in force ("" = none: no country rule, no limits).
	Hash      string      `json:"hash"`
	Policy    *Policy     `json:"policy,omitempty"` // nil when adopted after a restart
	LastApply ApplyResult `json:"last_apply"`
}

// GeoStatus is the country sets the helper holds.
type GeoStatus struct {
	Hash      string      `json:"hash"` // "" = none held
	V4        int         `json:"v4"`
	V6        int         `json:"v6"`
	LastApply ApplyResult `json:"last_apply"`
}

// Status is what GET /v1/status returns.
type Status struct {
	Mode         string          `json:"mode"`
	TablePresent bool            `json:"table_present"`
	TableCurrent bool            `json:"table_current"`
	AlwaysAllow  []string        `json:"always_allow"`
	Profiles     []ProfileStatus `json:"profiles"`
	LastApply    ApplyResult     `json:"last_apply"`
	KnockBase    int             `json:"knock_base,omitempty"` // 0 = knocking off
	KnockRange   int             `json:"knock_range,omitempty"`
	// Policy and Geo are set by helpers that take them (ADR-0014); an older
	// helper omits both and is never sent either.
	Policy *PolicyStatus `json:"policy,omitempty"`
	Geo    *GeoStatus    `json:"geo,omitempty"`
	// Knock datagrams caught by the country sets and by the rate limits.
	KnockGeoPkts   int64 `json:"knock_geo_packets"`
	KnockLimitPkts int64 `json:"knock_limited_packets"`
	// ReadAt is when the live sets and counters were read. Applying: an
	// apply was running, so this is the last read from before it (with the
	// latest finished apply results); zero/false from an older helper.
	ReadAt   time.Time `json:"read_at"`
	Applying bool      `json:"applying,omitempty"`
}

// metaLocked is the in-memory part of the status (h.mu held).
func (h *Helper) metaLocked() statusMeta {
	ps := &PolicyStatus{Hash: h.policyHashLocked(), LastApply: h.policyApply}
	if h.policy != nil {
		cp := *h.policy
		ps.Policy = &cp
	}
	gs := &GeoStatus{LastApply: h.geoApply}
	if h.geo != nil {
		gs.Hash, gs.V4, gs.V6 = h.geo.hash, len(h.geo.v4), len(h.geo.v6)
	}
	return statusMeta{last: h.last, policy: ps, geo: gs}
}

// publishLocked makes the apply results visible to Status calls that arrive
// while a later apply holds h.mu (h.mu held).
func (h *Helper) publishLocked() {
	m := h.metaLocked()
	h.statusMu.Lock()
	h.meta = m
	h.statusMu.Unlock()
}

// statusBusyPoll: how often Status retries h.mu when an apply holds it and
// there is no earlier read to answer with.
const statusBusyPoll = 20 * time.Millisecond

// Status reads the live table. While an apply runs (it holds h.mu, and a
// country-set push can take up to a minute) it does not wait: it answers the
// last full read with the latest finished apply results, Applying set and
// ReadAt saying when the sets and counters were read. With no earlier read it
// waits for the apply (until ctx is done), never inventing an answer.
func (h *Helper) Status(ctx context.Context) (Status, error) {
	if !h.mu.TryLock() {
		if st, ok := h.cachedStatus(); ok {
			return st, nil
		}
		t := time.NewTicker(statusBusyPoll)
		defer t.Stop()
		for !h.mu.TryLock() {
			select {
			case <-ctx.Done():
				return Status{}, fmt.Errorf("firewall status: an apply is still running: %w", ctx.Err())
			case <-t.C:
			}
		}
	}
	m := h.metaLocked()
	spec := h.spec()
	h.statusMu.Lock()
	h.meta = m // never older than a read it is paired with
	h.statusNext++
	seq := h.statusNext
	h.statusMu.Unlock()
	h.mu.Unlock()
	st, err := h.readStatus(ctx, spec, m)
	if err == nil {
		h.statusMu.Lock()
		if seq > h.statusSeq {
			cp := st
			h.statusLive, h.statusSeq = &cp, seq
		}
		h.statusMu.Unlock()
	}
	return st, err
}

// cachedStatus is the last full read with the latest finished apply
// results, flagged Applying; ok=false when the table was never read.
func (h *Helper) cachedStatus() (Status, bool) {
	h.statusMu.Lock()
	defer h.statusMu.Unlock()
	if h.statusLive == nil {
		return Status{}, false
	}
	st := *h.statusLive
	st.LastApply, st.Policy, st.Geo = h.meta.last, h.meta.policy, h.meta.geo
	st.Applying = true
	return st, true
}

// readStatus reads the live sets and counters (h.mu not held).
func (h *Helper) readStatus(ctx context.Context, spec TableSpec, m statusMeta) (Status, error) {
	st := Status{Mode: h.Spec.Mode, LastApply: m.last, Policy: m.policy, Geo: m.geo, ReadAt: h.now()}
	if h.Knocks != nil {
		st.KnockBase, st.KnockRange = h.Knocks.Base, h.Knocks.Range
	}
	for _, p := range h.Spec.AlwaysAllow {
		st.AlwaysAllow = append(st.AlwaysAllow, p.String())
	}
	present, live, err := h.readChains(ctx, spec)
	if err != nil {
		return st, err
	}
	st.TablePresent = present
	var sets []string
	if present {
		st.TableCurrent, _ = spec.matches(live)
		for _, p := range spec.Profiles {
			for _, fam := range []string{"v4", "v6"} {
				sets = append(sets, staticSet(p.Name, fam), knockSet(p.Name, fam), seenSet(p.Name, fam), banSet(p.Name, fam))
				if spec.Policy.applies(p.Name) && spec.Policy.GeoMode != RuleOff {
					sets = append(sets, geoSeenSet(p.Name, fam))
				}
			}
		}
		if err := h.readSets(ctx, &live, sets); err != nil {
			return st, err
		}
	}
	for _, p := range spec.Profiles {
		ps := ProfileStatus{Name: p.Name, Static: []string{}, Temporary: []string{}, BlockedFor: []string{}, Banned: []string{}, GeoSources: []string{}}
		for _, pt := range p.Ports {
			ps.Ports = append(ps.Ports, pt.String())
		}
		for _, fam := range []string{"v4", "v6"} {
			ps.Static = append(ps.Static, live.sets[staticSet(p.Name, fam)]...)
			ps.Temporary = append(ps.Temporary, live.sets[knockSet(p.Name, fam)]...)
			ps.BlockedFor = append(ps.BlockedFor, live.sets[seenSet(p.Name, fam)]...)
			ps.Banned = append(ps.Banned, live.sets[banSet(p.Name, fam)]...)
			ps.GeoSources = append(ps.GeoSources, live.sets[geoSeenSet(p.Name, fam)]...)
		}
		ps.Blocked = live.counters[dropCounter(p.Name)]
		ps.BannedPkts = live.counters[banCounter(p.Name)]
		ps.GeoPackets = live.counters[geoCounter(p.Name)]
		ps.RateNewPkts = live.counters[rateCounter(p.Name)]
		ps.RateConnPkts = live.counters[connCounter(p.Name)]
		st.Profiles = append(st.Profiles, ps)
	}
	st.KnockGeoPkts = live.counters[knockGeoCounter]
	st.KnockLimitPkts = live.counters[knockSrcCounter] + live.counters[knockAllCounter]
	return st, nil
}

// policyHashLocked is the hash of the policy in force ("" = none).
func (h *Helper) policyHashLocked() string {
	switch {
	case h.policy != nil:
		return h.policy.Hash()
	case h.adopted != "" && h.adopted != "none":
		return h.adopted
	}
	return ""
}

// ---- nft JSON ---------------------------------------------------------------

type liveTable struct {
	comment  string
	rules    int
	sets     map[string][]string // display strings
	raw      map[string][]string // validated nft element syntax, for carrying into a rebuilt table
	counters map[string]int64    // rule counters by rule comment
}

func newLiveTable() liveTable {
	return liveTable{sets: map[string][]string{}, raw: map[string][]string{}, counters: map[string]int64{}}
}

// parse adds one `nft -j list chain|set` answer. Element shapes vary by nft
// version and set flags (plain string, prefix, range, elem with timeout), so
// each is rendered to a display string and, re-validated, to nft syntax. The
// table's signature is the prerouting chain's comment.
func (lt *liveTable) parse(b []byte) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return
	}
	for _, obj := range doc.Nftables {
		if raw, ok := obj["chain"]; ok {
			var c struct {
				Family, Table, Name, Comment string
			}
			if json.Unmarshal(raw, &c) == nil && c.Family == TableFamily && c.Table == TableName && c.Name == "prerouting" {
				lt.comment = c.Comment
			}
		}
		if raw, ok := obj["set"]; ok {
			var s struct {
				Name string            `json:"name"`
				Elem []json.RawMessage `json:"elem"`
			}
			if json.Unmarshal(raw, &s) == nil {
				vals := make([]string, 0, len(s.Elem))
				raws := make([]string, 0, len(s.Elem))
				for _, e := range s.Elem {
					if v := elemString(e); v != "" {
						vals = append(vals, v)
					}
					if v, ok := elemNFT(e); ok {
						raws = append(raws, v)
					}
				}
				lt.sets[s.Name] = vals
				lt.raw[s.Name] = raws
			}
		}
		if raw, ok := obj["rule"]; ok {
			lt.rules++
			var r struct {
				Comment string           `json:"comment"`
				Expr    []map[string]any `json:"expr"`
			}
			if json.Unmarshal(raw, &r) == nil && r.Comment != "" {
				for _, e := range r.Expr {
					if c, ok := e["counter"].(map[string]any); ok {
						if n, ok := c["packets"].(float64); ok {
							lt.counters[r.Comment] += int64(n)
						}
					}
				}
			}
		}
	}
}

func elemString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var obj struct {
		Prefix *struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		} `json:"prefix"`
		Range []json.RawMessage `json:"range"`
		Elem  *struct {
			Val     json.RawMessage `json:"val"`
			Expires int64           `json:"expires"`
		} `json:"elem"`
	}
	if json.Unmarshal(raw, &obj) != nil {
		return ""
	}
	switch {
	case obj.Prefix != nil:
		return fmt.Sprintf("%s/%d", obj.Prefix.Addr, obj.Prefix.Len)
	case len(obj.Range) == 2:
		return elemString(obj.Range[0]) + "-" + elemString(obj.Range[1])
	case obj.Elem != nil:
		v := elemString(obj.Elem.Val)
		if obj.Elem.Expires > 0 && v != "" {
			return fmt.Sprintf("%s (%ds left)", v, obj.Elem.Expires)
		}
		return v
	}
	return ""
}

// elemNFT turns a live element back into nft syntax, re-validating every
// address (the live table is not trusted text: nothing unparsed is echoed
// into a script). Timeouts carry the remaining seconds.
func elemNFT(raw json.RawMessage) (string, bool) {
	addr := func(s string) (string, bool) {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return "", false
		}
		return a.Unmap().String(), true
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if p, err := netip.ParsePrefix(s); err == nil {
			return p.Masked().String(), true
		}
		return addr(s)
	}
	var obj struct {
		Prefix *struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		} `json:"prefix"`
		Range []json.RawMessage `json:"range"`
		Elem  *struct {
			Val     json.RawMessage `json:"val"`
			Expires int64           `json:"expires"`
		} `json:"elem"`
	}
	if json.Unmarshal(raw, &obj) != nil {
		return "", false
	}
	switch {
	case obj.Prefix != nil:
		a, ok := addr(obj.Prefix.Addr)
		if !ok {
			return "", false
		}
		p, err := netip.ParsePrefix(a + "/" + strconv.Itoa(obj.Prefix.Len))
		if err != nil {
			return "", false
		}
		return p.Masked().String(), true
	case len(obj.Range) == 2:
		var lo, hi string
		if json.Unmarshal(obj.Range[0], &lo) != nil || json.Unmarshal(obj.Range[1], &hi) != nil {
			return "", false
		}
		l, ok1 := addr(lo)
		r, ok2 := addr(hi)
		if !ok1 || !ok2 {
			return "", false
		}
		return l + "-" + r, true
	case obj.Elem != nil:
		v, ok := elemNFT(obj.Elem.Val)
		if !ok {
			return "", false
		}
		if obj.Elem.Expires > 0 {
			ttl := obj.Elem.Expires
			if ttl > int64(MaxBanTTL/time.Second) {
				ttl = int64(MaxBanTTL / time.Second)
			}
			return v + " timeout " + strconv.FormatInt(ttl, 10) + "s", true
		}
		return v, true
	}
	return "", false
}

// ---- HTTP API ----------------------------------------------------------------
//
//	GET  /healthz     liveness + whether nft answers (no auth)
//	GET  /v1/status   mode, profiles, live sets, counters, last apply
//	PUT  /v1/state    replace every profile's address sets (DesiredState)
//	PUT  /v1/policy   country rule and rate limits: modes, profiles, limits (Policy)
//	PUT  /v1/geo      the country sets (GeoSet; up to 16 MiB)

// Handler builds the helper's routes.
func (h *Helper) Handler() http.Handler {
	mux := http.NewServeMux()
	// /healthz is open to any source: the container's self-probe leaves from
	// whatever host address the kernel picks, and it reveals only ok/down
	// (cached, so it cannot be used to fork nft endlessly).
	mux.HandleFunc("GET /healthz", h.healthz)
	mux.Handle("GET /v1/status", h.fromAllowed(h.auth(http.HandlerFunc(h.status))))
	mux.Handle("PUT /v1/state", h.fromAllowed(h.auth(http.HandlerFunc(h.putState))))
	mux.Handle("PUT /v1/policy", h.fromAllowed(h.auth(http.HandlerFunc(h.putPolicy))))
	mux.Handle("PUT /v1/geo", h.fromAllowed(h.auth(http.HandlerFunc(h.putGeo))))
	mux.Handle("GET /v1/knocks", h.fromAllowed(h.auth(http.HandlerFunc(h.knocks))))
	return mux
}

// KnocksPage is GET /v1/knocks?after=N.
type KnocksPage struct {
	Datagrams []Datagram `json:"datagrams"`
	Next      int64      `json:"next"`
}

func (h *Helper) knocks(w http.ResponseWriter, r *http.Request) {
	if h.Knocks == nil {
		writeJSON(w, http.StatusOK, KnocksPage{Datagrams: []Datagram{}})
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	ds, next := h.Knocks.Since(after)
	writeJSON(w, http.StatusOK, KnocksPage{Datagrams: ds, Next: next})
}

// fromAllowed answers only RemoteHound (AllowFrom) and loopback. The listener
// sits on a host address every container could otherwise reach.
func (h *Helper) fromAllowed(next http.Handler) http.Handler {
	if len(h.AllowFrom) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		a, err := netip.ParseAddr(host)
		ok := err == nil && (a.Unmap().IsLoopback() || slices.Contains(h.AllowFrom, a.Unmap()))
		if !ok {
			logx.L().WarnContext(r.Context(), "Firewall request refused: source not allowed", logx.Event("firewall.unauthorized"),
				slog.String("client.address", r.RemoteAddr), slog.String("url.path", r.URL.Path))
			writeErr(w, http.StatusForbidden, "forbidden", "This address may not use the firewall helper.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Helper) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || len(h.Token) == 0 || subtle.ConstantTimeCompare([]byte(got), h.Token) != 1 {
			logx.L().WarnContext(r.Context(), "Firewall request refused: bad or missing token", logx.Event("firewall.unauthorized"),
				slog.String("client.address", r.RemoteAddr), slog.String("url.path", r.URL.Path))
			writeErr(w, http.StatusUnauthorized, "unauthorized", "Missing or wrong firewall token.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// healthz is unhealthy when nft fails or the table is missing or not ours
// (a missing table means every protected port is open: that must show). The
// answer is cached for 5 s so a request flood cannot fork nft endlessly.
func (h *Helper) healthz(w http.ResponseWriter, r *http.Request) {
	h.healthMu.Lock()
	// While an apply holds h.mu (a country-set push can take up to a minute)
	// the last answer stands: the probe must not wait out its own timeout.
	if time.Since(h.healthAt) > 5*time.Second && h.mu.TryLock() {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		spec := h.spec()
		h.mu.Unlock()
		present, live, err := h.readChains(ctx, spec)
		cancel()
		current, _ := spec.matches(live)
		current = current && present
		h.healthAt, h.healthOK = time.Now(), err == nil && current
	}
	ok := h.healthOK
	h.healthMu.Unlock()
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "down", "table": "missing, changed or nft failing"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "mode": h.Spec.Mode})
}

func (h *Helper) status(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	st, err := h.Status(ctx)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "nft", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (h *Helper) putState(w http.ResponseWriter, r *http.Request) {
	var d DesiredState
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_state", "Body is not a valid desired state: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
	defer cancel()
	if err := h.Apply(ctx, d); err != nil {
		code, status := "nft", http.StatusBadGateway
		var ce compileError
		var se staleError
		if errors.As(err, &ce) {
			code, status = "invalid_state", http.StatusUnprocessableEntity
		} else if errors.As(err, &se) {
			code, status = "stale", http.StatusConflict
		}
		writeErr(w, status, code, err.Error())
		return
	}
	h.mu.Lock()
	res := h.last
	h.mu.Unlock()
	writeJSON(w, http.StatusOK, res)
}

// Body limits: the policy is small; the country sets are up to
// 2 × MaxGeoElements ranges of at most ~80 bytes each in JSON.
const (
	policyBodyMax = 64 << 10
	geoBodyMax    = 16 << 20
)

func (h *Helper) putPolicy(w http.ResponseWriter, r *http.Request) {
	var p Policy
	if !decodeBody(w, r, policyBodyMax, &p) {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 60*time.Second)
	defer cancel()
	if err := h.ApplyPolicy(ctx, p); err != nil {
		writeApplyErr(w, err)
		return
	}
	st, _ := h.applyStatus()
	writeJSON(w, http.StatusOK, st.Policy)
}

func (h *Helper) putGeo(w http.ResponseWriter, r *http.Request) {
	var g GeoSet
	if !decodeBody(w, r, geoBodyMax, &g) {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 60*time.Second)
	defer cancel()
	if err := h.ApplyGeo(ctx, g); err != nil {
		writeApplyErr(w, err)
		return
	}
	st, _ := h.applyStatus()
	writeJSON(w, http.StatusOK, st.Geo)
}

// applyStatus is the policy and country-set part of the status (no nft).
func (h *Helper) applyStatus() (Status, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := Status{Policy: &PolicyStatus{Hash: h.policyHashLocked(), LastApply: h.policyApply},
		Geo: &GeoStatus{LastApply: h.geoApply}}
	if h.policy != nil {
		cp := *h.policy
		st.Policy.Policy = &cp
	}
	if h.geo != nil {
		st.Geo.Hash, st.Geo.V4, st.Geo.V6 = h.geo.hash, len(h.geo.v4), len(h.geo.v6)
	}
	return st, nil
}

// decodeBody reads a JSON body of at most limit bytes, unknown fields
// refused; false (answered 400 or 413) when it cannot.
func decodeBody(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeErr(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("Body is larger than %d bytes.", limit))
			return false
		}
		writeErr(w, http.StatusBadRequest, "bad_body", "Body is not valid: "+err.Error())
		return false
	}
	return true
}

func writeApplyErr(w http.ResponseWriter, err error) {
	code, status := "nft", http.StatusBadGateway
	var ce compileError
	var se staleError
	if errors.As(err, &ce) {
		code, status = "invalid_state", http.StatusUnprocessableEntity
	} else if errors.As(err, &se) {
		code, status = "stale", http.StatusConflict
	}
	writeErr(w, status, code, err.Error())
}

// compileError marks a desired state the helper refused as invalid (vs an
// nft failure).
type compileError struct{ error }

// RemoteError is an error answer from the helper.
type RemoteError struct {
	Status int    `json:"-"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

func (e *RemoteError) Error() string { return "rh-firewall: " + e.Code + ": " + e.Detail }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, detail string) {
	writeJSON(w, status, RemoteError{Code: code, Detail: detail})
}
