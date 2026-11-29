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
	"slices"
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
	// ListJSON returns `nft -j list table inet remotehound` ("" error-free
	// with ok=false when the table does not exist).
	ListJSON(ctx context.Context) (out []byte, ok bool, err error)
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

// ListJSON implements NFT.
func (e ExecNFT) ListJSON(ctx context.Context) ([]byte, bool, error) {
	cmd := exec.CommandContext(ctx, e.Path, "-j", "list", "table", TableFamily, TableName) // #nosec G204 -- fixed arguments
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
	Spec  TableSpec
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

	healthMu sync.Mutex
	healthAt time.Time
	healthOK bool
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

// liveState reads the live table: present, current (our signature and every
// rule in place — a flushed chain keeps the comment but loses its rules),
// and the carried-over set contents.
func (h *Helper) liveState(ctx context.Context) (present, current bool, live liveTable, err error) {
	out, ok, err := h.NFT.ListJSON(ctx)
	if err != nil || !ok {
		return false, false, liveTable{}, err
	}
	live = parseTable(out)
	return true, live.comment == h.Spec.Signature() && live.rules == h.Spec.RuleCount(), live, nil
}

// Ensure creates (or recreates) the table when it is missing or differs
// from the configured spec, then re-applies the last desired state. Called
// at start and every minute, so a flushed or replaced table heals itself.
func (h *Helper) Ensure(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ensureLocked(ctx)
}

func (h *Helper) ensureLocked(ctx context.Context) error {
	present, current, live, err := h.liveState(ctx)
	if err != nil {
		return err
	}
	if current {
		return nil
	}
	// Carry the old table's allowlist and knocks into the new one in the
	// same transaction (a mode change or a boot template must not drop every
	// allowed address until RemoteHound pushes again).
	carry := map[string][]string{}
	if present {
		keep := h.Spec.carrySets()
		for name, elems := range live.raw {
			if keep[name] {
				carry[name] = elems
			}
		}
	}
	if err := h.NFT.Apply(ctx, h.Spec.CreateScript(carry)); err != nil {
		return err
	}
	logx.L().Warn("Firewall table created", logx.Event("firewall.table_created"), slog.String("app.mode", h.Spec.Mode),
		slog.String("app.signature", h.Spec.Signature()), slog.Bool("app.replaced", present), slog.Int("app.carried_sets", len(carry)))
	if h.desired != nil {
		return h.applyLocked(ctx, *h.desired, true)
	}
	return nil
}

// Apply validates and applies a desired state.
func (h *Helper) Apply(ctx context.Context, d DesiredState) error {
	h.mu.Lock()
	defer h.mu.Unlock()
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
	c, err := h.Spec.Compile(d, h.now())
	if err != nil {
		err = compileError{err}
	} else {
		err = h.NFT.Apply(ctx, h.Spec.ApplyScript(c))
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
}

// Status reads the live table.
func (h *Helper) Status(ctx context.Context) (Status, error) {
	h.mu.Lock()
	last := h.last
	h.mu.Unlock()
	st := Status{Mode: h.Spec.Mode, LastApply: last}
	if h.Knocks != nil {
		st.KnockBase, st.KnockRange = h.Knocks.Base, h.Knocks.Range
	}
	for _, p := range h.Spec.AlwaysAllow {
		st.AlwaysAllow = append(st.AlwaysAllow, p.String())
	}
	out, ok, err := h.NFT.ListJSON(ctx)
	if err != nil {
		return st, err
	}
	st.TablePresent = ok
	var live liveTable
	if ok {
		live = parseTable(out)
		st.TableCurrent = live.comment == h.Spec.Signature() && live.rules == h.Spec.RuleCount()
	}
	for _, p := range h.Spec.Profiles {
		ps := ProfileStatus{Name: p.Name, Static: []string{}, Temporary: []string{}, BlockedFor: []string{}, Banned: []string{}}
		for _, pt := range p.Ports {
			ps.Ports = append(ps.Ports, pt.String())
		}
		for _, fam := range []string{"v4", "v6"} {
			ps.Static = append(ps.Static, live.sets[staticSet(p.Name, fam)]...)
			ps.Temporary = append(ps.Temporary, live.sets[knockSet(p.Name, fam)]...)
			ps.BlockedFor = append(ps.BlockedFor, live.sets[seenSet(p.Name, fam)]...)
			ps.Banned = append(ps.Banned, live.sets[banSet(p.Name, fam)]...)
		}
		ps.Blocked = live.counters[dropCounter(p.Name)]
		ps.BannedPkts = live.counters[banCounter(p.Name)]
		st.Profiles = append(st.Profiles, ps)
	}
	return st, nil
}

// ---- nft JSON ---------------------------------------------------------------

type liveTable struct {
	comment  string
	rules    int
	sets     map[string][]string // display strings
	raw      map[string][]string // validated nft element syntax, for carrying into a rebuilt table
	counters map[string]int64
}

func tableComment(b []byte) string { return parseTable(b).comment }

// parseTable reads `nft -j list table` output. Element shapes vary by nft
// version and set flags (plain string, prefix, range, elem with timeout), so
// each is rendered to a display string and, re-validated, to nft syntax.
func parseTable(b []byte) liveTable {
	lt := liveTable{sets: map[string][]string{}, raw: map[string][]string{}, counters: map[string]int64{}}
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return lt
	}
	for _, obj := range doc.Nftables {
		if raw, ok := obj["table"]; ok {
			var t struct {
				Family, Name, Comment string
			}
			if json.Unmarshal(raw, &t) == nil && t.Family == TableFamily && t.Name == TableName {
				lt.comment = t.Comment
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
		if _, ok := obj["rule"]; ok {
			lt.rules++
		}
		if raw, ok := obj["counter"]; ok {
			var c struct {
				Name    string `json:"name"`
				Packets int64  `json:"packets"`
			}
			if json.Unmarshal(raw, &c) == nil {
				lt.counters[c.Name] = c.Packets
			}
		}
	}
	return lt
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

// Handler builds the helper's routes.
func (h *Helper) Handler() http.Handler {
	mux := http.NewServeMux()
	// /healthz is open to any source: the container's self-probe leaves from
	// whatever host address the kernel picks, and it reveals only ok/down
	// (cached, so it cannot be used to fork nft endlessly).
	mux.HandleFunc("GET /healthz", h.healthz)
	mux.Handle("GET /v1/status", h.fromAllowed(h.auth(http.HandlerFunc(h.status))))
	mux.Handle("PUT /v1/state", h.fromAllowed(h.auth(http.HandlerFunc(h.putState))))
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
	if time.Since(h.healthAt) > 5*time.Second {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		_, current, _, err := h.liveState(ctx)
		cancel()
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
