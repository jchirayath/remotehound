package firewall

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Knocking (ADR-0006): three UDP datagrams to ports derived from a
// credential's secret and the current 30-second window. The helper only
// records datagrams; RemoteHound verifies them here and, on success, opens
// the source address on the credential's profiles for a set time.
//
// Sequence: w = floor(unix/30); h = HMAC-SHA256(key = the secret's hex text,
// msg = "rh-knock-v1|<id>|<w>"); port i = base + (uint16 big-endian of
// h[2i:2i+2]) mod range. Datagram i carries "rh1 <id> <i>". The key is the
// hex TEXT (not its bytes) so a shell client can pass it to
// `openssl dgst -hmac` unchanged.

const (
	KnockWindow   = 30 * time.Second
	knockSteps    = 3
	knockMaxGap   = 10 * time.Second // the three datagrams must arrive within this
	badKnockLimit = 20               // bad datagrams per source per badKnockWindow
	badKnockWin   = 10 * time.Minute
	maxSources    = 8192 // bound on tracked sources (oldest evicted)
)

var knockIDRe = regexp.MustCompile(`^kn_[a-z0-9]{8,32}$`)

// ValidKnockID reports whether s is a well-formed knock credential ID.
func ValidKnockID(s string) bool { return knockIDRe.MatchString(s) }

// KnockPorts derives the three ports for a credential in window w.
func KnockPorts(secretHex, id string, w int64, base, rng int) [knockSteps]int {
	m := hmac.New(sha256.New, []byte(secretHex))
	m.Write([]byte("rh-knock-v1|" + id + "|" + strconv.FormatInt(w, 10)))
	sum := m.Sum(nil)
	var out [knockSteps]int
	for i := 0; i < knockSteps; i++ {
		out[i] = base + int(binary.BigEndian.Uint16(sum[2*i:2*i+2]))%rng
	}
	return out
}

// KnockWindowOf returns the window number for t.
func KnockWindowOf(t time.Time) int64 { return t.Unix() / int64(KnockWindow/time.Second) }

// NewKnockSecret returns 32 random bytes as hex (the credential's secret).
func NewKnockSecret(random func([]byte) error) (string, error) {
	b := make([]byte, 32)
	if err := random(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Datagram is one UDP packet the helper saw on a knock port.
type Datagram struct {
	Seq     int64     `json:"seq"`
	Src     string    `json:"src"`
	Port    int       `json:"port"`
	Payload string    `json:"payload"` // at most 64 bytes, printable
	At      time.Time `json:"at"`
}

// KnockCred is what the verifier needs about a credential.
type KnockCred struct {
	ID     string
	Secret string // hex text
}

// KnockResult is the outcome for one completed or refused sequence.
type KnockResult struct {
	CredID string
	Src    netip.Addr
	OK     bool
	Reason string // "", "replay", "bad_port", "unknown_credential", "throttled", "slow"
	Window int64
}

type knockProgress struct {
	next   int
	window int64 // fixed by datagram 0
	last   time.Time
}

// progKey: progress is tracked per (source, credential), so datagrams naming
// another credential — e.g. forged with a victim's source address — cannot
// reset a genuine sequence.
type progKey struct {
	src  netip.Addr
	cred string
}

// missKey: the miss budget is per (source, credential, window).
type missKey struct {
	src    netip.Addr
	cred   string
	window int64
}

// missBudget: wrong datagrams tolerated per (source, credential, window)
// before that window is burned for them.
const missBudget = 3

// knockMaxAge: datagrams older than this (or from the future) are ignored, so
// a backlog re-read after a RemoteHound restart (which forgets which
// windows were used) can never replay an old sequence.
const knockMaxAge = 2 * KnockWindow

type badCount struct {
	n     int
	since time.Time
}

// Verifier turns datagrams into knock results. Safe for concurrent use.
type Verifier struct {
	Base, Range int

	mu       sync.Mutex
	progress map[progKey]*knockProgress
	bad      map[netip.Addr]*badCount
	used     map[string]time.Time // credID|window → when it can be forgotten
	misses   map[missKey]int      // > missBudget = that window is burned

	// Counters for the security digest (traffic deliberately not audited).
	junk, missCount, throttled int64
	topJunk                    map[string]int64      // since the last TakeStats: source → junk datagrams
	topMiss                    map[KnockSource]int64 // since the last TakeStats: (source, credential) → wrong-port datagrams
	flagged                    []netip.Addr          // sources that reached the throttle since TakeFlagged
}

// TakeFlagged returns the sources that reached the bad-datagram throttle
// since the last call (automatic bans: a spoofable signal, never enough on
// its own).
func (v *Verifier) TakeFlagged() []netip.Addr {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := v.flagged
	v.flagged = nil
	return out
}

// KnockSource is an address that sent wrong-port datagrams naming a real
// credential (the ID is not secret; it travels in every knock).
type KnockSource struct{ Src, CredID string }

// KnockStats is the verifier's cumulative counters plus the junk and miss
// sources seen since the previous call.
type KnockStats struct {
	Junk, Misses, Throttled int64
	TopJunk                 map[string]int64
	TopMisses               map[KnockSource]int64
}

// TakeStats returns the counters and resets the top-sources tables.
func (v *Verifier) TakeStats() KnockStats {
	v.mu.Lock()
	defer v.mu.Unlock()
	s := KnockStats{Junk: v.junk, Misses: v.missCount, Throttled: v.throttled, TopJunk: v.topJunk, TopMisses: v.topMiss}
	v.topJunk, v.topMiss = nil, nil
	return s
}

// countMiss counts one wrong-port datagram for a real credential (the table is
// bounded like topJunk: past 1024 keys only known ones grow).
func (v *Verifier) countMiss(src netip.Addr, cred string) {
	v.missCount++
	if v.topMiss == nil {
		v.topMiss = map[KnockSource]int64{}
	}
	k := KnockSource{Src: src.String(), CredID: cred}
	if _, ok := v.topMiss[k]; ok || len(v.topMiss) < 1024 {
		v.topMiss[k]++
	}
}

func (v *Verifier) countJunk(src netip.Addr) {
	v.junk++
	if v.topJunk == nil {
		v.topJunk = map[string]int64{}
	}
	if _, ok := v.topJunk[src.String()]; ok || len(v.topJunk) < 1024 {
		v.topJunk[src.String()]++
	}
}

// maxMissKeys bounds the miss table. When it is full, a new key is treated
// as already burned (fail closed) — the table is never wiped, so a flood of
// spoofed sources cannot reset anyone's budget.
const maxMissKeys = 4 * maxSources

// miss counts one miss and reports whether the window is (now) burned.
func (v *Verifier) miss(k missKey) bool {
	n, ok := v.misses[k]
	if !ok && len(v.misses) >= maxMissKeys {
		return true
	}
	n++
	v.misses[k] = n
	return n > missBudget
}

// burnt reports whether k's window is burned. A key the full table could not
// track has had no recorded miss, so a matching datagram (proof of the
// secret) still counts; untracked misses themselves were refused in miss().
func (v *Verifier) burnt(k missKey) bool { return v.misses[k] > missBudget }

func (v *Verifier) init() {
	if v.progress == nil {
		v.progress = map[progKey]*knockProgress{}
		v.bad = map[netip.Addr]*badCount{}
		v.used = map[string]time.Time{}
		v.misses = map[missKey]int{}
	}
}

// parsePayload reads "rh1 <id> <i>".
func parsePayload(p string) (id string, i int, ok bool) {
	f := strings.Fields(p)
	if len(f) != 3 || f[0] != "rh1" || !ValidKnockID(f[1]) {
		return "", 0, false
	}
	n, err := strconv.Atoi(f[2])
	if err != nil || n < 0 || n >= knockSteps {
		return "", 0, false
	}
	return f[1], n, true
}

// Feed processes datagrams in order. lookup returns a credential by ID.
func (v *Verifier) Feed(ds []Datagram, lookup func(id string) (KnockCred, bool), now time.Time) []KnockResult {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.init()
	v.gc(now)
	var out []KnockResult
	for _, d := range ds {
		src, err := netip.ParseAddr(d.Src)
		if err != nil {
			continue
		}
		src = src.Unmap()
		if age := now.Sub(d.At); age > knockMaxAge || age < -5*time.Second {
			continue // stale backlog or a clock oddity: never part of a sequence
		}
		id, i, ok := parsePayload(d.Payload)
		if !ok {
			v.countJunk(src)
			v.strike(src, now)
			continue
		}
		cred, known := lookup(id)
		if !known {
			// Counted, not reported: unknown credentials cost an attacker
			// nothing, so they must not produce audit records.
			v.countJunk(src)
			v.strike(src, now)
			continue
		}
		key := progKey{src, id}
		pr := v.progress[key]
		// The expected port for this datagram. Matching it proves the sender
		// holds the secret, so it gets past the throttle: forged junk with a
		// victim's address can throttle the junk, never the real knock.
		window := KnockWindowOf(d.At)
		// The windows this datagram could belong to: for step 0 the current
		// one or the one before (clock skew); later steps, the sequence's.
		cands := []int64{window, window - 1}
		if pr != nil && i > 0 {
			window = pr.window
			cands = []int64{window}
		}
		matches := false
		if i == 0 {
			for _, cw := range cands {
				if KnockPorts(cred.Secret, id, cw, v.Base, v.Range)[0] == d.Port {
					window, matches = cw, true
					break
				}
			}
		} else {
			matches = pr != nil && pr.next == i && KnockPorts(cred.Secret, id, window, v.Base, v.Range)[i] == d.Port
		}
		if matches && v.burnt(missKey{src, id, window}) {
			continue // too many misses in this window: wait for the next one
		}
		if !matches {
			// A miss budget per (source, credential, window), throttled or not:
			// a few wrong datagrams are tolerated (forged ones cannot reset a
			// genuine sequence), but a spray burns the window after
			// missBudget misses, so finding the ports costs ~range³, not
			// ~3×range. A step-0 miss counts against both candidate windows.
			v.countMiss(src, id)
			burnedNow := false
			for _, cw := range cands {
				if v.miss(missKey{src, id, cw}) {
					burnedNow = true
				}
			}
			if burnedNow {
				delete(v.progress, key)
			}
			if b := v.bad[src]; b != nil && b.n >= badKnockLimit && now.Sub(b.since) < badKnockWin {
				v.throttled++
				continue // throttled: no strike, no result
			}
			v.strike(src, now)
			if burnedNow && pr != nil && pr.next == knockSteps-1 {
				// A known credential got two ports right, then too many wrong.
				out = append(out, KnockResult{CredID: id, Src: src, Reason: "bad_port", Window: pr.window})
			}
			continue
		}
		if i == 0 {
			if len(v.progress) >= maxSources {
				v.evictOldest()
			}
			v.progress[key] = &knockProgress{next: 1, window: window, last: d.At}
			continue
		}
		if d.At.Sub(pr.last) > knockMaxGap {
			delete(v.progress, key)
			out = append(out, KnockResult{CredID: id, Src: src, Reason: "slow", Window: pr.window})
			continue
		}
		pr.next, pr.last = i+1, d.At
		if pr.next < knockSteps {
			continue
		}
		delete(v.progress, key)
		usedKey := id + "|" + strconv.FormatInt(pr.window, 10)
		if _, seen := v.used[usedKey]; seen {
			out = append(out, KnockResult{CredID: id, Src: src, Reason: "replay", Window: pr.window})
			continue
		}
		v.used[usedKey] = now.Add(3 * KnockWindow)
		out = append(out, KnockResult{CredID: id, Src: src, OK: true, Window: pr.window})
	}
	return out
}

func (v *Verifier) strike(src netip.Addr, now time.Time) {
	b := v.bad[src]
	if b == nil || now.Sub(b.since) >= badKnockWin {
		if b == nil && len(v.bad) >= maxSources {
			for k := range v.bad { // drop an arbitrary entry: bounded memory
				delete(v.bad, k)
				break
			}
		}
		b = &badCount{since: now}
		v.bad[src] = b
	}
	b.n++
	if b.n == badKnockLimit && len(v.flagged) < 1024 {
		v.flagged = append(v.flagged, src)
	}
}

func (v *Verifier) evictOldest() {
	var oldest progKey
	var t time.Time
	for k, p := range v.progress {
		if t.IsZero() || p.last.Before(t) {
			oldest, t = k, p.last
		}
	}
	delete(v.progress, oldest)
}

func (v *Verifier) gc(now time.Time) {
	cur := KnockWindowOf(now)
	for k := range v.misses {
		if k.window < cur-2 {
			delete(v.misses, k)
		}
	}
	for k, until := range v.used {
		if now.After(until) {
			delete(v.used, k)
		}
	}
	for k, b := range v.bad {
		if now.Sub(b.since) >= badKnockWin {
			delete(v.bad, k)
		}
	}
	for k, p := range v.progress {
		if now.Sub(p.last) > 2*knockMaxGap {
			delete(v.progress, k)
		}
	}
}

// Throttled reports whether src is currently ignored (tests, status).
func (v *Verifier) Throttled(src netip.Addr, now time.Time) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	b := v.bad[src.Unmap()]
	return b != nil && b.n >= badKnockLimit && now.Sub(b.since) < badKnockWin
}
