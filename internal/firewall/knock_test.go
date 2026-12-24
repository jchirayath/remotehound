package firewall

// @feature:firewall

import (
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// tSecret is a test fixture (deliberately low entropy, not a real secret).
var tSecret = strings.Repeat("0123456789abcdef", 4)

const (
	tID    = "kn_ada0laptop"
	tBase  = 40000
	tRange = 1024
)

func lookupT(id string) (KnockCred, bool) {
	if id == tID {
		return KnockCred{ID: tID, Secret: tSecret}, true
	}
	return KnockCred{}, false
}

func knockAt(src string, at time.Time, w int64) []Datagram {
	ports := KnockPorts(tSecret, tID, w, tBase, tRange)
	var ds []Datagram
	for i, p := range ports {
		ds = append(ds, Datagram{Src: src, Port: p, Payload: "rh1 " + tID + " " + strconv.Itoa(i), At: at.Add(time.Duration(i) * 300 * time.Millisecond)})
	}
	return ds
}

func TestKnockPortsAreStableAndInRange(t *testing.T) {
	a := KnockPorts(tSecret, tID, 60000000, tBase, tRange)
	b := KnockPorts(tSecret, tID, 60000000, tBase, tRange)
	c := KnockPorts(tSecret, tID, 60000001, tBase, tRange)
	if a != b || a == c {
		t.Fatalf("ports %v %v %v", a, b, c)
	}
	for _, p := range a {
		if p < tBase || p >= tBase+tRange {
			t.Fatalf("port %d out of range", p)
		}
	}
}

// The shell client computes the same ports with `openssl dgst -sha256 -hmac`
// (the key is the secret's hex TEXT). Skips nothing: openssl is required.
func TestKnockPortsMatchOpenSSL(t *testing.T) {
	w := int64(60000000)
	cmd := exec.Command("openssl", "dgst", "-sha256", "-hmac", tSecret)
	cmd.Stdin = strings.NewReader("rh-knock-v1|" + tID + "|" + strconv.FormatInt(w, 10))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("openssl: %v", err)
	}
	h := strings.TrimSpace(string(out))
	h = h[strings.LastIndex(h, " ")+1:]
	want := KnockPorts(tSecret, tID, w, tBase, tRange)
	for i := 0; i < 3; i++ {
		x, _ := strconv.ParseUint(h[4*i:4*i+4], 16, 16)
		if got := tBase + int(x)%tRange; got != want[i] {
			t.Fatalf("port %d: openssl gives %d, Go %d", i, got, want[i])
		}
	}
}

func TestKnockOpensOnceAndRefusesReplay(t *testing.T) {
	v := &Verifier{Base: tBase, Range: tRange}
	now := time.Unix(1_800_000_015, 0)
	w := KnockWindowOf(now)
	res := v.Feed(knockAt("198.51.100.7", now, w), lookupT, now)
	if len(res) != 1 || !res[0].OK || res[0].Src.String() != "198.51.100.7" || res[0].CredID != tID {
		t.Fatalf("first knock: %+v", res)
	}
	// The same sequence again (a sniffed knock replayed, from anywhere) is refused.
	res = v.Feed(knockAt("203.0.113.66", now.Add(5*time.Second), w), lookupT, now.Add(5*time.Second))
	if len(res) != 1 || res[0].OK || res[0].Reason != "replay" {
		t.Fatalf("replay: %+v", res)
	}
}

func TestKnockAcceptsThePreviousWindowForClockSkew(t *testing.T) {
	v := &Verifier{Base: tBase, Range: tRange}
	now := time.Unix(1_800_000_031, 0) // just into a new window
	res := v.Feed(knockAt("198.51.100.7", now, KnockWindowOf(now)-1), lookupT, now)
	if len(res) != 1 || !res[0].OK {
		t.Fatalf("previous window: %+v", res)
	}
	res = v.Feed(knockAt("198.51.100.8", now, KnockWindowOf(now)-2), lookupT, now)
	if len(res) != 0 {
		t.Fatalf("two windows old must not open: %+v", res)
	}
}

func TestKnockWrongOrderOrPortOrSlowFails(t *testing.T) {
	now := time.Unix(1_800_000_015, 0)
	w := KnockWindowOf(now)
	good := knockAt("198.51.100.7", now, w)

	v := &Verifier{Base: tBase, Range: tRange}
	swapped := []Datagram{good[0], good[2], good[1]}
	if res := v.Feed(swapped, lookupT, now); len(res) != 0 {
		t.Fatalf("out of order opened: %+v", res)
	}

	v = &Verifier{Base: tBase, Range: tRange}
	// A wrong last port opens nothing; past the miss budget it is reported.
	wrong := good[2]
	wrong.Port = tBase + (wrong.Port-tBase+1)%tRange
	bad := append([]Datagram{}, good[0], good[1])
	for n := 0; n <= missBudget; n++ {
		bad = append(bad, wrong)
	}
	if res := v.Feed(bad, lookupT, now); len(res) != 1 || res[0].OK || res[0].Reason != "bad_port" {
		t.Fatalf("wrong last port: %+v", res)
	}
	// ...and the window is burned: even the right port no longer completes it.
	if res := v.Feed([]Datagram{good[2]}, lookupT, now); len(res) != 0 {
		t.Fatalf("burned window completed: %+v", res)
	}

	v = &Verifier{Base: tBase, Range: tRange}
	slow := append([]Datagram{}, good...)
	slow[2].At = slow[1].At.Add(11 * time.Second)
	if res := v.Feed(slow, lookupT, now.Add(12*time.Second)); len(res) != 1 || res[0].Reason != "slow" {
		t.Fatalf("slow: %+v", res)
	}

	v = &Verifier{Base: tBase, Range: tRange}
	other := knockAt("198.51.100.7", now, w)
	for i := range other {
		other[i].Payload = strings.Replace(other[i].Payload, tID, "kn_nobody000", 1)
	}
	if res := v.Feed(other, lookupT, now); len(res) != 0 {
		t.Fatalf("unknown credential produced a result (would be audited): %+v", res)
	}
}

func TestKnockSprayIsThrottled(t *testing.T) {
	v := &Verifier{Base: tBase, Range: tRange}
	now := time.Unix(1_800_000_015, 0)
	var spray []Datagram
	for p := 0; p < 50; p++ {
		spray = append(spray, Datagram{Src: "192.0.2.50", Port: tBase + p, Payload: "rh1 " + tID + " 0", At: now})
	}
	v.Feed(spray, lookupT, now)
	src := netip.MustParseAddr("192.0.2.50")
	if !v.Throttled(src, now) {
		t.Fatal("a port spray was not throttled")
	}
	// The spray named this credential, so it burned the current window for
	// this address (accepted residual: a forger who knows the address and the
	// credential ID can make one window fail). The throttle itself never
	// blocks the real device: in the next window, datagrams on the right
	// ports prove the secret and get through.
	next := now.Add(KnockWindow)
	if res := v.Feed(knockAt("192.0.2.50", next, KnockWindowOf(next)), lookupT, next); len(res) != 1 || !res[0].OK {
		t.Fatalf("genuine knock blocked by a spoofed spray: %+v", res)
	}
	if v.Throttled(src, now.Add(11*time.Minute)) {
		t.Fatal("throttle never ends")
	}
}

// Wrong-port datagrams for a real credential are counted per (source,
// credential), so the digest can say who missed: a device whose first
// datagram was lost is told apart from a stranger with a credential ID.
func TestKnockMissesAreAttributedToSourceAndCredential(t *testing.T) {
	v := &Verifier{Base: tBase, Range: tRange}
	now := time.Unix(1_800_000_015, 0)
	ds := knockAt("198.51.100.7", now, KnockWindowOf(now))
	v.Feed(ds[1:], lookupT, now) // datagram 0 lost: 1 and 2 have no sequence
	v.Feed([]Datagram{{Src: "203.0.113.9", Port: tBase, Payload: "rh1 kn_nobody000 0", At: now}}, lookupT, now)
	s := v.TakeStats()
	if s.Misses != 2 || len(s.TopMisses) != 1 || s.TopMisses[KnockSource{Src: "198.51.100.7", CredID: tID}] != 2 {
		t.Fatalf("misses %d, top %+v; want 2 from 198.51.100.7 on %s (unknown credentials are junk, not misses)", s.Misses, s.TopMisses, tID)
	}
	if s2 := v.TakeStats(); s2.TopMisses != nil || s2.Misses != 2 {
		t.Fatalf("top misses not reset per read, or the total was: %+v", s2)
	}
}

// Datagrams naming another credential (e.g. forged with the victim's
// address) cannot reset a genuine sequence in progress.
func TestForgedDatagramsCannotResetAGenuineSequence(t *testing.T) {
	v := &Verifier{Base: tBase, Range: tRange}
	now := time.Unix(1_800_000_015, 0)
	good := knockAt("198.51.100.7", now, KnockWindowOf(now))
	forged := Datagram{Src: "198.51.100.7", Port: tBase, Payload: "rh1 kn_nobody000 1", At: good[0].At.Add(100 * time.Millisecond)}
	if res := v.Feed([]Datagram{good[0], forged, good[1], good[2]}, lookupT, now); len(res) != 1 || !res[0].OK {
		t.Fatalf("forged datagram reset the sequence: %+v", res)
	}
}

// A sprayer that sends every port for each step (so the right one is always
// among them) must not find the sequence, throttled or not: any wrong
// datagram ends the sequence (security review 2026-11-29).
func TestPortSprayCannotWalkTheSequence(t *testing.T) {
	now := time.Unix(1_800_000_015, 0)
	right := KnockPorts(tSecret, tID, KnockWindowOf(now), tBase, tRange)
	for _, throttleFirst := range []bool{false, true} {
		v := &Verifier{Base: tBase, Range: tRange}
		if throttleFirst {
			var junk []Datagram
			for n := 0; n < badKnockLimit+5; n++ {
				junk = append(junk, Datagram{Src: "192.0.2.60", Port: tBase, Payload: "junk", At: now})
			}
			v.Feed(junk, lookupT, now)
		}
		var spray []Datagram
		for step := 0; step < 3; step++ {
			for p := tBase; p < tBase+tRange; p++ {
				spray = append(spray, Datagram{Src: "192.0.2.60", Port: p, Payload: "rh1 " + tID + " " + strconv.Itoa(step), At: now})
			}
			// Put the right port first so the spray cannot win by luck.
			for j, d := range spray[step*tRange:] {
				if d.Port == right[step] {
					spray[step*tRange], spray[step*tRange+j] = spray[step*tRange+j], spray[step*tRange]
					break
				}
			}
		}
		for _, r := range v.Feed(spray, lookupT, now) {
			if r.OK {
				t.Fatalf("throttled=%v: a port spray opened the address", throttleFirst)
			}
		}
	}
}

// A few forged datagrams for the victim's credential (within the miss budget)
// cannot break a genuine sequence.
func TestFewForgedMissesDoNotBreakAGenuineSequence(t *testing.T) {
	v := &Verifier{Base: tBase, Range: tRange}
	now := time.Unix(1_800_000_015, 0)
	good := knockAt("198.51.100.7", now, KnockWindowOf(now))
	forged := good[1]
	forged.Port = tBase + (forged.Port-tBase+7)%tRange
	if res := v.Feed([]Datagram{good[0], forged, forged, good[1], good[2]}, lookupT, now); len(res) != 1 || !res[0].OK {
		t.Fatalf("two forged misses broke the knock: %+v", res)
	}
}

// A full miss table fails closed: a flood of spoofed sources cannot wipe it
// and give a sprayer a fresh budget.
func TestFullMissTableFailsClosed(t *testing.T) {
	v := &Verifier{Base: tBase, Range: tRange}
	v.init()
	now := time.Unix(1_800_000_015, 0)
	w := KnockWindowOf(now)
	for n := 0; n < maxMissKeys; n++ {
		v.misses[missKey{netip.AddrFrom4([4]byte{10, byte(n >> 16), byte(n >> 8), byte(n)}), "kn_flood000", w}] = 1
	}
	k := missKey{netip.MustParseAddr("192.0.2.70"), tID, w}
	if !v.miss(k) {
		t.Fatal("an untracked miss on a full table must count as burned")
	}
	if len(v.misses) != maxMissKeys {
		t.Fatalf("table grew or was wiped: %d", len(v.misses))
	}
}

// Step-0 misses count against both candidate windows, so a sequence in the
// previous window cannot get a separate, fresh budget.
func TestStepZeroMissesCountInBothWindows(t *testing.T) {
	v := &Verifier{Base: tBase, Range: tRange}
	now := time.Unix(1_800_000_031, 0) // early in window w; w-1 still accepted
	w := KnockWindowOf(now)
	var junk []Datagram
	for n := 0; n <= missBudget; n++ {
		junk = append(junk, Datagram{Src: "192.0.2.80", Port: tBase + 1000 + n, Payload: "rh1 " + tID + " 0", At: now})
	}
	v.Feed(junk, lookupT, now)
	for _, cw := range []int64{w, w - 1} {
		if !v.burnt(missKey{netip.MustParseAddr("192.0.2.80"), tID, cw}) {
			t.Fatalf("window %d not burned by step-0 misses", cw)
		}
	}
}

// A backlog re-read after a restart (old datagrams) never opens anything.
func TestStaleDatagramsAreIgnored(t *testing.T) {
	v := &Verifier{Base: tBase, Range: tRange}
	then := time.Unix(1_800_000_015, 0)
	if res := v.Feed(knockAt("198.51.100.7", then, KnockWindowOf(then)), lookupT, then.Add(5*time.Minute)); len(res) != 0 {
		t.Fatalf("stale knock opened: %+v", res)
	}
}

func TestPayloadParsing(t *testing.T) {
	for _, bad := range []string{"", "rh1", "rh2 " + tID + " 0", "rh1 " + tID + " 3", "rh1 " + tID + " -1", "rh1 KN_X 0", "rh1 " + tID + " 0 extra"} {
		if _, _, ok := parsePayload(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	if id, i, ok := parsePayload("rh1 " + tID + " 2"); !ok || id != tID || i != 2 {
		t.Fatal("valid payload refused")
	}
}

// RH_KNOCK_PORTS: empty is off; otherwise LOW-HIGH, unprivileged, within
// 65535, and holding 64 to 4096 ports.
func TestParsePortRange(t *testing.T) {
	for _, c := range []struct {
		in        string
		base, rng int
		ok        bool
	}{
		{"", 0, 0, true},
		{"   ", 0, 0, true},
		{"40000-41023", 40000, 1024, true},
		{" 40000-40063 ", 40000, 64, true}, // the fewest
		{"1024-5119", 1024, 4096, true},    // the most, from the lowest port
		{"61440-65535", 61440, 4096, true}, // up to the highest port
		{"40000", 0, 0, false},             // no dash
		{"40000:41023", 0, 0, false},       // wrong separator
		{"40000-", 0, 0, false},            // no high
		{"-41023", 0, 0, false},            // no low
		{"a-b", 0, 0, false},               // not numbers
		{"1023-2000", 0, 0, false},         // low under 1024
		{"65000-65536", 0, 0, false},       // high over 65535
		{"41023-40000", 0, 0, false},       // high under low
		{"40000-40062", 0, 0, false},       // 63 ports
		{"40000-40000", 0, 0, false},       // one port
		{"40000-44096", 0, 0, false},       // 4097 ports
		{"40000-41023-42000", 0, 0, false}, // two dashes
	} {
		base, rng, err := ParsePortRange(c.in)
		if (err == nil) != c.ok || base != c.base || rng != c.rng {
			t.Errorf("ParsePortRange(%q) = %d, %d, %v; want %d, %d, ok=%v", c.in, base, rng, err, c.base, c.rng, c.ok)
		}
	}
}
