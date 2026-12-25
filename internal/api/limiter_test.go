package api

// @feature:auth

import (
	"fmt"
	"testing"

	"github.com/jchirayath/remotehound/internal/core/ids"
)

// A full table never refuses a new client (THREAT_MODEL D2): it makes room,
// and stays at its cap.
func TestLimiterFullTableAdmitsNewClients(t *testing.T) {
	l := newLimiter(30, 10)
	for i := 0; i < limiterMax; i++ {
		l.allow(fmt.Sprintf("198.51.%d.%d", i/256, i%256)) // all active: none idle
	}
	if !l.allow("203.0.113.9") {
		t.Fatal("a new client was refused because the table was full")
	}
	if len(l.buckets) > limiterMax {
		t.Fatalf("table grew to %d, cap %d", len(l.buckets), limiterMax)
	}
}

// One IPv6 /48 shares netShare clients' allowance: spreading requests over
// its /64s does not multiply it, and another /48 is not affected.
func TestLimiterCapsAnIPv6Site(t *testing.T) {
	l := newLimiter(30, 10)
	ok := 0
	for i := 0; i < 1000; i++ {
		ip := fmt.Sprintf("2001:db8:1:%x::1", i) // 1000 /64s of one /48
		if l.allowIn(ids.ClientKey(ip), ids.ClientNetKey(ip)) {
			ok++
		}
	}
	if want := 10 * netShare; ok > want+1 || ok < want-1 {
		t.Fatalf("one /48 got %d requests through, want about %d", ok, want)
	}
	other := "2001:db8:2::1" // another /48
	if !l.allowIn(ids.ClientKey(other), ids.ClientNetKey(other)) {
		t.Fatal("another /48 was limited by the first")
	}
	v4 := "192.0.2.1"
	if ids.ClientNetKey(v4) != "" || !l.allowIn(ids.ClientKey(v4), ids.ClientNetKey(v4)) {
		t.Fatal("IPv4 clients have no network cap")
	}
}

// A /64 that floods is refused by its own bucket without draining the /48's
// shared allowance: its neighbor in the same /48 still gets through.
func TestLimiterRefusedClientDoesNotDrainItsSite(t *testing.T) {
	l := newLimiter(30, 10)
	noisy, quiet := "2001:db8:5:1::1", "2001:db8:5:2::1"
	for i := 0; i < 500; i++ {
		l.allowIn(ids.ClientKey(noisy), ids.ClientNetKey(noisy))
	}
	for i := 0; i < 10; i++ {
		if !l.allowIn(ids.ClientKey(quiet), ids.ClientNetKey(quiet)) {
			t.Fatalf("request %d of a quiet /64 refused after a neighbor flooded", i+1)
		}
	}
	if got := l.nets[ids.ClientNetKey(noisy)].tokens; got < float64(10*netShare-20-1) {
		t.Fatalf("shared bucket at %.0f: refused requests were charged to it", got)
	}
}
