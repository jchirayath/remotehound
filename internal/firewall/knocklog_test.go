package firewall

// @feature:firewall

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// A full per-source table refuses new sources until entries age out, sweeps
// at most once a second (not once per datagram), and takes new sources again
// once the old ones are past their window.
func TestKnockLogFullTableSweepsOncePerSecond(t *testing.T) {
	k := &KnockLog{Base: 40000, Range: 64}
	at := time.Unix(1_800_000_000, 0)
	for i := 0; i < maxRateSources; i++ {
		k.Record(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 40000, nil, at)
	}
	newSrc := func(n byte) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, n}) }
	k.Record(newSrc(1), 40000, nil, at.Add(100*time.Millisecond))
	swept := k.swept
	k.Record(newSrc(2), 40000, nil, at.Add(200*time.Millisecond))
	if k.swept != swept || len(k.perSrc) != maxRateSources {
		t.Fatalf("swept again within the second, or a new source got in (table %d)", len(k.perSrc))
	}
	k.Record(newSrc(3), 40000, nil, at.Add(srcWindow+time.Second)) // the old sources are past their window
	if _, ok := k.perSrc[newSrc(3)]; !ok || len(k.perSrc) != 1 {
		t.Fatalf("after the window: table %d, new source kept %v", len(k.perSrc), ok)
	}
}

// While an apply holds the helper's lock, /healthz answers at once with the
// last result instead of waiting (and timing out) behind it.
func TestHealthzDoesNotWaitForAnApply(t *testing.T) {
	h := &Helper{}
	h.healthAt, h.healthOK = time.Now().Add(-time.Minute), true // stale: a fresh check is due
	h.mu.Lock()                                                 // an apply in progress
	defer h.mu.Unlock()
	done := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		h.healthz(w, httptest.NewRequest("GET", "/healthz", nil))
		done <- w.Code
	}()
	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Fatalf("healthz %d during an apply, want the last answer (200)", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("healthz waited for the apply's lock")
	}
}
