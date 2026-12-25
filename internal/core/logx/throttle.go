package logx

import (
	"sync"
	"time"
)

// Throttle bounds an event a client can repeat at will (a refused tunnel
// request, a refused web-page link) to one log line or audit record per key
// per window; the rest are counted and handed back with the next one let
// through. The zero value is ready to use; every and max are the caller's
// (one Throttle per kind of event).
type Throttle struct {
	mu sync.Mutex
	m  map[string]*throttleHit
}

type throttleHit struct {
	last time.Time
	held int64 // events not let through since last
}

// Allow reports whether key may be logged at now (at most once per every),
// and how many were held back since its last one. At most max keys are
// remembered: when full, one is forgotten (map order is random), so the
// memory is bounded and a flood of new keys cannot grow it.
func (t *Throttle) Allow(key string, now time.Time, every time.Duration, max int) (bool, int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]*throttleHit{}
	}
	h, ok := t.m[key]
	if !ok {
		if len(t.m) >= max {
			for k := range t.m {
				delete(t.m, k)
				break
			}
		}
		h = &throttleHit{}
		t.m[key] = h
	}
	if !h.last.IsZero() && now.Sub(h.last) < every {
		h.held++
		return false, 0
	}
	held := h.held
	h.last, h.held = now, 0
	return true, held
}

// Len is how many keys are remembered (tests).
func (t *Throttle) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.m)
}
