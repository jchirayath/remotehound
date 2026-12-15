package device

// @feature:security

import (
	"testing"
	"time"
)

// @kind:unit
// The unclaimed-connection cap: 5 an hour per device and service; the ones
// beyond are counted and handed to the next signal after the hour.
func TestUnclaimedCap(t *testing.T) {
	c := &hourlyCap{m: map[string]*capWindow{}}
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	for i := 0; i < unclaimedPerHour; i++ {
		if _, ok := c.take("d/rdp", t0.Add(time.Duration(i)*time.Minute)); !ok {
			t.Fatalf("signal %d refused", i)
		}
	}
	for i := 0; i < 3; i++ {
		if _, ok := c.take("d/rdp", t0.Add(10*time.Minute)); ok {
			t.Fatal("over the cap was let through")
		}
	}
	if _, ok := c.take("d/vnc", t0.Add(10*time.Minute)); !ok {
		t.Fatal("another service shares the cap")
	}
	held, ok := c.take("d/rdp", t0.Add(61*time.Minute))
	if !ok || held != 3 {
		t.Fatalf("after the hour: ok=%v held=%d, want 3", ok, held)
	}
}
