package integration

// Enrollment code lifetime: up to 24 hours, or up to 7 days while automatic
// bans are on (THREAT_MODEL S5a). The default lifetime from Settings is held
// to the same limit when a code is made.
//
// @kind:integration
// @feature:enroll @feature:settings

import (
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/enroll"
	"github.com/jchirayath/remotehound/internal/model"
)

func setAutoBan(t *testing.T, h *harness, on bool, defaultTTL int) {
	t.Helper()
	if err := h.app.Store.Update(func(s *model.State) error {
		s.Settings.FirewallAutoBan = on
		if defaultTTL > 0 {
			s.Settings.EnrollmentTTLMinutes = defaultTTL
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func codeLifetime(t *testing.T, h *harness, body map[string]any) time.Duration {
	t.Helper()
	var enr struct {
		Data struct {
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"data"`
	}
	h.do("POST", "/api/v1/enrollments", body, 201, &enr)
	return time.Until(enr.Data.ExpiresAt)
}

func TestEnrollCodeOver24HoursNeedsAutoBans(t *testing.T) {
	h, _ := startWithFirewallBehindProxy(t, nil)
	setAutoBan(t, h, false, 0)

	// Denied path: bans off, so more than 24 hours is refused and no code is made.
	st, body := h.call("POST", "/api/v1/enrollments", map[string]any{"name": "pc", "ttl_minutes": enroll.CodeMaxMinutes + 1})
	if st != 400 || code(body) != "VALIDATION_FAILED" {
		t.Fatalf("bans off, 1441 minutes: %d %v", st, body)
	}
	if n := countEnrollments(h); n != 0 {
		t.Fatalf("a refused code was stored (%d)", n)
	}
	if d := codeLifetime(t, h, map[string]any{"name": "pc", "ttl_minutes": enroll.CodeMaxMinutes}); d < 23*time.Hour || d > 24*time.Hour {
		t.Fatalf("24 hours with bans off: lifetime %v", d)
	}

	// Bans on: up to 7 days, never more.
	setAutoBan(t, h, true, 0)
	if d := codeLifetime(t, h, map[string]any{"name": "pc", "ttl_minutes": enroll.CodeMaxMinutesWithBans}); d < 7*24*time.Hour-time.Hour || d > 7*24*time.Hour {
		t.Fatalf("7 days with bans on: lifetime %v", d)
	}
	if st, body := h.call("POST", "/api/v1/enrollments", map[string]any{"name": "pc", "ttl_minutes": enroll.CodeMaxMinutesWithBans + 1}); st != 400 || code(body) != "VALIDATION_FAILED" {
		t.Fatalf("bans on, over 7 days: %d %v", st, body)
	}
}

func TestEnrollDefaultLifetimeHeldToLimit(t *testing.T) {
	h, _ := startWithFirewallBehindProxy(t, nil)
	// A 7-day default set while bans were on, then bans turned off: new codes last 24 hours.
	setAutoBan(t, h, false, enroll.CodeMaxMinutesWithBans)
	if d := codeLifetime(t, h, map[string]any{"name": "pc"}); d > 24*time.Hour {
		t.Fatalf("default with bans off: lifetime %v, want at most 24 h", d)
	}
	setAutoBan(t, h, true, 0)
	if d := codeLifetime(t, h, map[string]any{"name": "pc"}); d < 7*24*time.Hour-time.Hour {
		t.Fatalf("default with bans on: lifetime %v, want 7 days", d)
	}
}

func TestSettingsEnrollmentTTLUpTo7Days(t *testing.T) {
	h := start(t)
	for _, c := range []struct {
		v    int
		want int
	}{{enroll.CodeMaxMinutesWithBans, 200}, {enroll.CodeMaxMinutesWithBans + 1, 400}} {
		_, cur := h.call("GET", "/api/v1/settings", nil)
		etag, _ := cur["data"].(map[string]any)["etag"].(string)
		if st, body := h.call("PATCH", "/api/v1/settings", map[string]any{"enrollment_ttl_minutes": c.v}, "If-Match", etag); st != c.want {
			t.Fatalf("enrollment_ttl_minutes=%d: %d %v", c.v, st, body)
		}
	}
}

func countEnrollments(h *harness) int {
	n := 0
	h.app.Store.View(func(s *model.State) { n = len(s.Enrollments) })
	return n
}

// Denied path: the setting alone enforces nothing. With bans on but no
// firewall helper to apply them, codes stay at 24 hours.
func TestEnrollSevenDaysNeedsAFirewallHelper(t *testing.T) {
	h := start(t) // no rh-firewall helper
	setAutoBan(t, h, true, enroll.CodeMaxMinutesWithBans)
	st, body := h.call("POST", "/api/v1/enrollments", map[string]any{"name": "pc", "ttl_minutes": enroll.CodeMaxMinutesWithBans})
	if st != 400 || code(body) != "VALIDATION_FAILED" {
		t.Fatalf("bans on without a helper, 7 days: %d %v", st, body)
	}
	if d := codeLifetime(t, h, map[string]any{"name": "pc"}); d > 24*time.Hour {
		t.Fatalf("default without a helper: lifetime %v, want at most 24 h", d)
	}
}
