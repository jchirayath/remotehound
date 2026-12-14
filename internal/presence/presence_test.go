package presence

// @feature:device-alerts

import (
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

// fakeClock fires due callbacks synchronously from Advance.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	c       *fakeClock
	at      time.Time
	f       func()
	stopped bool
}

func (t *fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	was := !t.stopped
	t.stopped = true
	return was
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }

func (c *fakeClock) AfterFunc(d time.Duration, f func()) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c: c, at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	end := c.now.Add(d)
	c.mu.Unlock()
	for {
		c.mu.Lock()
		sort.SliceStable(c.timers, func(i, j int) bool { return c.timers[i].at.Before(c.timers[j].at) })
		var next *fakeTimer
		for _, t := range c.timers {
			if !t.stopped && !t.at.After(end) {
				next = t
				break
			}
		}
		if next == nil {
			c.now = end
			c.mu.Unlock()
			return
		}
		next.stopped = true
		c.now = next.at
		c.mu.Unlock()
		next.f()
	}
}

type rig struct {
	t      *testing.T
	w      *Watcher
	c      *fakeClock
	st     *store.FileStore
	mu     sync.Mutex
	live   map[string]bool
	events []audit.Event
}

const dev = "dev_ada"

// newRig: one active device with both switches on, seen 1 h before t0.
func newRig(t *testing.T, edit func(d *model.Device)) *rig {
	t.Helper()
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	st, err := store.Open(dir, func(s *model.State) {
		s.Settings = model.DefaultSettings("https://rh.example.com", "rh.example.com", 2222)
		d := &model.Device{Meta: model.Meta{ID: dev, Version: 1}, Name: "Ada laptop", Status: model.DeviceActive,
			NotifyOnline: true, NotifyOffline: true, LastSeenAt: t0.Add(-time.Hour)}
		if edit != nil {
			edit(d)
		}
		s.Devices[dev] = d
	})
	if err != nil {
		t.Fatal(err)
	}
	aud, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })
	r := &rig{t: t, c: &fakeClock{now: t0}, st: st, live: map[string]bool{}}
	aud.Subscribe(func(e audit.Event) { r.mu.Lock(); r.events = append(r.events, e); r.mu.Unlock() })
	r.w = &Watcher{Store: st, Audit: aud, Clock: r.c, Online: func(id string) bool { r.mu.Lock(); defer r.mu.Unlock(); return r.live[id] }}
	return r
}

func (r *rig) up() {
	var prev time.Time
	r.st.View(func(s *model.State) { prev = s.Devices[dev].LastSeenAt })
	_ = r.st.Update(func(s *model.State) error { s.Devices[dev].LastSeenAt = r.c.Now(); return nil })
	r.mu.Lock()
	r.live[dev] = true
	r.mu.Unlock()
	r.w.Connected(dev, prev)
}

func (r *rig) down() {
	_ = r.st.Update(func(s *model.State) error { s.Devices[dev].LastSeenAt = r.c.Now(); return nil })
	r.mu.Lock()
	r.live[dev] = false
	r.mu.Unlock()
	r.w.Disconnected(dev)
}

func (r *rig) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, e := range r.events {
		out = append(out, e.Event)
	}
	return out
}

func (r *rig) want(evs ...string) {
	r.t.Helper()
	got := r.got()
	if len(got) != len(evs) {
		r.t.Fatalf("notices = %v, want %v", got, evs)
	}
	for i := range evs {
		if got[i] != evs[i] {
			r.t.Fatalf("notices = %v, want %v", got, evs)
		}
	}
}

// startSettled starts the watcher and lets the grace period pass with the
// device online (seen connecting during the grace period).
func startSettled(r *rig) {
	r.w.Start()
	r.up()
	r.c.Advance(11 * time.Minute)
}

func TestOfflineFiresOnlyAfterTheThreshold(t *testing.T) {
	r := newRig(t, nil)
	startSettled(r)
	r.want()
	r.down()
	r.c.Advance(9 * time.Minute)
	r.want()
	r.c.Advance(time.Minute)
	r.want(EventOffline)
	r.mu.Lock()
	e := r.events[0]
	r.mu.Unlock()
	if e.Resource != "device:"+dev || e.Attrs["offline_since"] == nil || e.Outcome != audit.Success {
		t.Fatalf("event: %+v", e)
	}
	r.c.Advance(time.Hour)
	r.want(EventOffline) // once per offline period
}

func TestReconnectBeforeTheThresholdCancelsOffline(t *testing.T) {
	r := newRig(t, nil)
	startSettled(r)
	r.down()
	r.c.Advance(4 * time.Minute)
	r.up() // back after 4 min: under both thresholds
	r.c.Advance(time.Hour)
	r.want()
}

func TestOnlineNeedsTheDeviceToHaveBeenOfflineLongEnough(t *testing.T) {
	r := newRig(t, func(d *model.Device) { d.NotifyOffline = false })
	startSettled(r)
	r.down()
	r.c.Advance(3 * time.Minute)
	r.up() // offline 3 min < 5
	r.want()
	r.down()
	r.c.Advance(6 * time.Minute)
	r.up() // offline 6 min >= 5
	r.want(EventOnline)
	r.mu.Lock()
	m := r.events[0].Attrs["offline_minutes"]
	r.mu.Unlock()
	if m != float64(6) && m != 6 {
		t.Fatalf("offline_minutes = %v", m)
	}
}

func TestFlappingIsCappedByTheCooldown(t *testing.T) {
	r := newRig(t, nil)
	startSettled(r)
	cycle := func() { // offline 12 min, online 3 min: 15-minute cycles
		r.down()
		r.c.Advance(12 * time.Minute)
		r.up()
		r.c.Advance(3 * time.Minute)
	}
	cycle()
	cycle()
	// Two full cycles in 30 minutes: one notice of each kind.
	r.want(EventOffline, EventOnline)
	cycle() // 30 minutes after the first pair: allowed again
	r.want(EventOffline, EventOnline, EventOffline, EventOnline)
}

func TestFirstConnectionAfterEnrollmentIsNotAnnounced(t *testing.T) {
	r := newRig(t, func(d *model.Device) { d.LastSeenAt = time.Time{} })
	r.w.Start()
	r.c.Advance(20 * time.Minute) // past the grace period
	r.up()
	r.want()
}

func TestSwitchesOffMeansNoNotices(t *testing.T) {
	r := newRig(t, func(d *model.Device) { d.NotifyOnline, d.NotifyOffline = false, false })
	startSettled(r)
	r.down()
	r.c.Advance(20 * time.Minute)
	r.up()
	r.want()
	// A disabled device (its tunnel was kicked) is not announced either.
	_ = r.st.Update(func(s *model.State) error {
		d := s.Devices[dev]
		d.NotifyOnline, d.NotifyOffline, d.Status = true, true, model.DeviceDisabled
		return nil
	})
	r.down()
	r.c.Advance(20 * time.Minute)
	r.want()
}

// A deploy: every tunnel reconnects within the grace period. Nothing is sent.
func TestRestartReconnectStormIsQuiet(t *testing.T) {
	r := newRig(t, func(d *model.Device) { d.LastSeenAt = time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC) }) // stale (crash)
	r.w.Start()
	r.c.Advance(time.Minute)
	r.up()
	r.c.Advance(time.Hour)
	r.want()
}

// After the grace period, a device this process never saw comes online after
// a long absence: announced, with its persisted last-seen time.
func TestOnlineAfterGraceUsesLastSeen(t *testing.T) {
	r := newRig(t, func(d *model.Device) { d.LastSeenAt = time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC) })
	r.w.Start()
	r.c.Advance(30 * time.Minute)
	r.up()
	r.want(EventOnline)
}

// A device online before the restart that never comes back gets one
// "went offline" when the grace period ends; a second restart does not repeat it.
func TestRestartDeviceThatDoesNotReturn(t *testing.T) {
	r := newRig(t, func(d *model.Device) { d.LastSeenAt = time.Date(2026, 12, 1, 11, 59, 0, 0, time.UTC) }) // closed at shutdown
	r.w.Start()
	r.c.Advance(9 * time.Minute)
	r.want()
	r.c.Advance(time.Minute)
	r.want(EventOffline)
	r.mu.Lock()
	after := r.events[0].Attrs["after_restart"]
	r.mu.Unlock()
	if after != true {
		t.Fatalf("after_restart = %v", after)
	}
	r.w.Stop()

	w2 := &Watcher{Store: r.st, Audit: r.w.Audit, Clock: r.c, Online: r.w.Online}
	w2.Start()
	r.c.Advance(time.Hour)
	r.want(EventOffline)
}

// Devices long gone before the start are not announced at the end of grace.
func TestRestartIgnoresLongDeadDevices(t *testing.T) {
	r := newRig(t, func(d *model.Device) { d.LastSeenAt = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC) })
	r.w.Start()
	r.c.Advance(time.Hour)
	r.want()
}

func TestStopCancelsPendingNotices(t *testing.T) {
	r := newRig(t, nil)
	startSettled(r)
	r.w.Stop()
	r.down() // the tunnels closing at shutdown
	r.c.Advance(time.Hour)
	r.want()
}

// A Disconnected that arrives after a newer tunnel took over is ignored, and
// a replacing login without a disconnect is not "came online".
func TestReplacedTunnelIsNotAPresenceChange(t *testing.T) {
	r := newRig(t, nil)
	startSettled(r)
	r.c.Advance(20 * time.Minute)
	r.up()                // replaces the live tunnel
	r.w.Disconnected(dev) // the old tunnel's late close; live is still true
	r.w.mu.Lock()
	st := r.w.devs[dev]
	still := st != nil && st.online && st.timer == nil
	r.w.mu.Unlock()
	if !still {
		t.Fatal("a late Disconnected changed the state of a device that is online")
	}
	r.c.Advance(time.Hour)
	r.want()
}

// Disconnected reads the tunnel's view under the watcher's lock: a Connected
// cannot slip in between the check and the state change.
func TestDisconnectedChecksPresenceUnderTheLock(t *testing.T) {
	r := newRig(t, nil)
	startSettled(r)
	locked := false
	r.w.Online = func(string) bool {
		locked = !r.w.mu.TryLock() // held by Disconnected: TryLock fails
		if !locked {
			r.w.mu.Unlock()
		}
		return false
	}
	r.w.Disconnected(dev)
	if !locked {
		t.Fatal("Disconnected checked presence without holding the watcher's lock")
	}
}

// A deleted device is forgotten once its pending notice finds it gone.
func TestDeletedDeviceIsForgotten(t *testing.T) {
	r := newRig(t, nil)
	startSettled(r)
	r.down()
	_ = r.st.Update(func(s *model.State) error { delete(s.Devices, dev); return nil })
	r.c.Advance(time.Hour)
	r.want()
	r.w.mu.Lock()
	n := len(r.w.devs)
	r.w.mu.Unlock()
	if n != 0 {
		t.Fatalf("watcher still follows %d devices", n)
	}
}
