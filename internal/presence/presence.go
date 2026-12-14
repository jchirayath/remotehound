// Package presence turns tunnel presence into "device came online" / "device
// went offline" notices for devices whose alert switches are on
// (Device.NotifyOnline / NotifyOffline).
//
// It is the one place that decides whether a presence change is worth a
// notice; delivery is the notifier's (ADR-0008): a notice is the audit event
// device.came_online or device.went_offline, which notify.OnAudit queues under
// the category device_status with the usual hourly cap and digest overflow.
//
// Rules (Settings alert_online_after_minutes, default 5, and
// alert_offline_after_minutes, default 10):
//   - "went offline" fires only once the tunnel has stayed down for the
//     offline threshold; a reconnect before that cancels it.
//   - "came online" fires only if the device had been offline at least the
//     online threshold. A device that never connected before (the first login
//     after enrollment) does not count.
//   - At most one notice per direction per device per Cooldown (persisted on
//     the device, so a restart does not reset it).
//   - After a server start, for the offline threshold (the grace period),
//     reconnecting devices this process has not seen go offline are not
//     announced: a deploy drops every tunnel and they all reconnect. When the
//     grace period ends, watched devices that were seen shortly before the
//     start and have not come back get one "went offline" notice, unless one
//     was already sent for that offline period.
//
// Presence events come from internal/device (the tunnel hooks); timing goes
// through Clock so the tests drive it with a fake one.
package presence

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

// Cooldown is the shortest gap between two notices of the same direction for
// one device. The thresholds already absorb short drops; this caps a device
// that keeps cycling with longer gaps (a laptop that sleeps every quarter of
// an hour) at two notices an hour per direction. It is a noise guard, not a
// policy choice, so it is a constant rather than another Setting; the
// notifier's own device_status budget (10 an hour) still bounds a whole fleet.
const Cooldown = 30 * time.Minute

// Audit events (the notifier formats them; docs/OBSERVABILITY.md).
const (
	EventOnline  = "device.came_online"
	EventOffline = "device.went_offline"
)

// Timer is a pending callback (time.Timer satisfies it).
type Timer interface{ Stop() bool }

// Clock is time for the watcher; nil means the real clock.
type Clock interface {
	Now() time.Time
	AfterFunc(d time.Duration, f func()) Timer
}

type realClock struct{}

func (realClock) Now() time.Time                            { return time.Now() }
func (realClock) AfterFunc(d time.Duration, f func()) Timer { return time.AfterFunc(d, f) }

// Watcher follows presence and raises the notices. Safe for concurrent use.
type Watcher struct {
	Store  store.Store
	Audit  *audit.Log
	Online func(deviceID string) bool // the tunnel's live view
	Clock  Clock

	mu      sync.Mutex
	started time.Time
	grace   time.Duration
	devs    map[string]*devState
	graceT  Timer
	running bool // between Start and Stop; events outside it are ignored
}

// devState is what this process has seen of one device.
type devState struct {
	online bool
	offAt  time.Time // when it went offline (zero while online)
	gen    int       // bumped on every event: a stale offline timer does nothing
	timer  Timer
}

func (w *Watcher) clock() Clock {
	if w.Clock != nil {
		return w.Clock
	}
	return realClock{}
}

func (w *Watcher) online(id string) bool { return w.Online != nil && w.Online(id) }

// thresholds reads the two Settings (defaults when unset).
func (w *Watcher) thresholds() (onAfter, offAfter time.Duration) {
	on, off := 5, 10
	w.Store.View(func(s *model.State) {
		if s.Settings.AlertOnlineAfterMinutes > 0 {
			on = s.Settings.AlertOnlineAfterMinutes
		}
		if s.Settings.AlertOfflineAfterMinutes > 0 {
			off = s.Settings.AlertOfflineAfterMinutes
		}
	})
	return time.Duration(on) * time.Minute, time.Duration(off) * time.Minute
}

// Start begins the grace period. Call once, before tunnels are served.
func (w *Watcher) Start() {
	_, off := w.thresholds()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.started, w.grace, w.running = w.clock().Now(), off, true
	if w.devs == nil {
		w.devs = map[string]*devState{}
	}
	w.graceT = w.clock().AfterFunc(off, w.afterGrace)
}

// Stop cancels every pending notice (shutdown: the tunnels closing as the
// process stops are not devices going offline).
func (w *Watcher) Stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.running = false
	if w.graceT != nil {
		w.graceT.Stop()
	}
	for _, st := range w.devs {
		if st.timer != nil {
			st.timer.Stop()
		}
	}
}

func (w *Watcher) state(id string) (*devState, bool) {
	if w.devs == nil {
		w.devs = map[string]*devState{}
	}
	st, ok := w.devs[id]
	if !ok {
		st = &devState{}
		w.devs[id] = st
	}
	return st, ok
}

// Connected: the device's tunnel logged in. prevSeen is the device's
// LastSeenAt before this login (zero: it never connected).
func (w *Watcher) Connected(id string, prevSeen time.Time) {
	now := w.clock().Now()
	w.mu.Lock()
	if !w.running {
		w.mu.Unlock()
		return
	}
	st, known := w.state(id)
	wasOnline, offAt := st.online, st.offAt
	st.online, st.offAt = true, time.Time{}
	st.gen++
	if st.timer != nil {
		st.timer.Stop() // back before the offline threshold: no "went offline"
		st.timer = nil
	}
	inGrace := now.Before(w.started.Add(w.grace))
	w.mu.Unlock()

	if known && wasOnline {
		return // a new tunnel replaced a live one: it never went offline
	}
	since := offAt
	if !known {
		if inGrace {
			return // the reconnect storm after a start
		}
		since = prevSeen // offline since before this process saw it
	}
	if since.IsZero() {
		return // the first connection after enrollment
	}
	onAfter, _ := w.thresholds()
	if now.Sub(since) < onAfter {
		return
	}
	w.send(id, true, since, now, false)
}

// Disconnected: the device's current tunnel closed.
func (w *Watcher) Disconnected(id string) {
	_, offAfter := w.thresholds()
	now := w.clock().Now()
	w.mu.Lock()
	defer w.mu.Unlock()
	// Checked under w.mu, so a Connected for a newer tunnel is either already
	// recorded (and online is true here) or comes after and corrects the state.
	// (Lock order: w.mu, then the tunnel's lock inside Online; the tunnel never
	// calls into the watcher while holding its lock.)
	if !w.running || w.online(id) {
		return // a newer tunnel already took over (it closed the old one)
	}
	st, _ := w.state(id)
	st.online, st.offAt = false, now
	st.gen++
	gen := st.gen
	if st.timer != nil {
		st.timer.Stop()
	}
	st.timer = w.clock().AfterFunc(offAfter, func() { w.fireOffline(id, gen, now) })
}

// forget drops what this process knows of a device (it was deleted), so the
// map does not keep every device ever seen.
func (w *Watcher) forget(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if st := w.devs[id]; st != nil {
		if st.timer != nil {
			st.timer.Stop()
		}
		delete(w.devs, id)
	}
}

func (w *Watcher) fireOffline(id string, gen int, since time.Time) {
	w.mu.Lock()
	st := w.devs[id]
	if !w.running || st == nil || st.gen != gen {
		w.mu.Unlock()
		return
	}
	st.timer = nil
	w.mu.Unlock()
	if w.online(id) {
		return
	}
	w.send(id, false, since, w.clock().Now(), false)
}

// afterGrace: watched devices that were around just before the start and
// have not reconnected get their "went offline" notice now.
func (w *Watcher) afterGrace() {
	w.mu.Lock()
	if !w.running {
		w.mu.Unlock()
		return
	}
	seen := make(map[string]bool, len(w.devs))
	for id := range w.devs {
		seen[id] = true
	}
	from := w.started.Add(-2 * w.grace)
	w.mu.Unlock()

	type cand struct {
		id    string
		since time.Time
	}
	var cs []cand
	w.Store.View(func(s *model.State) {
		for id, d := range s.Devices {
			if seen[id] || !d.NotifyOffline || d.Status != model.DeviceActive || d.LastSeenAt.IsZero() || d.LastSeenAt.Before(from) {
				continue
			}
			if d.OfflineAlertedAt != nil && !d.OfflineAlertedAt.Before(d.LastSeenAt) {
				continue // already told for this offline period (before the restart)
			}
			cs = append(cs, cand{id, d.LastSeenAt})
		}
	})
	now := w.clock().Now()
	for _, c := range cs {
		if !w.online(c.id) {
			w.send(c.id, false, c.since, now, true)
		}
	}
}

// send records one notice if the device still wants it and is out of its
// cooldown. The check and the bookkeeping are one store transaction, so two
// racing events cannot both send.
func (w *Watcher) send(id string, online bool, since, now time.Time, afterRestart bool) {
	sent, gone := false, false
	_ = w.Store.Update(func(s *model.State) error {
		d, ok := s.Devices[id]
		gone = !ok
		if !ok || d.Status != model.DeviceActive {
			return nil
		}
		last := &d.OfflineAlertedAt
		want := d.NotifyOffline
		if online {
			last, want = &d.OnlineAlertedAt, d.NotifyOnline
		}
		if !want || (*last != nil && now.Sub(**last) < Cooldown) {
			return nil
		}
		t := now.UTC()
		*last, sent = &t, true
		return nil
	})
	if gone {
		w.forget(id) // a deleted device: nothing more to follow
	}
	if !sent {
		return
	}
	event, dir := EventOffline, "offline"
	attrs := map[string]any{"device_id": id, "offline_since": since.UTC().Format(time.RFC3339)}
	if online {
		event, dir = EventOnline, "online"
		attrs["offline_minutes"] = int(now.Sub(since) / time.Minute)
	} else if afterRestart {
		attrs["after_restart"] = true
	}
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: id})
	w.Audit.Record(ctx, event, audit.Success, "device:"+id, attrs)
	metrics.Default.Inc("remotehound_presence_alerts_total", "Device online/offline notices raised, by direction.", "direction", dir)
	logx.L().DebugContext(ctx, "Presence notice raised", logx.Event("presence.alert"), slog.String("app.direction", dir))
}
