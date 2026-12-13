// Package connections keeps each device's connection history: when its tunnel
// connected, when it closed and why (ADR-0016). The timelines and uptime
// figures in the console are computed from it (timeline.go).
//
// Contract:
//   - Recorder is the only writer. internal/device feeds it from the tunnel
//     hooks; the connection-history job calls Beat every minute.
//   - Records live beside state.json in the shared blob store (store.Blobs),
//     one value per device, because the state document is rewritten on every
//     change. Deleting a device deletes its history; Purge applies the
//     connection_retention_days setting.
//   - The server's own running times are recorded too. A time when RemoteHound
//     was not running is "unknown", never "offline": a deploy drops every
//     tunnel, and that says nothing about the devices.
//   - Recording is best effort: a failed write is logged and counted, and
//     never refuses or drops a tunnel.
//   - One device's file is written at most about once a minute: a device that
//     reconnects in a loop is kept in memory in between, and the heartbeat
//     writes it. A crash loses at most that minute.
//
// Connects are audited by internal/device (device.connect_tunnel) and closes
// logged by internal/tunnel (tunnel.close); nothing is logged twice here.
package connections

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

// JobName is the job that calls Beat.
const JobName = "connection-history"

const (
	nsDevices = "connections" // one value per device ID
	nsServer  = "server-runs"
	runsID    = "runs"

	// maxRecords bounds one device's history whatever its retention (a device
	// that reconnects in a loop); the oldest go first and the timeline then
	// starts after them. 5,000 is 55 connections a day for 90 days.
	maxRecords = 5000
	maxRuns    = 2000
	// maxVersion bounds the client version a device reports about itself.
	maxVersion = 64
	// settle: a tunnel that just closed still has its own hook on the way, and
	// one that just opened has not reported in yet; Beat leaves both alone.
	settle = time.Minute
)

// Why a connection ended. The console maps these to words.
const (
	ReasonDisconnected  = "disconnected"   // the device or the network closed it
	ReasonKeepaliveLost = "keepalive_lost" // the device stopped answering
	ReasonReplaced      = "replaced"       // a newer connection of the device took over
	ReasonReconnect     = "reconnect"      // someone asked the device to reconnect
	ReasonRevoked       = "revoked"        // the device was disabled
	ReasonServerStopped = "server_stopped" // RemoteHound stopped or restarted
)

// reasonOf maps the tunnel server's close reasons to the stored ones.
func reasonOf(tunnel string) string {
	switch tunnel {
	case "keepalive lost":
		return ReasonKeepaliveLost
	case "replaced", "old key after install":
		return ReasonReplaced
	case "reconnect":
		return ReasonReconnect
	case "revoked":
		return ReasonRevoked
	case "shutdown":
		return ReasonServerStopped
	}
	return ReasonDisconnected
}

// record is one connection as stored (short keys: thousands per file).
type record struct {
	ID      string    `json:"id"`
	Start   time.Time `json:"s"`
	End     time.Time `json:"e,omitzero"` // zero: still open
	Reason  string    `json:"r,omitempty"`
	Addr    string    `json:"ip,omitempty"`
	Version string    `json:"v,omitempty"`
}

// history is one device's value: connections oldest first, at most the last open.
type history struct {
	// From: nothing before it is known (older records were dropped by the size
	// limit, or the value was unreadable). Zero: no such limit.
	From  time.Time `json:"from,omitzero"`
	Conns []record  `json:"conns"`
}

// finish closes the open record, if there is one.
func (h *history) finish(at time.Time, reason string) bool {
	n := len(h.Conns)
	if n == 0 || !h.Conns[n-1].End.IsZero() {
		return false
	}
	c := &h.Conns[n-1]
	c.End, c.Reason = later(c.Start, at), reason
	return true
}

// run is one time RemoteHound was running. Alive is its last heartbeat: after
// a crash (no End) it is the last moment known to be up.
type run struct {
	Start time.Time `json:"s"`
	Alive time.Time `json:"a"`
	End   time.Time `json:"e,omitzero"`
}

// Live is one live tunnel, as the tunnel server sees it.
type Live struct {
	DeviceID, RemoteAddress, ClientVersion string
	Since                                  time.Time
}

// Recorder writes and reads the history. Safe for concurrent use.
type Recorder struct {
	Store  store.Store
	Blobs  *store.Blobs
	Online func(deviceID string) bool      // the tunnel's live view
	GoneAt func(deviceID string) time.Time // when the live tunnel was last removed
	Live   func() []Live                   // every live tunnel
	Now    func() time.Time                // nil = time.Now (tests move it)

	// mu serialises every read-modify-write. Lock order: mu, then the store's
	// or the tunnel's own lock (neither calls in here while holding it).
	mu      sync.Mutex
	running bool // between Start and Stopping; logins outside it are ignored
	runs    []run
	openIDs map[string]bool // devices with an open record
	// pending: histories newer than their file; written: when a file was last
	// written. See save.
	pending map[string]*history
	written map[string]time.Time
}

func (r *Recorder) now() time.Time {
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	return stamp(now())
}

func stamp(t time.Time) time.Time { return t.UTC().Truncate(time.Millisecond) }

// Start begins a server run. Connections the last run left open (a crash, or
// a stop that did not finish) are closed at the last moment that run was known
// to be up. Call once, before tunnels are served.
func (r *Recorder) Start() {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.openIDs, r.pending, r.written = map[string]bool{}, map[string]*history{}, map[string]time.Time{}
	r.runs = r.loadRuns()
	downAt := now
	if n := len(r.runs); n > 0 {
		last := &r.runs[n-1]
		if last.End.IsZero() {
			last.End = later(last.Start, last.Alive)
		}
		downAt = last.End
		now = later(now, downAt) // the clock went back: runs stay in order
	}
	devs, err := r.Blobs.List(nsDevices)
	if err != nil {
		r.failed("", err)
	}
	closed := 0
	for _, id := range devs {
		if h, ok := r.load(id); ok && h.finish(downAt, ReasonServerStopped) {
			r.save(id, h)
			closed++
		}
	}
	r.runs = append(r.runs, run{Start: now, Alive: now})
	if over := len(r.runs) - maxRuns; over > 0 {
		r.runs = r.runs[over:]
	}
	_ = r.saveRuns() // reported there; the next heartbeat writes it again
	r.running = true
	if closed > 0 {
		logx.L().Info("Closed connection records left open by the last run", logx.Event("connection.recovered"), slog.Int("app.count", closed))
	}
}

// Stopping ends the server run: call it before the tunnels are closed.
// Connections closing after it end with the run, as server_stopped.
func (r *Recorder) Stopping() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.running {
		return
	}
	r.running = false
	last := &r.runs[len(r.runs)-1]
	last.Alive = later(last.Start, r.now())
	last.End = last.Alive
	r.flush()
	_ = r.saveRuns() // reported there; the next start falls back to the last heartbeat
}

// Connected records a tunnel login. A record still open belongs to the
// connection this one took over from.
func (r *Recorder) Connected(deviceID, remoteIP, clientVersion string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running {
		r.begin(deviceID, remoteIP, clientVersion, r.now())
	}
}

func (r *Recorder) begin(id, ip, version string, at time.Time) {
	if !r.exists(id) {
		return // deleted while it logged in: Forget has run or is waiting for mu
	}
	h, ok := r.load(id)
	if !ok {
		return // Beat tries again while the device is connected
	}
	h.finish(at, ReasonReplaced)
	if n := len(h.Conns); n > 0 { // never overlaps the previous one
		at = later(at, h.Conns[n-1].End)
	}
	if len(version) > maxVersion {
		version = version[:maxVersion]
	}
	h.Conns = append(h.Conns, record{ID: ids.New("con"), Start: at, Addr: ip, Version: version})
	if over := len(h.Conns) - maxRecords; over > 0 {
		h.From = later(h.From, h.Conns[over-1].End)
		h.Conns = h.Conns[over:]
	}
	r.save(id, h)
	r.openIDs[id] = true
}

// Disconnected records that the device's current tunnel closed; reason is the
// tunnel server's close reason.
func (r *Recorder) Disconnected(deviceID, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.openIDs[deviceID] {
		return
	}
	if !r.running {
		r.end(deviceID, r.runs[len(r.runs)-1].End, ReasonServerStopped)
		return
	}
	if r.Online != nil && r.Online(deviceID) {
		return // a newer tunnel already took over; its login closes this record
	}
	r.end(deviceID, r.now(), reasonOf(reason))
}

// end closes the device's open record. If it cannot be read it stays in
// openIDs, so Beat tries again.
func (r *Recorder) end(id string, at time.Time, reason string) {
	h, ok := r.load(id)
	if !ok {
		return
	}
	if h.finish(at, reason) {
		r.save(id, h)
	}
	delete(r.openIDs, id)
}

// Beat marks the server as still running, repairs records that missed their
// event (a failed read, a close that raced its own login) and writes what save
// held back. Job connection-history, every minute.
func (r *Recorder) Beat(context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.running {
		return nil
	}
	now := r.now()
	last := &r.runs[len(r.runs)-1]
	last.Alive = later(last.Alive, now)
	for id := range r.openIDs {
		if r.Online == nil || r.Online(id) {
			continue
		}
		gone := now
		if r.GoneAt != nil {
			if g := r.GoneAt(id); !g.IsZero() {
				gone = stamp(g)
			}
		}
		if now.Sub(gone) >= settle {
			r.end(id, gone, ReasonDisconnected)
		}
	}
	if r.Live != nil {
		for _, l := range r.Live() {
			if !r.openIDs[l.DeviceID] && now.Sub(l.Since) >= settle {
				r.begin(l.DeviceID, l.RemoteAddress, l.ClientVersion, stamp(l.Since))
			}
		}
	}
	r.flush()
	return r.saveRuns()
}

func (r *Recorder) exists(deviceID string) bool {
	ok := false
	r.Store.View(func(s *model.State) { _, ok = s.Devices[deviceID] })
	return ok
}

// Forget deletes a device's history (the device was deleted).
func (r *Recorder) Forget(deviceID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.drop(deviceID) // if it fails, Purge tries again
}

// drop removes everything held about a device.
func (r *Recorder) drop(id string) bool {
	delete(r.openIDs, id)
	delete(r.pending, id)
	delete(r.written, id)
	err := r.Blobs.Delete(nsDevices, id)
	if err != nil {
		r.failed(id, err)
	}
	return err == nil
}

// Purge drops connections and server runs that ended before cutoff, and the
// history of devices that no longer exist. It returns the connections dropped.
func (r *Recorder) Purge(cutoff time.Time) (int, error) {
	devs, err := r.Blobs.List(nsDevices)
	if err != nil {
		r.failed("", err)
		return 0, err
	}
	dropped := 0
	for _, id := range devs {
		dropped += r.purgeDevice(id, cutoff) // one device per lock: logins do not wait for the whole pass
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.running {
		return dropped, nil
	}
	kept := make([]run, 0, len(r.runs))
	for i, x := range r.runs {
		if i < len(r.runs)-1 && x.End.Before(cutoff) {
			continue
		}
		// Connections before cutoff are gone, so the run must not claim that
		// time: it would read as offline.
		x.Start = later(x.Start, cutoff)
		kept = append(kept, x)
	}
	r.runs = kept
	return dropped, r.saveRuns()
}

func (r *Recorder) purgeDevice(id string, cutoff time.Time) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	h, ok := r.load(id)
	if !r.exists(id) {
		if !r.drop(id) {
			return 0
		}
		return len(h.Conns)
	}
	n := 0
	for n < len(h.Conns) && !h.Conns[n].End.IsZero() && h.Conns[n].End.Before(cutoff) {
		n++
	}
	if !ok || n == 0 {
		return 0
	}
	h.Conns = h.Conns[n:]
	r.save(id, h)
	return n
}

// ---- storage ----------------------------------------------------------------

// load returns a device's current history for a change under mu.
func (r *Recorder) load(id string) (h *history, ok bool) {
	if h := r.pending[id]; h != nil {
		return h, true
	}
	return r.read(id)
}

// view returns a copy of a device's current history, for readers without mu.
// The disk is read outside the lock: files are replaced atomically.
func (r *Recorder) view(id string) *history {
	r.mu.Lock()
	if h := r.pending[id]; h != nil {
		defer r.mu.Unlock()
		return &history{From: h.From, Conns: slices.Clone(h.Conns)}
	}
	r.mu.Unlock()
	h, _ := r.read(id)
	return h
}

// read reads a device's file. ok is false when the disk read failed: the
// caller must not save, or it would replace the history with an empty one.
// Either way time up to now then reads as unknown, not as offline.
func (r *Recorder) read(id string) (h *history, ok bool) {
	b, err := r.Blobs.Get(nsDevices, id)
	if err != nil {
		r.failed(id, err)
		return &history{From: r.now()}, false
	}
	h = &history{}
	if b == nil {
		return h, true
	}
	if err := json.Unmarshal(b, h); err != nil { // damaged for good: start over
		r.failed(id, err)
		return &history{From: r.now()}, true
	}
	return h, true
}

// save keeps h as the device's history. A file written less than settle ago is
// left to the heartbeat: a full one is about 700 kB, and every login on the
// server waits for mu while it is written.
func (r *Recorder) save(id string, h *history) {
	r.pending[id] = h
	if !r.running || r.now().Sub(r.written[id]) >= settle {
		r.write(id)
	}
}

// write puts a pending history on the disk; if that fails it stays pending.
func (r *Recorder) write(id string) {
	b, err := json.Marshal(r.pending[id])
	if err == nil {
		err = r.Blobs.Put(nsDevices, id, b)
	}
	if err != nil {
		r.failed(id, err)
		return
	}
	delete(r.pending, id)
	r.written[id] = r.now()
}

func (r *Recorder) flush() {
	for id := range r.pending {
		r.write(id)
	}
}

func (r *Recorder) loadRuns() []run {
	var out []run
	b, err := r.Blobs.Get(nsServer, runsID)
	if err == nil && b != nil {
		err = json.Unmarshal(b, &out)
	}
	if err != nil {
		r.failed("", err)
		return nil
	}
	return out
}

func (r *Recorder) saveRuns() error {
	b, err := json.Marshal(r.runs)
	if err == nil {
		err = r.Blobs.Put(nsServer, runsID, b)
	}
	if err != nil {
		r.failed("", err)
	}
	return err
}

// failed reports one read or write that did not work.
func (r *Recorder) failed(deviceID string, err error) {
	metrics.Default.Inc("remotehound_connection_history_errors_total", "Connection history reads or writes that failed.")
	logx.L().Error("Connection history could not be read or written", logx.Event("connection.history_failed"),
		slog.String("app.device.id", deviceID), logx.Err(err))
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
