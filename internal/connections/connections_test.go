// @kind:unit
// @feature:connections
package connections

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

const dev = "dev_aaaaaaaaaaaaaaaa"

var t0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// rig is a recorder on a fake clock and a fake tunnel.
type rig struct {
	t      *testing.T
	dir    string
	st     *store.FileStore
	now    time.Time
	online map[string]bool
	gone   map[string]time.Time
	live   []Live
	*Recorder
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir, func(s *model.State) {
		s.Devices[dev] = &model.Device{Meta: model.Meta{ID: dev, CreatedAt: t0}}
	})
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, dir: dir, st: st, now: t0, online: map[string]bool{}, gone: map[string]time.Time{}}
	r.boot()
	return r
}

// boot is a new process over the same data folder.
func (r *rig) boot() {
	r.online = map[string]bool{}
	r.Recorder = &Recorder{Store: r.st, Blobs: store.NewBlobs(r.dir), Now: func() time.Time { return r.now },
		Online: func(id string) bool { return r.online[id] }, GoneAt: func(id string) time.Time { return r.gone[id] },
		Live: func() []Live { return r.live }}
	r.Start()
}

func (r *rig) at(d time.Duration) { r.now = t0.Add(d) }

func (r *rig) up(d time.Duration) {
	r.at(d)
	r.online[dev] = true
	r.Connected(dev, "198.51.100.7", "11")
}

func (r *rig) down(d time.Duration, reason string) {
	r.at(d)
	r.online[dev] = false
	r.Disconnected(dev, reason)
}

func (r *rig) timeline(span time.Duration) Timeline {
	return r.Timelines([]Device{{ID: dev, CreatedAt: t0}}, span)[0]
}

// want checks the segments as "state from-to" in minutes after t0.
func (r *rig) want(tl Timeline, segs ...string) {
	r.t.Helper()
	got := make([]string, len(tl.Segments))
	for i, s := range tl.Segments {
		got[i] = fmt.Sprintf("%s %g-%g", s.State, s.Start.Sub(t0).Minutes(), s.End.Sub(t0).Minutes())
	}
	if strings.Join(got, ", ") != strings.Join(segs, ", ") {
		r.t.Fatalf("segments:\n got %s\nwant %s", strings.Join(got, ", "), strings.Join(segs, ", "))
	}
	for i, s := range tl.Segments { // whatever the case, they tile the range
		if i == 0 && !s.Start.Equal(tl.From) || i > 0 && !s.Start.Equal(tl.Segments[i-1].End) || i == len(tl.Segments)-1 && !s.End.Equal(tl.To) {
			r.t.Fatalf("segments do not tile the range: %+v", tl)
		}
	}
}

func TestConnectDropAndReturn(t *testing.T) {
	r := newRig(t)
	r.up(10 * time.Minute)
	r.down(70*time.Minute, "keepalive lost")
	r.up(100 * time.Minute)
	r.at(120 * time.Minute)
	tl := r.timeline(3 * time.Hour)
	// Before the device existed is unknown, not offline.
	r.want(tl, "unknown -60-0", "offline 0-10", "online 10-70", "offline 70-100", "online 100-120")
	s := tl.Summary
	if s.Drops != 1 || s.OnlineSeconds != 80*60 || s.OfflineSeconds != 40*60 || s.UnknownSeconds != 60*60 || s.LongestOfflineSeconds != 30*60 ||
		s.UptimePercent == nil || *s.UptimePercent != 66.66 { // rounded down
		t.Fatalf("summary: %+v %v", s, s.UptimePercent)
	}
	conns, next, total, _ := r.Connections(dev, 1, "")
	if total != 2 || len(conns) != 1 || conns[0].EndedAt != nil || conns[0].ClientAddress != "198.51.100.7" || next == "" {
		t.Fatalf("page 1: %+v next %q total %d", conns, next, total)
	}
	conns, next, _, _ = r.Connections(dev, 1, next)
	if len(conns) != 1 || conns[0].Reason != ReasonKeepaliveLost || conns[0].EndedAt == nil || next != "" {
		t.Fatalf("page 2: %+v next %q", conns, next)
	}
}

func TestReplacedTunnelIsNoDrop(t *testing.T) {
	r := newRig(t)
	r.up(0)
	// A new tunnel takes over: its login arrives, then the old one's late close.
	r.up(30 * time.Minute)
	r.at(30 * time.Minute)
	r.Disconnected(dev, "replaced")
	r.at(60 * time.Minute)
	tl := r.timeline(time.Hour)
	r.want(tl, "online 0-60")
	if tl.Summary.Drops != 0 || *tl.Summary.UptimePercent != 100 {
		t.Fatalf("summary: %+v", tl.Summary)
	}
	if conns, _, _, _ := r.Connections(dev, 10, ""); len(conns) != 2 || conns[1].Reason != ReasonReplaced || conns[0].EndedAt != nil {
		t.Fatalf("connections: %+v", conns)
	}
}

func TestRestartIsUnknownNotOffline(t *testing.T) {
	r := newRig(t)
	r.up(0)
	r.at(60 * time.Minute)
	r.Stopping()
	r.at(61 * time.Minute) // the tunnel's own close arrives a little later
	r.Disconnected(dev, "shutdown")
	r.at(70 * time.Minute)
	r.boot()
	r.at(72 * time.Minute) // not back yet, still settling in
	r.want(r.timeline(72*time.Minute), "online 0-60", "unknown 60-72")
	r.up(73 * time.Minute)
	r.at(120 * time.Minute)
	tl := r.timeline(2 * time.Hour)
	r.want(tl, "online 0-60", "unknown 60-73", "online 73-120")
	if tl.Summary.Drops != 0 || *tl.Summary.UptimePercent != 100 {
		t.Fatalf("a restart counted against the device: %+v", tl.Summary)
	}
	if conns, _, _, _ := r.Connections(dev, 10, ""); conns[1].Reason != ReasonServerStopped {
		t.Fatalf("reason: %+v", conns[1])
	}
}

func TestDeviceThatDoesNotReturnAfterARestartIsOffline(t *testing.T) {
	r := newRig(t)
	r.up(0)
	r.at(60 * time.Minute)
	r.Stopping()
	r.Disconnected(dev, "shutdown")
	r.at(70 * time.Minute)
	r.boot()
	r.at(120 * time.Minute)
	r.want(r.timeline(2*time.Hour), "online 0-60", "unknown 60-70", "offline 70-120")
}

// A crash writes nothing: the connection ends at the last heartbeat.
func TestCrashClosesAtLastHeartbeat(t *testing.T) {
	r := newRig(t)
	r.up(0)
	r.at(59 * time.Minute)
	if err := r.Beat(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.at(90 * time.Minute)
	r.boot()
	r.up(91 * time.Minute)
	r.at(120 * time.Minute)
	r.want(r.timeline(2*time.Hour), "online 0-59", "unknown 59-91", "online 91-120")
}

// A device that was already offline before a restart stays offline after it.
func TestOfflineBeforeRestartStaysOffline(t *testing.T) {
	r := newRig(t)
	r.up(0)
	r.down(30*time.Minute, "disconnected")
	r.at(60 * time.Minute)
	r.Stopping()
	r.at(70 * time.Minute)
	r.boot()
	r.up(72 * time.Minute)
	r.at(90 * time.Minute)
	r.want(r.timeline(90*time.Minute), "online 0-30", "offline 30-60", "unknown 60-70", "offline 70-72", "online 72-90")
}

func TestBeatRepairsMissedEvents(t *testing.T) {
	r := newRig(t)
	r.up(0)
	// The close raced the login: the tunnel is gone and no hook came.
	r.online[dev] = false
	r.gone[dev] = t0.Add(10 * time.Minute)
	r.at(10*time.Minute + 30*time.Second)
	_ = r.Beat(context.Background())
	if conns, _, _, _ := r.Connections(dev, 1, ""); conns[0].EndedAt != nil {
		t.Fatal("closed while the hook may still be on its way")
	}
	r.at(12 * time.Minute)
	_ = r.Beat(context.Background())
	if conns, _, _, _ := r.Connections(dev, 1, ""); conns[0].EndedAt == nil || !conns[0].EndedAt.Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("not closed when the tunnel went: %+v", conns[0])
	}
	// A login that was not written (a full disk) is recorded by the next beat;
	// one for a device that does not exist is not.
	r.online[dev] = true
	r.live = []Live{{DeviceID: dev, RemoteAddress: "192.0.2.1", Since: t0.Add(15 * time.Minute)}, {DeviceID: "dev_gone", Since: t0}}
	r.at(20 * time.Minute)
	_ = r.Beat(context.Background())
	r.want(r.timeline(20*time.Minute), "online 0-10", "offline 10-15", "online 15-20")
	if ids, _ := r.Blobs.List(nsDevices); len(ids) != 1 {
		t.Fatalf("recorded a device that does not exist: %v", ids)
	}
}

func TestFlappingIsMergedAndCounted(t *testing.T) {
	r := newRig(t)
	for i := range 40 { // up 20 s, down 10 s, for 20 min
		at := time.Hour + time.Duration(i)*30*time.Second
		r.up(at)
		r.down(at+20*time.Second, "disconnected")
	}
	r.up(90 * time.Minute)
	r.at(24 * time.Hour)
	tl := r.timeline(24 * time.Hour)
	r.want(tl, "offline 0-60", fmt.Sprintf("unstable 60-%g", (time.Hour+39*30*time.Second+20*time.Second).Minutes()),
		fmt.Sprintf("offline %g-90", (time.Hour+39*30*time.Second+20*time.Second).Minutes()), "online 90-1440")
	if tl.Segments[1].Drops != 39 || tl.Summary.Drops != 40 {
		t.Fatalf("drops: segment %d, total %d", tl.Segments[1].Drops, tl.Summary.Drops)
	}
}

func TestHistoryAndTimelineAreBounded(t *testing.T) {
	h := &history{}
	for i := range maxRecords {
		s := t0.Add(time.Duration(i) * time.Minute)
		h.Conns = append(h.Conns, record{ID: fmt.Sprint(i), Start: s, End: s.Add(30 * time.Second), Reason: ReasonDisconnected})
	}
	r := newRig(t)
	r.save(dev, h)
	r.up(maxRecords * time.Minute)
	got, _ := r.load(dev)
	if len(got.Conns) != maxRecords || got.Conns[0].ID != "1" || !got.From.Equal(t0.Add(30*time.Second)) {
		t.Fatalf("cap: %d records, first %s, from %s", len(got.Conns), got.Conns[0].ID, got.From)
	}
	if tl := r.timeline(90 * 24 * time.Hour); len(tl.Segments) > 2*resolution+1 {
		t.Fatalf("%d segments", len(tl.Segments))
	}
}

func TestPurgeAppliesRetentionAndDropsDeletedDevices(t *testing.T) {
	r := newRig(t)
	r.up(0)
	r.down(time.Hour, "disconnected")
	r.up(10 * time.Hour)
	r.save("dev_deleted", &history{Conns: []record{{ID: "x", Start: t0, End: t0.Add(time.Hour)}}})
	r.at(12 * time.Hour)
	n, err := r.Purge(t0.Add(5 * time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("purge: %d %v", n, err)
	}
	if ids, _ := r.Blobs.List(nsDevices); len(ids) != 1 || ids[0] != dev {
		t.Fatalf("left: %v", ids)
	}
	// What was dropped reads as unknown, not as offline.
	r.want(r.timeline(12*time.Hour), "unknown 0-300", "offline 300-600", "online 600-720")

	r.Forget(dev)
	if ids, _ := r.Blobs.List(nsDevices); len(ids) != 0 {
		t.Fatalf("forgotten device left a file: %v", ids)
	}
	r.down(13*time.Hour, "revoked") // the deleted device's tunnel closes after it
	if ids, _ := r.Blobs.List(nsDevices); len(ids) != 0 {
		t.Fatalf("a late close brought the history back: %v", ids)
	}
}

// A login that was still being handled when its device was deleted.
func TestLoginAfterDeleteLeavesNothing(t *testing.T) {
	r := newRig(t)
	if err := r.st.Update(func(s *model.State) error { delete(s.Devices, dev); return nil }); err != nil {
		t.Fatal(err)
	}
	r.Forget(dev)
	r.up(time.Minute)
	r.live = []Live{{DeviceID: dev, Since: t0}}
	r.at(5 * time.Minute)
	_ = r.Beat(context.Background())
	r.Stopping()
	if ids, _ := r.Blobs.List(nsDevices); len(ids) != 0 {
		t.Fatalf("a deleted device has a history: %v", ids)
	}
}

// onDisk is what a new process would read.
func (r *rig) onDisk() int {
	h, _ := r.read(dev)
	return len(h.Conns)
}

func TestReconnectLoopIsWrittenOncePerMinute(t *testing.T) {
	r := newRig(t)
	loop := func(from time.Duration) {
		for i := range 10 {
			at := from + time.Duration(i)*2*time.Second
			r.up(at)
			r.down(at+time.Second, "disconnected")
		}
	}
	loop(0)
	if n := r.onDisk(); n != 1 {
		t.Fatalf("%d records written during the loop, want only the first", n)
	}
	if _, _, total, _ := r.Connections(dev, 1, ""); total != 10 {
		t.Fatalf("readers see %d of 10", total)
	}
	r.at(30 * time.Second)
	_ = r.Beat(context.Background())
	if n := r.onDisk(); n != 10 {
		t.Fatalf("the heartbeat left %d of 10 written", n)
	}
	loop(31 * time.Second) // a clean stop writes the rest
	r.Stopping()
	if n := r.onDisk(); n != 20 {
		t.Fatalf("after a stop: %d of 20", n)
	}
}

// A write that fails is kept and written by a later heartbeat.
func TestFailedWriteIsRetried(t *testing.T) {
	r := newRig(t)
	ns := filepath.Join(r.dir, "blobs", nsDevices)
	if err := os.WriteFile(ns, nil, 0o600); err != nil { // a file where the folder belongs
		t.Fatal(err)
	}
	r.pending[dev] = &history{} // nothing to read yet, so only the write fails
	r.up(0)
	if err := os.Remove(ns); err != nil {
		t.Fatal(err)
	}
	if r.onDisk() != 0 {
		t.Fatal("written?")
	}
	r.at(time.Minute)
	_ = r.Beat(context.Background())
	if n := r.onDisk(); n != 1 {
		t.Fatalf("%d records after the heartbeat", n)
	}
}

func TestUnreadableHistoryIsUnknown(t *testing.T) {
	r := newRig(t)
	r.up(0)
	path := filepath.Join(r.dir, "blobs", nsDevices, dev)
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.at(60 * time.Minute)
	r.want(r.timeline(time.Hour), "unknown 0-60")

	// A read that fails (here: a folder in its place) must not be followed by a
	// write that replaces the history.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	r.up(61 * time.Minute)
	if fi, err := os.Stat(path); err != nil || !fi.IsDir() {
		t.Fatalf("overwritten after a failed read: %v", err)
	}
}

func TestReasonsAndReportedValuesAreBounded(t *testing.T) {
	for in, want := range map[string]string{"keepalive lost": ReasonKeepaliveLost, "replaced": ReasonReplaced, "reconnect": ReasonReconnect,
		"revoked": ReasonRevoked, "shutdown": ReasonServerStopped, "disconnected": ReasonDisconnected, "<script>": ReasonDisconnected} {
		if got := reasonOf(in); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
	r := newRig(t)
	r.Connected(dev, "192.0.2.1", strings.Repeat("9", 500))
	if conns, _, _, _ := r.Connections(dev, 1, ""); len(conns[0].ClientVersion) != maxVersion {
		t.Fatalf("client version kept at %d characters", len(conns[0].ClientVersion))
	}
	fi, err := os.Stat(filepath.Join(r.dir, "blobs", nsDevices, dev))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode: %v %v", fi.Mode(), err)
	}
}

func TestSpan(t *testing.T) {
	prev := time.Duration(0)
	for _, n := range RangeNames {
		if Span(n) <= prev {
			t.Errorf("%s: %s", n, Span(n))
		}
		prev = Span(n)
	}
	if Span("1y") != 0 {
		t.Error("unknown range has a span")
	}
}
