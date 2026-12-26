package connections

import (
	"math"
	"slices"
	"time"

	"github.com/jchirayath/remotehound/internal/core/store"
)

// RangeNames are the time ranges a timeline can cover, shortest first.
var RangeNames = []string{"24h", "7d", "30d", "90d"}

// Span returns the length of a range in RangeNames (zero for anything else).
func Span(name string) time.Duration {
	const day = 24 * time.Hour
	switch name {
	case "24h":
		return day
	case "7d":
		return 7 * day
	case "30d":
		return 30 * day
	case "90d":
		return 90 * day
	}
	return 0
}

// Segment states.
const (
	Online  = "online"
	Offline = "offline"
	// Unknown: before the device or the recording existed, or while
	// RemoteHound itself was down.
	Unknown = "unknown"
	// Unstable: several connects and drops too short to draw one by one.
	Unstable = "unstable"
)

const (
	// reconnectGrace: after a server start, devices that were connected when
	// it stopped need a moment to return. A return within it is the restart's
	// doing, not the device being offline.
	reconnectGrace = 5 * time.Minute
	// resolution: a run of segments each shorter than 1/resolution of the
	// range becomes one segment, so a timeline has at most 2*resolution+1.
	resolution = 300
)

// Segment is one stretch of a timeline.
type Segment struct {
	State string    `json:"state"`
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
	// Drops inside an unstable segment.
	Drops int `json:"drops,omitempty"`
}

// Summary is computed from the exact segments, before short ones are merged.
type Summary struct {
	// UptimePercent is online / (online + offline), rounded down to 0.01; null
	// when nothing is known. Unknown time counts for neither.
	UptimePercent         *float64 `json:"uptime_percent"`
	OnlineSeconds         int64    `json:"online_seconds"`
	OfflineSeconds        int64    `json:"offline_seconds"`
	UnknownSeconds        int64    `json:"unknown_seconds"`
	Drops                 int      `json:"drops"`
	LongestOfflineSeconds int64    `json:"longest_offline_seconds"`
}

// Timeline is a device's connection state over a time range.
type Timeline struct {
	DeviceID string    `json:"device_id"`
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	Summary  Summary   `json:"summary"`
	Segments []Segment `json:"segments"`
}

// Connection is one recorded connection.
type Connection struct {
	ID            string     `json:"id"`
	StartedAt     time.Time  `json:"started_at"`
	EndedAt       *time.Time `json:"ended_at"` // null: still connected
	Reason        string     `json:"reason,omitempty"`
	ClientAddress string     `json:"client_address"`
	ClientVersion string     `json:"client_version"`
}

// Device names a device to draw. Nothing is claimed before CreatedAt.
type Device struct {
	ID        string
	CreatedAt time.Time
}

// Timelines returns one timeline per device, all over the same range ending
// now. The caller has checked that the actor may read these devices.
func (r *Recorder) Timelines(devs []Device, span time.Duration) []Timeline {
	r.mu.Lock()
	runs := slices.Clone(r.runs)
	r.mu.Unlock()
	now := r.now()
	out := make([]Timeline, len(devs))
	for i, d := range devs {
		out[i] = build(d, r.view(d.ID), runs, now.Add(-span), now)
	}
	return out
}

// Connections returns a page of the device's connections, newest first, and
// the total (BAD_PAGE_TOKEN for an unknown token). The caller has checked that
// the actor may read the device.
func (r *Recorder) Connections(deviceID string, pageSize int, token string) ([]Connection, string, int, error) {
	h := r.view(deviceID)
	newest := make([]record, 0, len(h.Conns))
	for _, c := range slices.Backward(h.Conns) {
		newest = append(newest, c)
	}
	page, next, err := store.PageOf(newest, func(c record) string { return c.ID }, pageSize, token)
	if err != nil {
		return nil, "", 0, err
	}
	out := make([]Connection, len(page))
	for i, c := range page {
		out[i] = Connection{ID: c.ID, StartedAt: c.Start, Reason: c.Reason, ClientAddress: c.Addr, ClientVersion: c.Version}
		if !c.End.IsZero() {
			out[i].EndedAt = &c.End
		}
	}
	return out, next, len(newest), nil
}

type interval struct{ start, end time.Time }

func build(d Device, h *history, runs []run, from, to time.Time) Timeline {
	online, stopped := onlineIntervals(h, to)
	known := knownIntervals(online, stopped, runs, later(d.CreatedAt, h.From), to)
	segs := segments(online, known, from, to)
	return Timeline{DeviceID: d.ID, From: from, To: to, Summary: summarize(segs), Segments: merge(segs, to.Sub(from)/resolution)}
}

// onlineIntervals joins touching connections (a replaced tunnel is no drop).
// stopped[i]: interval i ended because the server stopped.
func onlineIntervals(h *history, now time.Time) (out []interval, stopped []bool) {
	for _, c := range h.Conns {
		end := c.End
		if end.IsZero() {
			end = now
		}
		if !end.After(c.Start) {
			continue
		}
		byServer := c.Reason == ReasonServerStopped
		if n := len(out); n > 0 && !c.Start.After(out[n-1].end) {
			out[n-1].end, stopped[n-1] = later(out[n-1].end, end), byServer
			continue
		}
		out, stopped = append(out, interval{c.Start, end}), append(stopped, byServer)
	}
	return out, stopped
}

// knownIntervals is when the server was running and would have seen the
// device, without the settling-in time after a restart that cut it off.
func knownIntervals(online []interval, stopped []bool, runs []run, since, now time.Time) []interval {
	var out []interval
	next := 0 // the first online interval starting at or after the run's start
	for _, x := range runs {
		end := x.End
		if end.IsZero() { // the current run
			end = now
		}
		for next < len(online) && online[next].start.Before(x.Start) {
			next++
		}
		start := x.Start
		if next > 0 && stopped[next-1] { // cut off by a stop, and not back when this run began
			back := end
			if next < len(online) {
				back = earlier(back, online[next].start)
			}
			if back.Sub(start) <= reconnectGrace {
				start = back
			}
		}
		if start = later(start, since); end.After(start) {
			out = append(out, interval{start, end})
		}
	}
	return out
}

// segments cuts [from, to) wherever the state changes.
func segments(online, known []interval, from, to time.Time) []Segment {
	cuts := []time.Time{from, to}
	for _, list := range [][]interval{online, known} {
		for _, x := range list {
			for _, t := range []time.Time{x.start, x.end} {
				if t.After(from) && t.Before(to) {
					cuts = append(cuts, t)
				}
			}
		}
	}
	slices.SortFunc(cuts, time.Time.Compare)
	// within reports whether t is inside list; at only moves forward, because
	// the cuts are in order.
	within := func(list []interval, at *int, t time.Time) bool {
		for *at < len(list) && !list[*at].end.After(t) {
			*at++
		}
		return *at < len(list) && !list[*at].start.After(t)
	}
	var out []Segment
	atOnline, atKnown := 0, 0
	for i := 0; i+1 < len(cuts); i++ {
		a, b := cuts[i], cuts[i+1]
		if !b.After(a) {
			continue
		}
		state := Unknown
		if within(known, &atKnown, a) {
			state = Offline
		}
		if within(online, &atOnline, a) {
			state = Online
		}
		if n := len(out); n > 0 && out[n-1].State == state {
			out[n-1].End = b
			continue
		}
		out = append(out, Segment{State: state, Start: a, End: b})
	}
	return out
}

// dropAt: segment i is the device going offline from online.
func dropAt(segs []Segment, i int) bool {
	return i > 0 && segs[i].State == Offline && segs[i-1].State == Online
}

func summarize(segs []Segment) Summary {
	var on, off, unknown, longest time.Duration
	drops := 0
	for i, s := range segs {
		d := s.End.Sub(s.Start)
		switch s.State {
		case Online:
			on += d
		case Offline:
			off += d
			longest = max(longest, d)
		default:
			unknown += d
		}
		if dropAt(segs, i) {
			drops++
		}
	}
	out := Summary{OnlineSeconds: int64(on / time.Second), OfflineSeconds: int64(off / time.Second), UnknownSeconds: int64(unknown / time.Second),
		Drops: drops, LongestOfflineSeconds: int64(longest / time.Second)}
	if on+off > 0 {
		pct := math.Floor(float64(on)/float64(on+off)*10000) / 100 // rounded down: 100 means it never dropped
		out.UptimePercent = &pct
	}
	return out
}

// merge turns every run of two or more segments shorter than least into one:
// Unstable when the device was offline in it, else Unknown (several server
// restarts in a row). A single short drop stays visible as what it is.
func merge(segs []Segment, least time.Duration) []Segment {
	out := []Segment{}
	for i := 0; i < len(segs); {
		j, drops, state := i, 0, Unknown
		for ; j < len(segs) && segs[j].End.Sub(segs[j].Start) < least; j++ {
			if segs[j].State == Offline {
				state = Unstable
			}
			if dropAt(segs, j) {
				drops++
			}
		}
		if j-i < 2 {
			out = append(out, segs[i])
			i++
			continue
		}
		out = append(out, Segment{State: state, Start: segs[i].Start, End: segs[j-1].End, Drops: drops})
		i = j
	}
	return out
}
