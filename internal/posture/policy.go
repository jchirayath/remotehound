package posture

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

// RanWindow: a removed threat that ran quarantines only when its last
// detection is this recent (ADR-0015 decision 1).
const RanWindow = 14 * 24 * time.Hour

// Finding reasons.
const (
	ReasonThreat     = "threat"
	ReasonManual     = "manual"
	ReasonReenrolled = "reenrolled"
	ReasonMore       = "more" // the detections beyond maxFindings, as one entry
)

const (
	maxFindings = 50
	maxAcked    = 400 // more than one report can bring, so one Clear covers it
	maxMore     = maxAcked - maxFindings
	maxNames    = 20 // detections named in one audit record, log line or email
)

// Quarantines is the server's policy for one detection (ADR-0015 §4 and the
// maintainer's decisions): active, failed or allowed threats; removed ones
// that ran in the last 14 days; a ClamAV detection whose fate is unknown.
// A name on the ignore list never quarantines.
func Quarantines(t model.PostureThreat, set model.Settings, now time.Time) bool {
	if slices.Contains(set.PostureIgnore, t.Name) {
		return false
	}
	switch t.State {
	case "active", "failed", "allowed":
		return true
	case "remediated":
		return t.Executed != nil && *t.Executed && (t.LastAt == nil || now.Sub(*t.LastAt) <= RanWindow)
	case "unknown":
		return t.Source == "clamav"
	}
	return false
}

// AckUntimedFor is how long Clear's acknowledgment of a detection with no
// time of its own lasts (owner decision 2026-12-26). Such a detection has
// the same Key in every report, so without a limit an acknowledged one that
// is still there, or back, would never show again. After it, the finding
// puts the device at risk again, with the usual alert.
const AckUntimedFor = 30 * 24 * time.Hour

// ackExpired reports whether p's acknowledgment of key k (a detection with
// no time) is older than AckUntimedFor. One stored before ack times were
// kept counts from the last Clear; with neither, it has expired.
func ackExpired(p *model.DevicePosture, k string, now time.Time) bool {
	at, ok := p.AckedAt[k]
	if !ok && p.ClearedAt != nil {
		at, ok = *p.ClearedAt, true
	}
	return !ok || now.Sub(at) >= AckUntimedFor
}

// Key identifies one detection for acknowledgment: the same threat in the
// same state with the same last detection is the same finding; a later
// detection of it is a new one.
func Key(t model.PostureThreat) string {
	last := ""
	if t.LastAt != nil {
		last = strconv.FormatInt(t.LastAt.Unix(), 10)
	}
	return strings.Join([]string{t.Source, t.Name, t.State, last}, "|")
}

// Record adds rep to p (newest first, at most model.PostureHistoryMax) and
// applies the policy: every detection that quarantines and is neither
// acknowledged nor already listed becomes a finding. It returns the new
// findings and whether p entered at_risk now. A clean report changes no
// state.
func Record(p *model.DevicePosture, rep model.PostureReport, set model.Settings, now time.Time) (added []model.PostureFinding, entered bool) {
	p.History = append([]model.PostureReport{rep}, p.History...)
	if len(p.History) > model.PostureHistoryMax {
		p.History = p.History[:model.PostureHistoryMax]
	}
	latest := p.History[0]
	p.Latest = &latest
	return RecordScan(p, rep.Threats, set, now)
}

// RecordScan applies the policy to detections alone: those of a posture
// report (Record) or the confirmed ones of a security scan (ADR-0025 §5). A
// scan is not a posture report, so the latest report and the history stay as
// they are. No detections change nothing.
func RecordScan(p *model.DevicePosture, threats []model.PostureThreat, set model.Settings, now time.Time) (added []model.PostureFinding, entered bool) {
	for _, t := range threats {
		if !Quarantines(t, set, now) {
			continue
		}
		k := Key(t)
		same := func(f model.PostureFinding) bool { return f.Key == k || slices.Contains(f.More, k) }
		note := ""
		if t.LastAt == nil && slices.Contains(p.Acked, k) && ackExpired(p, k, now) {
			// No time of its own: every report gives the same key, so the
			// acknowledgment would hide it forever. It lasts AckUntimedFor.
			p.Acked = slices.DeleteFunc(p.Acked, func(a string) bool { return a == k })
			delete(p.AckedAt, k)
			note = "Acknowledged more than 30 days ago and still reported."
		}
		// (added too: one report may list the same detection twice, e.g. two clamd log lines)
		if slices.Contains(p.Acked, k) || slices.ContainsFunc(p.Findings, same) || slices.ContainsFunc(added, same) {
			continue
		}
		t := t
		added = append(added, model.PostureFinding{Key: k, Reason: ReasonThreat, Threat: &t, Note: note})
	}
	if len(added) == 0 {
		return nil, false
	}
	entered = mark(p, added, now)
	return added, entered
}

// Mark puts p at risk for a reason that is not a detection (an admin's mark,
// a re-enrolled quarantined machine). It returns whether p entered at_risk.
func Mark(p *model.DevicePosture, reason, note string, now time.Time) bool {
	return mark(p, []model.PostureFinding{{Key: reason + "|" + strconv.FormatInt(now.UnixNano(), 10), Reason: reason, Note: note}}, now)
}

// capFindings keeps at most maxFindings entries. The oldest threat findings
// beyond it become one entry, last, that holds their keys: nothing is
// forgotten, so one Clear acknowledges them all, and a device reporting many
// fake threats cannot push an admin's manual or re-enrollment finding (and
// its note) out of the list.
func capFindings(fs []model.PostureFinding) []model.PostureFinding {
	if len(fs) <= maxFindings {
		return fs
	}
	more := model.PostureFinding{Key: ReasonMore, Reason: ReasonMore}
	rest := make([]model.PostureFinding, 0, len(fs))
	for _, f := range fs {
		if f.Reason == ReasonMore {
			more.More = append(more.More, f.More...)
		} else {
			rest = append(rest, f)
		}
	}
	drop := len(rest) + 1 - maxFindings
	out := make([]model.PostureFinding, 0, maxFindings)
	for _, f := range rest {
		if drop > 0 && f.Reason == ReasonThreat {
			drop--
			more.More = append(more.More, f.Key)
			continue
		}
		out = append(out, f)
	}
	if n := len(more.More) - maxMore; n > 0 {
		more.More = slices.Clone(more.More[n:])
	}
	more.Note = "+" + strconv.Itoa(len(more.More)) + " more detections. Clear acknowledges them too."
	return append(out, more)
}

func mark(p *model.DevicePosture, fs []model.PostureFinding, now time.Time) bool {
	p.Findings = capFindings(append(p.Findings, fs...))
	if p.State == model.PostureAtRisk {
		return false
	}
	p.State = model.PostureAtRisk
	t := now.UTC()
	p.Since = &t
	return true
}

// Clear lifts the quarantine and acknowledges every listed detection, so the
// same detection in a later report does not quarantine again. It returns
// the findings it acknowledged.
func Clear(p *model.DevicePosture, by string, now time.Time) []model.PostureFinding {
	acked := p.Findings
	var keys []string
	for _, f := range acked {
		if f.Threat != nil {
			keys = append(keys, f.Key)
		}
		keys = append(keys, f.More...)
	}
	for _, k := range keys {
		if !slices.Contains(p.Acked, k) {
			p.Acked = append(p.Acked, k)
		}
		if strings.HasSuffix(k, "|") { // a detection with no time (Key): expires, see AckUntimedFor
			if p.AckedAt == nil {
				p.AckedAt = map[string]time.Time{}
			}
			p.AckedAt[k] = now.UTC()
		}
	}
	if len(p.Acked) > maxAcked {
		p.Acked = p.Acked[len(p.Acked)-maxAcked:]
	}
	for k := range p.AckedAt {
		if !slices.Contains(p.Acked, k) {
			delete(p.AckedAt, k)
		}
	}
	p.State, p.Since, p.Findings = model.PostureClear, nil, nil
	t := now.UTC()
	p.ClearedAt, p.ClearedBy = &t, by
	return acked
}

// threatProbes are the client probes that read detections (CLIENT_PROTOCOL
// §12.13): Defender's status and detections on Windows, ClamAV's log files
// and journal on Linux, and "no ClamAV log could be read". A suffix
// (_timeout, _capped) names how the probe failed.
var threatProbes = []string{"defender", "threats", "clamd_log", "clamd_journal", "clamd_no_log"}

// Incomplete names what kept rep from covering the machine's detections: a
// threat probe that failed, or detections the server refused. A report that
// could not read detections says nothing about threats, so it must not show
// as "no threats reported". Empty: the report is complete.
func Incomplete(rep *model.PostureReport) []string {
	if rep == nil {
		return nil
	}
	var out []string
	for _, e := range rep.ProbeErrors {
		for _, p := range threatProbes {
			if e == p || strings.HasPrefix(e, p+"_") {
				out = append(out, e)
				break
			}
		}
	}
	for _, d := range rep.Dropped {
		if d == "threats" || d == "threats[]" || d == "threats_total" {
			out = append(out, "refused "+d)
		}
	}
	return out
}

// AtRisk reports whether the device is quarantined.
func AtRisk(st *model.State, deviceID string) bool {
	p := st.DevicePosture[deviceID]
	return p != nil && p.State == model.PostureAtRisk
}

// Inherit puts d at risk when another quarantined device is the same
// machine: same serial number, or same (per same) hostname and OS
// (ADR-0015 decision 9), so re-enrolling cannot clear a quarantine. It
// returns the quarantined device it matched, or nil.
//
// Only a device enrolled after the quarantine began inherits it, and never
// one an admin has cleared (so clearing the new entry while the old one is
// still at risk sticks).
func Inherit(st *model.State, d *model.Device, same func(a, b *model.Device) bool, now time.Time) *model.Device {
	if own := st.DevicePosture[d.ID]; own != nil && (own.State == model.PostureAtRisk || own.ClearedAt != nil) {
		return nil
	}
	for id, p := range st.DevicePosture {
		o := st.Devices[id]
		// Same group only: serial and hostname are the device's own word, so
		// a device in one group must not be able to quarantine new entries
		// of another group's machines (or collide on a default hostname).
		if id == d.ID || o == nil || o.GroupID != d.GroupID || p.State != model.PostureAtRisk || p.Since == nil || d.CreatedAt.Before(*p.Since) {
			continue
		}
		if (d.Serial != "" && d.Serial == o.Serial) || same(d, o) {
			np := st.DevicePosture[d.ID]
			if np == nil {
				np = &model.DevicePosture{DeviceID: d.ID}
				st.DevicePosture[d.ID] = np
			}
			Mark(np, ReasonReenrolled, "the same machine as "+o.Name+" ("+o.ID+"), which is at risk", now)
			return o
		}
	}
	return nil
}
