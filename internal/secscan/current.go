package secscan

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

// A device's current findings are those of its latest report plus the ones
// earlier reports had and no later one looked for again. So an empty level 1
// scan does not hide what level 3 found, and a report that is cut short,
// partial or from a run that did not finish resolves nothing in the areas it
// missed. They are worked out once, when a report arrives (add), and kept
// beside the reports: dropping an old report never loses a finding.

const (
	// maxStored bounds each stored list of findings as it is in state.json,
	// where JSON escaping can make one byte six.
	maxStored = 64 << 10
	// perCheck is the fewest findings of one check at which a client may have
	// left more of them out of a capped report (§12.15: 40 or 60).
	perCheck = 40
	// openFor is how long a finding no scan looked for again counts. Some
	// devices never report an area as ok (a log that is always too short), and
	// their findings would stand for good. Confirmed malware and YARA matches
	// never expire.
	openFor = 30 * 24 * time.Hour
	// forgetAfter is when an expired finding is deleted, at the next report:
	// it names people and files, and nobody sees it anymore.
	forgetAfter = 90 * 24 * time.Hour
)

// limits names the checks an area's reason can hide findings of; every other
// check of that area was fully looked at. Only reasons that come back on each
// scan of a healthy device are worth a row. A reason that is not here
// (timeout, failed, unreadable, too_many, list_full, one a later client
// brings) limits the whole area. §12.15 has the same table.
var limits = map[string][]string{
	// The registry of a person who is signed out is not loaded: their Run
	// keys, the programs those name, and the root certificates they added.
	AreaPersist + "/user_signed_out": {"persist.new_startup", "persist.new_extension", "persist.unsigned_startup", "persist.temp_path", "persist.new_root_cert"},
	// Windows does not record every sign-in; a cleared log is always recorded.
	AreaSignin + "/audit_off":     {"signin.failed_burst", "signin.success_after_failures", "signin.new_source", "signin.admin_remote"},
	AreaSignin + "/audit_unknown": {"signin.failed_burst", "signin.success_after_failures", "signin.new_source", "signin.admin_remote"},
	// A mount point with an odd name is left out of the search for setuid files.
	AreaConfig + "/odd_mount": {"config.setuid_unusual"},
}

// looked reports whether rep's coverage says check c was fully looked at.
func looked(rep *model.ScanReport, c *Check) bool {
	for _, v := range rep.Coverage {
		if v.Area != c.Area {
			continue
		}
		hides, narrow := limits[v.Area+"/"+v.Reason]
		return v.Status == "ok" || v.Status == "partial" && narrow && !slices.Contains(hides, c.ID)
	}
	return false
}

// isMalware: a confirmed detection or a YARA match.
func isMalware(o *model.ScanOpen) bool { return strings.HasPrefix(o.ID, AreaMalware+".") }

// MalwareCleared drops the carried malware findings of sc: an admin cleared
// the device's posture at now. Many healthy devices have files no scan looks
// at, so their malware area never resolves a finding. What the latest report
// itself found stays until the next report, and is not carried over then. A
// later detection is a new finding.
func MalwareCleared(sc *model.DeviceScan, now time.Time) {
	t := now.UTC()
	sc.MalwareClearedAt = &t
	sc.Open = slices.DeleteFunc(sc.Open, func(o model.ScanOpen) bool { return isMalware(&o) })
}

// expired reports whether o, a finding carried over, no longer counts.
func expired(o *model.ScanOpen, now time.Time) bool {
	return !isMalware(o) && now.Sub(o.SeenAt) >= openFor
}

// add makes rep the latest report of sc.
func add(sc *model.DeviceScan, rep *model.ScanReport) {
	now := rep.CollectedAt
	known := current(sc, now)
	var open, old, gone []model.ScanOpen
	for i := range rep.Findings {
		rep.Findings[i].New = !slices.ContainsFunc(known, func(o model.ScanOpen) bool { return same(&o.ScanFinding, &rep.Findings[i]) })
	}
	for _, o := range sc.Open {
		if expired(&o, now) && now.Sub(o.SeenAt) < forgetAfter {
			known = append(known, o)
		}
	}
	for _, o := range known {
		switch {
		case hasFinding(rep.Findings, &o.ScanFinding):
		case checkByID[o.ID] == nil: // a check a later release dropped
		case isMalware(&o) && sc.MalwareClearedAt != nil && !o.SeenAt.After(*sc.MalwareClearedAt): // an admin let it go
		case judges(rep, &o):
			gone = append(gone, o)
		case expired(&o, now):
			old = append(old, o)
		default:
			o.New = false
			open = append(open, o)
		}
	}
	// Only now: what does not fit must not look resolved.
	bound(rep)
	sortOpen(open)
	sortOpen(old)
	sortOpen(gone)
	kept := fit(open, maxFindings)
	if len(kept) < len(open) {
		rep.Capped = true
	}
	sc.Open, sc.Resolved, sc.Refused = fit(append(kept, old...), maxFindings), fit(gone, maxFindings), nil
	sc.Reports = append([]model.ScanReport{*rep}, sc.Reports...)
	if len(sc.Reports) > model.ScanHistoryMax {
		sc.Reports = sc.Reports[:model.ScanHistoryMax]
	}
}

// current is every finding of sc that stands, worst first, each with the
// time of the last report that had it. Carried ones that expired are left out.
func current(sc *model.DeviceScan, now time.Time) []model.ScanOpen {
	if sc == nil {
		return nil
	}
	var out []model.ScanOpen
	if len(sc.Reports) > 0 {
		r := &sc.Reports[0]
		for _, f := range r.Findings {
			out = append(out, model.ScanOpen{ScanFinding: f, SeenAt: r.CollectedAt, Level: r.Level})
		}
	}
	for i := range sc.Open {
		if !expired(&sc.Open[i], now) {
			out = append(out, sc.Open[i])
		}
	}
	sortOpen(out)
	return out
}

// judges reports whether rep looked again for the earlier finding o, so that
// o missing from rep means it is gone: the run finished, its report arrived
// whole, and o's area is ok or limited by a reason that cannot hide o. Two things need more than an ok area: a malware
// scan below level 3 looks only at the usual places, so it says nothing
// about what a higher level found; and after a new baseline the "new item"
// checks say nothing.
func judges(rep *model.ScanReport, o *model.ScanOpen) bool {
	c := checkByID[o.ID]
	if rep.RunStatus != "" || !rep.Ended || slices.ContainsFunc(rep.Dropped, func(d string) bool { return !strings.HasPrefix(d, "id:") }) {
		return false // (an unknown check, "id:…", hides nothing this server knows)
	}
	if !looked(rep, c) {
		return false
	}
	if c.Area == AreaMalware && rep.Level < o.Level || rep.Baseline == "new" && strings.Contains(o.ID, ".new_") {
		return false
	}
	if rep.Capped { // findings were left out: was it here?
		n := 0
		for i := range rep.Findings {
			if rep.Findings[i].ID == o.ID {
				n++
			}
		}
		return c.Area != AreaMalware && n < perCheck && max(rep.Sent, len(rep.Findings)) < maxFindings
	}
	return true
}

// bound cuts the findings of rep, worst first, to what is stored. An area
// that loses one was not fully reported, and the report says it is capped.
func bound(rep *model.ScanReport) {
	kept := fit(rep.Findings, maxFindings)
	if len(kept) == len(rep.Findings) {
		return
	}
	rep.Capped = true
	for i := range rep.Findings[len(kept):] {
		c := checkByID[rep.Findings[len(kept)+i].ID]
		for j := range rep.Coverage {
			if v := &rep.Coverage[j]; c != nil && v.Area == c.Area && (v.Status == "ok" || isNote(*v)) {
				v.Status, v.Reason = "partial", "too_many"
			}
		}
	}
	rep.Findings = kept
}

// fit is the longest start of fs within n findings and maxStored bytes.
func fit[T any](fs []T, n int) []T {
	size := 0
	for i := range fs {
		b, err := json.Marshal(fs[i])
		if size += len(b) + 1; err != nil || i >= n || size > maxStored {
			return slices.Clip(fs[:i])
		}
	}
	return fs
}

func sortOpen(os []model.ScanOpen) {
	slices.SortStableFunc(os, func(a, b model.ScanOpen) int { return compareFindings(&a.ScanFinding, &b.ScanFinding) })
}

func same(a, b *model.ScanFinding) bool { return a.ID == b.ID && a.Subject == b.Subject }

// Status is a device's security scan in counts only, for Health.
type Status struct {
	Scanned      bool
	Level        int
	At           time.Time
	Counts       Counts
	NotRechecked Counts    // of Counts, those no later scan looked for again
	OldestAt     time.Time // when the oldest critical or high one of them was last seen
	Expired      int       // carried findings that no longer count (openFor)
	Complete     bool      // the latest report alone
	Uncovered    int
	Capped       bool // findings were left out of it
	Refused      *model.ScanRefusal
}

// StatusOf sums sc up at now (nil: never scanned). The card shows the same findings.
func StatusOf(sc *model.DeviceScan, now time.Time) Status {
	var s Status
	if sc == nil {
		return s
	}
	s.Refused = sc.Refused
	if len(sc.Reports) > 0 {
		r := &sc.Reports[0]
		s.Scanned, s.Level, s.At, s.Complete, s.Uncovered, s.Capped = true, r.Level, r.CollectedAt, Complete(r), Uncovered(r), r.Capped
	}
	for _, o := range current(sc, now) {
		s.Counts.add(severityOf(&o.ScanFinding))
	}
	for i := range sc.Open {
		o := &sc.Open[i]
		if expired(o, now) {
			s.Expired++
			continue
		}
		sev := severityOf(&o.ScanFinding)
		s.NotRechecked.add(sev)
		if (sev == Critical || sev == High) && (s.OldestAt.IsZero() || o.SeenAt.Before(s.OldestAt)) {
			s.OldestAt = o.SeenAt
		}
	}
	return s
}
