package secscan

// @feature:security-scan

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

func finding(id, sub string) model.ScanFinding { return model.ScanFinding{ID: id, Subject: sub} }

// whole is a complete Linux report of level with fs.
func whole(level int, fs ...model.ScanFinding) model.ScanReport {
	r := model.ScanReport{Level: level, Ended: true, Baseline: "known", Findings: slices.Clone(fs)}
	for _, a := range Areas(level, "linux") {
		r.Coverage = append(r.Coverage, model.ScanCover{Area: a, Status: "ok"})
	}
	return r
}

// with is r after a change.
func with(r model.ScanReport, f func(*model.ScanReport)) model.ScanReport { f(&r); return r }

func setCover(r *model.ScanReport, area, status string) {
	for i := range r.Coverage {
		if r.Coverage[i].Area == area {
			r.Coverage[i].Status = status
		}
	}
}

// after adds the reports, the first one oldest, a day apart.
func after(rs ...model.ScanReport) *model.DeviceScan {
	sc := &model.DeviceScan{DeviceID: "dev_1"}
	for i := range rs {
		rs[i].CollectedAt = now.Add(time.Duration(i) * 24 * time.Hour)
		add(sc, &rs[i])
	}
	return sc
}

func statuses(v View) []string {
	out := []string{}
	for _, x := range append(slices.Clone(v.Findings), v.Resolved...) {
		out = append(out, x.Subject+"="+x.Status)
	}
	return out
}

func TestCurrentFindings(t *testing.T) {
	a, b := finding("account.uid0", "a"), finding("account.uid0", "b")
	yara, mal := finding("malware.yara", "y"), finding(malwareID, "clamav|M|unknown")
	task := finding("persist.new_task", "t")
	pkg := func(n int) (out []model.ScanFinding) {
		for i := range n {
			out = append(out, model.ScanFinding{ID: "vuln.package", Subject: fmt.Sprintf("p%02d", i), Severity: Low})
		}
		return out
	}
	capped := func(r *model.ScanReport) { r.Capped = true }
	for name, c := range map[string]struct {
		reports []model.ScanReport // oldest first
		want    []string
	}{
		"first report":                      {[]model.ScanReport{whole(1, a)}, []string{"a=new"}},
		"found again, and gone":             {[]model.ScanReport{whole(1, a, b), whole(1, a)}, []string{"a=existing", "b=resolved"}},
		"an empty level 1 after level 3":    {[]model.ScanReport{whole(3, yara), whole(1)}, []string{"y=not_rechecked"}},
		"level 1 settles its own areas":     {[]model.ScanReport{whole(3, a, yara), whole(1)}, []string{"y=not_rechecked", "a=resolved"}},
		"a quick scan after a full one":     {[]model.ScanReport{whole(3, mal), whole(2)}, []string{"clamav|M|unknown=not_rechecked"}},
		"the same level scans as far":       {[]model.ScanReport{whole(3, mal), whole(2), whole(3)}, []string{"clamav|M|unknown=resolved"}},
		"partial":                           {[]model.ScanReport{whole(1, a), with(whole(1), func(r *model.ScanReport) { setCover(r, AreaAccount, "partial") })}, []string{"a=not_rechecked"}},
		"head and end only":                 {[]model.ScanReport{whole(1, a), with(whole(1), func(r *model.ScanReport) { r.Coverage = nil })}, []string{"a=not_rechecked"}},
		"cut short":                         {[]model.ScanReport{whole(1, a), with(whole(1), func(r *model.ScanReport) { r.Ended = false })}, []string{"a=not_rechecked"}},
		"a line refused":                    {[]model.ScanReport{whole(1, a), with(whole(1), func(r *model.ScanReport) { r.Dropped = []string{"line"} })}, []string{"a=not_rechecked"}},
		"an unknown check hides nothing":    {[]model.ScanReport{whole(1, a), with(whole(1), func(r *model.ScanReport) { r.Dropped = []string{"id:x.y"} })}, []string{"a=resolved"}},
		"a run that timed out":              {[]model.ScanReport{whole(1, a), with(whole(1), func(r *model.ScanReport) { r.RunStatus = "timed_out" })}, []string{"a=not_rechecked"}},
		"a new baseline":                    {[]model.ScanReport{whole(1, a, task), with(whole(1), func(r *model.ScanReport) { r.Baseline = "new" })}, []string{"t=not_rechecked", "a=resolved"}},
		"capped elsewhere":                  {[]model.ScanReport{whole(1, a), with(whole(1, finding("account.new_user", "u")), capped)}, []string{"u=new", "a=resolved"}},
		"malware in a capped report":        {[]model.ScanReport{whole(3, mal), with(whole(3), capped)}, []string{"clamav|M|unknown=not_rechecked"}},
		"found again by a later one":        {[]model.ScanReport{whole(3, yara), whole(1), whole(3, yara)}, []string{"y=existing"}},
		"a check a later release dropped":   {[]model.ScanReport{whole(1, finding("old.check", "x"))}, []string{}},
		"a dropped check is not carried on": {[]model.ScanReport{whole(1, finding("old.check", "x")), whole(1)}, []string{}},
	} {
		v := viewOf("dev_1", after(c.reports...), now)
		if got := statuses(v); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
		if v.Findings == nil || (v.ComparedAt != nil) != (len(c.reports) > 1) {
			t.Errorf("%s: %+v", name, v)
		}
	}

	// A check cut at its limit may have left the earlier finding out.
	sc := after(whole(3, model.ScanFinding{ID: "vuln.package", Subject: "zlib", Severity: High}), with(whole(3, pkg(perCheck)...), capped))
	if len(sc.Open) != 1 || len(sc.Resolved) != 0 {
		t.Errorf("at the limit: open %+v, resolved %+v", sc.Open, sc.Resolved)
	}

	// The card and Health say the same, with the date it was last seen; and a
	// finding outlives the five reports kept.
	rs := []model.ScanReport{whole(3, yara, a)}
	for range 7 {
		rs = append(rs, with(whole(1), func(r *model.ScanReport) { setCover(r, AreaAccount, "partial") }))
	}
	sc = after(rs...)
	v, s := viewOf("dev_1", sc, now), StatusOf(sc, now)
	if len(sc.Reports) != model.ScanHistoryMax || v.State != "findings" || v.Counts != (Counts{Critical: 1, High: 1}) || s.Counts != v.Counts || s.NotRechecked != v.Counts {
		t.Fatalf("%+v %+v", v, s)
	}
	if !v.Findings[0].SeenAt.Equal(now) || !s.OldestAt.Equal(now) || len(v.Latest.Findings) != 0 {
		t.Errorf("seen at %v, oldest %v", v.Findings[0].SeenAt, s.OldestAt)
	}
	if v := viewOf("dev_1", nil, now); v.State != "none" || v.Latest != nil || v.Findings == nil || v.Resolved == nil || v.History == nil {
		t.Errorf("%+v", v)
	}
}

// A reason limits only the checks it can hide; an unknown one, one of another
// area, and an area with no result at all limit everything.
func TestReasonsLimitTheirChecks(t *testing.T) {
	for key, ids := range limits {
		area, _, _ := strings.Cut(key, "/")
		for _, id := range ids {
			if c := checkByID[id]; c == nil || c.Area != area {
				t.Errorf("%s names %s, which is no check of that area", key, id)
			}
		}
	}
	all := []model.ScanFinding{finding("persist.new_root_cert", "cert"), finding("persist.temp_path", "temp"), finding("persist.wmi_consumer", "wmi"),
		finding("persist.new_service", "service"), finding("persist.new_startup", "startup"), finding("persist.new_task", "task"), finding("persist.unsigned_startup", "unsigned"),
		finding("persist.new_extension", "extension")}
	everything := []string{"cert", "extension", "service", "startup", "task", "temp", "unsigned", "wmi"}
	for name, c := range map[string]struct {
		status, reason string
		open           []string
	}{
		"signed out":              {"partial", "user_signed_out", []string{"cert", "extension", "startup", "temp", "unsigned"}},
		"signed out, no result":   {"unavailable", "user_signed_out", everything},
		"timeout":                 {"partial", "timeout", everything},
		"failed":                  {"partial", "failed", everything},
		"unreadable":              {"partial", "unreadable", everything},
		"too many":                {"partial", "too_many", everything},
		"list full":               {"partial", "list_full", everything},
		"a reason not known here": {"partial", "brand_new", everything},
		"no reason":               {"partial", "", everything},
		"ok":                      {"ok", "", nil},
	} {
		sc := after(with(whole(1, all...), func(r *model.ScanReport) {}), with(whole(1), func(r *model.ScanReport) {
			for i := range r.Coverage {
				if r.Coverage[i].Area == AreaPersist {
					r.Coverage[i].Status, r.Coverage[i].Reason = c.status, c.reason
				}
			}
		}))
		var got []string
		for _, o := range sc.Open {
			got = append(got, o.Subject)
		}
		if slices.Sort(got); !slices.Equal(got, c.open) || len(sc.Resolved) != len(all)-len(c.open) {
			t.Errorf("%s: open %v, want %v; %d resolved", name, got, c.open, len(sc.Resolved))
		}
	}
	// The reason of one area says nothing about another.
	sc := after(whole(1, finding("signin.log_cleared", "l")), with(whole(1), func(r *model.ScanReport) {
		for i := range r.Coverage {
			r.Coverage[i].Status, r.Coverage[i].Reason = "partial", "user_signed_out"
		}
	}))
	if len(sc.Open) != 1 {
		t.Errorf("a reason of another area resolved it: %+v", sc)
	}
}

// Normal limits are notes: shown, but no gap. Everything else is one.
func TestNotesAreNoGap(t *testing.T) {
	cover := func(level int, area, status, reason string) model.ScanReport {
		return with(whole(level), func(r *model.ScanReport) {
			for i := range r.Coverage {
				if r.Coverage[i].Area == area {
					r.Coverage[i].Status, r.Coverage[i].Reason = status, reason
				}
			}
		})
	}
	for _, c := range []struct {
		area, status, reason string
		note                 bool
	}{
		{AreaMalware, "partial", "cloud_files", true}, {AreaYara, "partial", "large_files", true},
		{AreaMalware, "partial", "mounts_skipped", true}, {AreaPersist, "partial", "user_signed_out", true},
		{AreaVuln, "partial", "top_only", true}, {AreaHarden, "partial", "top_only", true},
		{AreaVuln, "partial", "timeout", false}, {AreaVuln, "partial", "too_many", false}, {AreaVuln, "unavailable", "top_only", false},
		// Trivy does not support this system. A tool that did not arrive or run is a gap.
		{AreaVuln, "skipped", "unsupported_os", true}, {AreaVuln, "unavailable", "unsupported_os", false}, {AreaVuln, "partial", "unsupported_os", false},
		{AreaVuln, "skipped", "timeout", false}, {AreaVuln, "unavailable", "download_failed", false}, {AreaVuln, "unavailable", "failed", false}, {AreaVuln, "skipped", "", false},
		{AreaMalware, "skipped", "unsupported_os", false}, {AreaHarden, "skipped", "unsupported_os", false}, {AreaYara, "skipped", "unsupported_os", false},
		{AreaSignin, "partial", "top_only", false}, {AreaConfig, "partial", "top_only", false}, {AreaMalware, "partial", "top_only", false}, {AreaYara, "partial", "top_only", false},
		{AreaMalware, "partial", "timeout", false}, {AreaMalware, "partial", "several", false}, {AreaMalware, "partial", "brand_new", false},
		{AreaMalware, "partial", "", false}, {AreaConfig, "partial", "odd_mount", false}, {AreaSignin, "partial", "audit_off", false},
		// The same reasons in another area.
		{AreaPersist, "partial", "cloud_files", false}, {AreaConfig, "partial", "mounts_skipped", false}, {AreaVuln, "partial", "large_files", false},
		{AreaMalware, "partial", "user_signed_out", false}, {AreaSignin, "partial", "user_signed_out", false},
		// The server's list is for areas that were looked at.
		{AreaMalware, "unavailable", "cloud_files", false}, {AreaMalware, "skipped", "large_files", false},
	} {
		r := cover(3, c.area, c.status, c.reason)
		v := viewOf("dev_1", after(r), now)
		want := map[bool]string{true: "ok", false: "incomplete"}[c.note]
		if v.State != want || v.Complete != c.note || StatusOf(after(r), now).Complete != c.note || v.History[0].Complete != c.note {
			t.Errorf("%+v: state %s, complete %v", c, v.State, v.Complete)
		}
		for _, x := range v.Latest.Coverage {
			if x.Area == c.area && (x.Status != c.status || x.Reason != c.reason || x.Note != c.note) || x.Area != c.area && x.Note {
				t.Errorf("%+v: shown as %+v", c, x)
			}
		}
	}
	// A note next to a real gap in another area: incomplete.
	both := cover(3, AreaMalware, "partial", "cloud_files")
	setCover(&both, AreaConfig, "partial")
	if Complete(&both) || Uncovered(&both) != 1 {
		t.Errorf("a note hid a gap: %d", Uncovered(&both))
	}

	// A note resolves nothing it could hide, though the report is complete.
	mal, yara := finding(malwareID, "clamav|M|unknown"), finding("malware.yara", "y")
	for _, reason := range []string{"cloud_files", "large_files", "mounts_skipped"} {
		r := cover(3, AreaMalware, "partial", reason)
		for i := range r.Coverage {
			if r.Coverage[i].Area == AreaYara {
				r.Coverage[i].Status, r.Coverage[i].Reason = "partial", reason
			}
		}
		v := viewOf("dev_1", after(whole(3, mal, yara), r), now.Add(48*time.Hour))
		if !v.Complete || v.State != "findings" || len(v.Resolved) != 0 || !slices.Equal(statuses(v), []string{"clamav|M|unknown=not_rechecked", "y=not_rechecked"}) {
			t.Errorf("%s: %v, %+v", reason, statuses(v), v)
		}
	}
}

// A Windows event log that holds less than the 7 days: a note for the event
// rules, a gap for sign-ins. It settles no event rule finding; a full check
// or 30 days do.
func TestShortEventLog(t *testing.T) {
	windows := func(area, status, reason string, fs ...model.ScanFinding) model.ScanReport {
		r := model.ScanReport{Level: 3, Ended: true, Baseline: "known", Findings: fs}
		for _, a := range Areas(3, "windows") {
			c := model.ScanCover{Area: a, Status: "ok"}
			if a == area {
				c.Status, c.Reason = status, reason
			}
			r.Coverage = append(r.Coverage, c)
		}
		return r
	}
	for _, c := range []struct {
		area, status, reason string
		note                 bool
	}{
		{AreaEvents, "partial", "log_short", true},
		{AreaEvents, "unavailable", "log_short", false},
		{AreaEvents, "partial", "timeout", false},
		{AreaEvents, "partial", "cloud_files", false},
		{AreaSignin, "partial", "log_short", false},
		{AreaPersist, "partial", "log_short", false},
		{AreaMalware, "partial", "log_short", false},
	} {
		v := viewOf("dev_1", after(windows(c.area, c.status, c.reason)), now)
		if v.Complete != c.note || (v.State == "ok") != c.note {
			t.Errorf("%+v: state %s, complete %v", c, v.State, v.Complete)
		}
		for _, x := range v.Latest.Coverage {
			if x.Area == c.area && (x.Reason != c.reason || x.Note != c.note) {
				t.Errorf("%+v: shown as %+v", c, x)
			}
		}
	}

	rule := model.ScanFinding{ID: "evt.rule", Subject: "Suspicious logon", Severity: High}
	cleared := finding("signin.log_cleared", "System")
	short := func() model.ScanReport { return windows(AreaEvents, "partial", "log_short") }
	sc := after(windows("", "", "", rule, cleared), short()) // found at now, scanned again a day later
	if v := viewOf("dev_1", sc, now.Add(openFor-time.Second)); !slices.Equal(statuses(v), []string{"Suspicious logon=not_rechecked", "System=resolved"}) || !v.Complete {
		t.Errorf("a short log: %v, complete %v", statuses(v), v.Complete)
	}
	if v := viewOf("dev_1", sc, now.Add(openFor)); v.Expired != 1 || v.Counts.High != 0 {
		t.Errorf("after 30 days: expired %d, %+v", v.Expired, v.Counts)
	}
	if v := viewOf("dev_1", after(windows("", "", "", rule), short(), windows("", "", "")), now.Add(48*time.Hour)); !slices.Equal(statuses(v), []string{"Suspicious logon=resolved"}) {
		t.Errorf("a full check: %v", statuses(v))
	}
	// A cleared log is a sign-in finding: a short log there settles it no more
	// than the event rules'.
	if v := viewOf("dev_1", after(windows("", "", "", cleared), windows(AreaSignin, "partial", "log_short")), now); !slices.Equal(statuses(v), []string{"System=not_rechecked"}) || v.Complete {
		t.Errorf("a clearing behind a short log: %v, complete %v", statuses(v), v.Complete)
	}
}

// A report the device cut at 200 findings, though it says every area is ok:
// not complete, and it settles nothing, also when two of its lines are the
// same finding and 199 are left.
func TestCappedReportIsNotComplete(t *testing.T) {
	for name, dup := range map[string]bool{"200 findings": false, "one sent twice": true} {
		var fs []string
		for i := range 200 {
			if dup && i == 199 {
				i = 0
			}
			// six checks, each below the limit of one check
			id := []string{"signin.new_source", "signin.failed_burst", "account.new_user", "persist.new_task", "persist.new_service", "config.wide_listener"}[i%6]
			fs = append(fs, fmt.Sprintf(`{"t":"f","id":"%s","sub":"s%d"}`, id, i))
		}
		rep := mustParse(t, strings.Replace(report(fs...), `"capped":false`, `"capped":true`, 1))
		if Uncovered(rep) != 0 || len(rep.Dropped) != 0 || !rep.Capped || Complete(rep) {
			t.Errorf("%s: uncovered %d, dropped %v, capped %v, complete %v", name, Uncovered(rep), rep.Dropped, rep.Capped, Complete(rep))
		}
		sc := &model.DeviceScan{}
		old := whole(1, finding("config.ssh_empty_passwords", "yes"), finding("account.uid0", "toor"), finding("config.wide_listener", "old"))
		old.CollectedAt = now.Add(-time.Hour)
		add(sc, &old)
		add(sc, rep)
		v, s := viewOf("dev_1", sc, now), StatusOf(sc, now)
		if len(sc.Resolved) != 0 || len(sc.Open) != 3 {
			t.Errorf("%s: it settled %+v", name, sc.Resolved)
		}
		if v.Complete || v.History[0].Complete || s.Complete || !s.Capped || !v.Latest.Capped {
			t.Errorf("%s: shown as complete: %+v", name, s)
		}
	}
	// Nothing found and capped is no clean result either.
	empty := with(whole(1), func(r *model.ScanReport) { r.Capped = true })
	if v := viewOf("dev_1", after(empty), now); v.State != "incomplete" || v.Complete {
		t.Errorf("empty and capped: %s", v.State)
	}
}

// More than 40 vulnerable packages: the client lists the most serious and
// says top_only. The scan is complete and settles everything but packages.
func TestTopOnlySettlesTheRest(t *testing.T) {
	pkg := func(name string) model.ScanFinding {
		return model.ScanFinding{ID: "vuln.package", Subject: name, Severity: High}
	}
	lynis := model.ScanFinding{ID: "harden.lynis", Subject: "SSH-7408", Severity: Low}
	old := whole(3, pkg("zlib"), lynis, finding("account.uid0", "toor"), finding("malware.yara", "y"), finding("config.wide_listener", "tcp 1"))
	top := func(area, reason string) model.ScanReport {
		var fs []model.ScanFinding
		for i := range perCheck {
			fs = append(fs, pkg(fmt.Sprintf("p%02d", i)))
		}
		return with(whole(3, fs...), func(r *model.ScanReport) {
			for i := range r.Coverage {
				if r.Coverage[i].Area == area {
					r.Coverage[i].Status, r.Coverage[i].Reason = "partial", reason
				}
			}
		})
	}
	// The same for a system Trivy does not support: no package is settled.
	unsup := with(whole(3), func(r *model.ScanReport) {
		for i := range r.Coverage {
			if r.Coverage[i].Area == AreaVuln {
				r.Coverage[i].Status, r.Coverage[i].Reason = "skipped", "unsupported_os"
			}
		}
	})
	if sc := after(old, unsup); len(sc.Open) != 1 || sc.Open[0].Subject != "zlib" || len(sc.Resolved) != 4 {
		t.Errorf("unsupported: open %+v, resolved %d", sc.Open, len(sc.Resolved))
	}
	// Every row of the history says so, not only the latest.
	if h := viewOf("dev_1", after(unsup, old, unsup), now).History; !slices.Equal(h[0].NotChecked, []string{AreaVuln}) || h[1].NotChecked != nil || !slices.Equal(h[2].NotChecked, []string{AreaVuln}) {
		t.Errorf("history %+v", h)
	}
	for _, c := range []struct {
		area, reason string
		complete     bool
		open         []string
	}{
		{AreaVuln, "top_only", true, []string{"zlib"}},
		{AreaHarden, "top_only", true, []string{"SSH-7408"}},
		{AreaVuln, "timeout", false, []string{"zlib"}},
		{AreaConfig, "top_only", false, []string{"tcp 1"}},
	} {
		sc := after(old, top(c.area, c.reason))
		var open []string
		for _, o := range sc.Open {
			open = append(open, o.Subject)
		}
		v, s := viewOf("dev_1", sc, sc.Reports[0].CollectedAt), StatusOf(sc, sc.Reports[0].CollectedAt)
		if v.Complete != c.complete || s.Complete != c.complete || s.Capped {
			t.Errorf("%s/%s: complete %v, Health %+v", c.area, c.reason, v.Complete, s)
		}
		if !slices.Equal(open, c.open) || len(sc.Resolved) != 5-len(c.open) {
			t.Errorf("%s/%s: open %v, resolved %d", c.area, c.reason, open, len(sc.Resolved))
		}
	}
}

// Clear lets go of malware no scan can settle; a later detection is new.
func TestClearLetsGoOfMalware(t *testing.T) {
	mal, uid0 := finding(malwareID, "clamav|M|unknown"), finding("account.uid0", "a")
	note := func(at time.Time, fs ...model.ScanFinding) *model.ScanReport {
		r := whole(3, fs...)
		setCover(&r, AreaMalware, "partial")
		setCover(&r, AreaAccount, "partial")
		r.CollectedAt = at
		return &r
	}
	for name, before := range map[string]int{"cleared before the next scan": 0, "cleared while carried": 1} {
		sc := &model.DeviceScan{}
		add(sc, note(now, mal, uid0))
		for i := range before {
			add(sc, note(now.Add(time.Duration(i+1)*time.Hour)))
		}
		MalwareCleared(sc, now.Add(2*time.Hour))
		add(sc, note(now.Add(3*time.Hour)))
		if len(sc.Open) != 1 || sc.Open[0].ID != "account.uid0" || len(sc.Resolved) != 0 {
			t.Errorf("%s: open %+v, resolved %+v", name, sc.Open, sc.Resolved)
		}
		add(sc, note(now.Add(4*time.Hour), mal))
		add(sc, note(now.Add(5*time.Hour)))
		if len(sc.Open) != 2 {
			t.Errorf("%s: a later detection went with the old Clear: %+v", name, sc.Open)
		}
	}
}

// Not checked again for 30 days: no longer counted nor listed, but how many
// is said. Malware stays.
func TestCarriedFindingsExpire(t *testing.T) {
	uid0, yara, mal := finding("account.uid0", "a"), finding("malware.yara", "y"), finding(malwareID, "clamav|M|unknown")
	cut := func(at time.Time) *model.ScanReport {
		r := whole(1)
		r.Ended, r.CollectedAt = false, at
		return &r
	}
	sc := after(whole(3, uid0, yara, mal)) // seen at now
	add(sc, cut(now.Add(time.Hour)))
	for _, c := range []struct {
		age     time.Duration
		counts  Counts
		expired int
	}{
		{openFor - time.Second, Counts{Critical: 2, High: 1}, 0},
		{openFor, Counts{Critical: 1, High: 1}, 1},
		{10 * openFor, Counts{Critical: 1, High: 1}, 1}, // no report since, so nothing was deleted
	} {
		v, s := viewOf("dev_1", sc, now.Add(c.age)), StatusOf(sc, now.Add(c.age))
		if v.Counts != c.counts || s.Counts != c.counts || s.NotRechecked != c.counts || v.Expired != c.expired || s.Expired != c.expired || len(v.Findings) != c.counts.total() {
			t.Errorf("after %v: %+v, expired %d, listed %v", c.age, v.Counts, v.Expired, statuses(v))
		}
	}
	// What the latest report found itself is not carried over and does not expire.
	if v := viewOf("dev_1", after(whole(1, uid0)), now.Add(10*openFor)); v.Counts.Critical != 1 || v.Expired != 0 {
		t.Errorf("the latest report's own: %+v", v)
	}

	// Later reports keep the count until the finding is deleted.
	add(sc, cut(now.Add(openFor)))
	if len(sc.Open) != 3 || StatusOf(sc, now.Add(openFor)).Expired != 1 {
		t.Errorf("at 30 days: %+v", sc.Open)
	}
	again := sc.Open
	add(sc, cut(now.Add(forgetAfter)))
	if len(sc.Open) != 2 || StatusOf(sc, now.Add(forgetAfter)).Expired != 0 {
		t.Errorf("at 90 days: %+v", sc.Open)
	}
	// Found again after it expired: back, as new.
	sc.Open = again
	r := whole(1, uid0)
	r.CollectedAt = now.Add(openFor + time.Hour)
	add(sc, &r)
	if v := viewOf("dev_1", sc, r.CollectedAt); v.Expired != 0 || v.Counts.Critical != 2 || !slices.Contains(statuses(v), "a=new") {
		t.Errorf("found again: %v", statuses(v))
	}
}

// "<" is one byte on the wire and six in state.json: what is stored is
// bounded as it is stored, worst first, and the report says it was cut.
func TestStoredSizeIsBounded(t *testing.T) {
	size := func(v any) int {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return len(b)
	}
	hostile := func(pre string) []string {
		fs := []string{`{"t":"f","id":"account.uid0","sub":"toor"}`}
		for i := range 199 {
			fs = append(fs, fmt.Sprintf(`{"t":"f","id":"config.wide_listener","sub":"%s%03d%s"}`, pre, i, strings.Repeat("<", 190)))
		}
		return fs
	}
	rep := mustParse(t, report(hostile("a")...))
	if len(rep.Findings) != 200 || rep.Capped {
		t.Fatalf("%d findings", len(rep.Findings))
	}
	sc := &model.DeviceScan{}
	add(sc, rep)
	got := &sc.Reports[0]
	if n := len(got.Findings); n < 10 || n >= 200 || !got.Capped || Complete(got) || got.Findings[0].ID != "account.uid0" {
		t.Fatalf("%d findings, capped %v, first %+v", n, got.Capped, got.Findings[0])
	}
	for _, c := range got.Coverage {
		if (c.Area == AreaConfig) != (c.Status == "partial" && c.Reason == "too_many") {
			t.Errorf("%+v", c)
		}
	}
	// Report after report with new ones: the whole record stays bounded.
	for i := range 20 {
		r := mustParse(t, report(hostile(fmt.Sprint("b", i))...))
		r.Ended = i < 10 // the first ones settle what came before, the rest carry it on
		add(sc, r)
		for what, l := range map[string][]model.ScanOpen{"open": sc.Open, "resolved": sc.Resolved} {
			if n := size(l); n > maxStored+2 {
				t.Fatalf("%s: %d findings in %d bytes", what, len(l), n)
			}
		}
	}
	if n := size(sc); n > 8*maxStored {
		t.Errorf("the record takes %d bytes", n)
	}
	if n := size(sc.Open); n > maxStored+2 || len(sc.Open) == 0 {
		t.Errorf("open: %d findings in %d bytes", len(sc.Open), n)
	}
	// An ordinary full report is not cut.
	var fs []string
	for i := range 200 {
		fs = append(fs, fmt.Sprintf(`{"t":"f","id":"config.wide_listener","sub":"%03d%s"}`, i, strings.Repeat("a", 197)))
	}
	sc = &model.DeviceScan{}
	add(sc, mustParse(t, report(fs...)))
	if len(sc.Reports[0].Findings) != 200 || sc.Reports[0].Capped {
		t.Errorf("%d findings, capped %v", len(sc.Reports[0].Findings), sc.Reports[0].Capped)
	}
}

func TestEveryRefusalHasAReason(t *testing.T) {
	for _, e := range []error{errNoReport, errHead, errTwoHeads, errAfterEnd, errLevel} {
		if refusals[e] == "" {
			t.Errorf("%v has no reason for the API", e)
		}
	}
}
