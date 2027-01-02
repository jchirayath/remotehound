package health

// @feature:security-scan

import (
	"maps"
	"testing"

	"github.com/jchirayath/remotehound/internal/model"
)

func TestScanRules(t *testing.T) {
	ok := []model.ScanCover{{Area: "signin", Status: "ok"}}
	f := func(id, sev string) model.ScanFinding {
		return model.ScanFinding{ID: id, Subject: "ada", Severity: sev}
	}
	full := func(fs ...model.ScanFinding) model.ScanReport {
		return model.ScanReport{Level: 1, CollectedAt: t0, Coverage: ok, Ended: true, Findings: fs}
	}
	cut := full()
	cut.Ended = false
	for name, c := range map[string]struct {
		reports []model.ScanReport
		want    map[string]string // rule -> level
	}{
		"never scanned":           {nil, nil},
		"clean":                   {[]model.ScanReport{full()}, nil},
		"critical":                {[]model.ScanReport{full(f("account.uid0", ""))}, map[string]string{RuleScanFindings: Critical}},
		"high":                    {[]model.ScanReport{full(f("malware.yara", ""))}, map[string]string{RuleScanFindings: Warning}},
		"high, from a tool":       {[]model.ScanReport{full(f("vuln.package", "high"))}, map[string]string{RuleScanFindings: Warning}},
		"medium and below":        {[]model.ScanReport{full(f("signin.failed_burst", ""), f("account.new_user", ""))}, nil},
		"a normal limit":          {[]model.ScanReport{{Level: 2, CollectedAt: t0, Ended: true, Coverage: []model.ScanCover{{Area: "malware", Status: "partial", Reason: "cloud_files"}}}}, nil},
		"a real gap":              {[]model.ScanReport{{Level: 2, CollectedAt: t0, Ended: true, Coverage: []model.ScanCover{{Area: "malware", Status: "partial", Reason: "timeout"}}}}, map[string]string{RuleScanIncomplete: Info}},
		"cut short":               {[]model.ScanReport{cut}, map[string]string{RuleScanIncomplete: Info}},
		"only what stands counts": {[]model.ScanReport{full(), full(f("account.uid0", ""))}, nil},
	} {
		got := map[string]string{}
		scanIssues(&model.DeviceScan{Reports: c.reports}, t0, func(i Issue) { got[i.Rule] = i.Level })
		if len(got) != len(c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
		for r, l := range c.want {
			if got[r] != l {
				t.Errorf("%s: %v, want %v", name, got, c.want)
			}
		}
	}
	// Findings no later scan looked for again still count, with their date; a
	// refused report is never silent.
	old := model.ScanOpen{ScanFinding: f("account.uid0", ""), SeenAt: t0.AddDate(0, 0, -3), Level: 3}
	refused := &model.ScanRefusal{RunID: "r", At: t0, Level: 2, Reason: "bad_head"}
	day, before := t0.Format("2006-01-02"), t0.AddDate(0, 0, -3).Format("2006-01-02")
	for name, c := range map[string]struct {
		sc   model.DeviceScan
		want map[string]string // rule -> reason
	}{
		"only older": {model.DeviceScan{Reports: []model.ScanReport{full()}, Open: []model.ScanOpen{old}},
			map[string]string{RuleScanFindings: "1 critical finding from earlier scans, not checked again since " + before + "."}},
		"both": {model.DeviceScan{Reports: []model.ScanReport{full(f("malware.yara", ""))}, Open: []model.ScanOpen{old}},
			map[string]string{RuleScanFindings: "1 critical and 1 high findings up to the level 1 scan of " + day + "; 1 of them not checked again since " + before + "."}},
		"only older, expired": {model.DeviceScan{Reports: []model.ScanReport{full()}, Open: []model.ScanOpen{{ScanFinding: f("account.uid0", ""), SeenAt: t0.AddDate(0, 0, -30), Level: 3}}},
			map[string]string{}},
		"refused after a clean one": {model.DeviceScan{Reports: []model.ScanReport{full()}, Refused: refused},
			map[string]string{RuleScanIncomplete: "The level 2 scan of " + day + " gave no report the server could accept, so the result shown is older."}},
		"capped, every area ok": {model.DeviceScan{Reports: []model.ScanReport{{Level: 1, CollectedAt: t0, Coverage: ok, Ended: true, Capped: true}}},
			map[string]string{RuleScanIncomplete: "The level 1 scan of " + day + " found more than a report can hold, so some findings are missing."}},
		"refused, the first": {model.DeviceScan{Refused: refused},
			map[string]string{RuleScanIncomplete: "The level 2 scan of " + day + " gave no report the server could accept."}},
	} {
		got := map[string]string{}
		scanIssues(&c.sc, t0, func(i Issue) { got[i.Rule] = i.Reason })
		if !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	scanIssues(nil, t0, func(i Issue) { t.Errorf("no record: %+v", i) })
}
