package health

// @feature:security-scan

import (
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
		"never scanned":          {nil, nil},
		"clean":                  {[]model.ScanReport{full()}, nil},
		"critical":               {[]model.ScanReport{full(f("account.uid0", ""))}, map[string]string{RuleScanFindings: Critical}},
		"high":                   {[]model.ScanReport{full(f("malware.yara", ""))}, map[string]string{RuleScanFindings: Warning}},
		"high, from a tool":      {[]model.ScanReport{full(f("vuln.package", "high"))}, map[string]string{RuleScanFindings: Warning}},
		"medium and below":       {[]model.ScanReport{full(f("signin.failed_burst", ""), f("account.new_user", ""))}, nil},
		"cut short":              {[]model.ScanReport{cut}, map[string]string{RuleScanIncomplete: Info}},
		"only the latest counts": {[]model.ScanReport{full(), full(f("account.uid0", ""))}, nil},
	} {
		got := map[string]string{}
		scanIssues(&model.DeviceScan{Reports: c.reports}, func(i Issue) { got[i.Rule] = i.Level })
		if len(got) != len(c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
		for r, l := range c.want {
			if got[r] != l {
				t.Errorf("%s: %v, want %v", name, got, c.want)
			}
		}
	}
	scanIssues(nil, func(i Issue) { t.Errorf("no record: %+v", i) })
}
