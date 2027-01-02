package health

import (
	"fmt"

	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/secscan"
)

// Security scan rules (ADR-0025 §6). Everyone who may see the device sees its
// health, and findings name people, addresses and files: these issues carry
// counts only, never a subject or a check.
const (
	RuleScanFindings   = "scan_findings"
	RuleScanIncomplete = "scan_incomplete"
)

func init() {
	Rules = append(Rules, []struct{ ID, Checks string }{
		{RuleScanFindings, "the latest security scan has critical findings (critical) or high ones (warning)"},
		{RuleScanIncomplete, "the latest security scan could not look at everything (info)"},
	}...)
}

func scanIssues(sc *model.DeviceScan, add func(Issue)) {
	if sc == nil || len(sc.Reports) == 0 {
		return
	}
	rep := &sc.Reports[0]
	c := secscan.CountsOf(rep)
	from := fmt.Sprintf("the level %d scan of %s", rep.Level, rep.CollectedAt.UTC().Format("2006-01-02"))
	lvl, what := "", ""
	switch {
	case c.Critical > 0 && c.High > 0:
		lvl, what = Critical, fmt.Sprintf("%d critical and %d high findings", c.Critical, c.High)
	case c.Critical > 0:
		lvl, what = Critical, plural(c.Critical, "critical finding", "critical findings")
	case c.High > 0:
		lvl, what = Warning, plural(c.High, "high finding", "high findings")
	}
	if lvl != "" {
		add(Issue{Rule: RuleScanFindings, Level: lvl, Title: "Security scan found problems", Reason: what + " in " + from + ".",
			Fix: "An admin can read them on the device's Security scan card. Fix them, then scan again."})
	}
	if !secscan.Complete(rep) {
		reason := "Part of " + from + " is missing."
		if n := secscan.Uncovered(rep); n > 0 {
			reason = capital(from) + " could not fully check " + plural(n, "area", "areas") + "."
		}
		add(Issue{Rule: RuleScanIncomplete, Level: Info, Title: "Security scan incomplete", Reason: reason,
			Fix: "An admin can see why on the device's Security scan card (for example, a tool that Settings does not allow). Then scan again."})
	}
}
