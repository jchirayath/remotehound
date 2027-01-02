package health

import (
	"fmt"
	"time"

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
		{RuleScanFindings, "security scans found critical findings (critical) or high ones (warning) that no later scan showed to be gone; one not checked again for 30 days stops counting, except malware"},
		{RuleScanIncomplete, "the latest security scan could not look at everything, or its report was refused (info); normal limits such as cloud files do not count"},
	}...)
}

func scanIssues(sc *model.DeviceScan, now time.Time, add func(Issue)) {
	s := secscan.StatusOf(sc, now)
	day := func(t time.Time) string { return t.UTC().Format("2006-01-02") }
	from := fmt.Sprintf("the level %d scan of %s", s.Level, day(s.At))
	c, lvl, what := s.Counts, "", ""
	switch {
	case c.Critical > 0 && c.High > 0:
		lvl, what = Critical, fmt.Sprintf("%d critical and %d high findings", c.Critical, c.High)
	case c.Critical > 0:
		lvl, what = Critical, plural(c.Critical, "critical finding", "critical findings")
	case c.High > 0:
		lvl, what = Warning, plural(c.High, "high finding", "high findings")
	}
	if lvl != "" {
		switch old := s.NotRechecked.Critical + s.NotRechecked.High; {
		case old == 0:
			what += " in " + from + "."
		case old == c.Critical+c.High:
			what += " from earlier scans, not checked again since " + day(s.OldestAt) + "."
		default:
			what += fmt.Sprintf(" up to %s; %d of them not checked again since %s.", from, old, day(s.OldestAt))
		}
		add(Issue{Rule: RuleScanFindings, Level: lvl, Title: "Security scan found problems", Reason: what,
			Fix: "An admin can read them on the device's Security scan card. Fix them, then scan again at the same level or higher."})
	}
	reason := ""
	switch {
	case s.Refused != nil:
		reason = fmt.Sprintf("The level %d scan of %s gave no report the server could accept, so the result shown is older.", s.Refused.Level, day(s.Refused.At))
		if !s.Scanned {
			reason = fmt.Sprintf("The level %d scan of %s gave no report the server could accept.", s.Refused.Level, day(s.Refused.At))
		}
	case !s.Scanned || s.Complete:
		return
	case s.Uncovered > 0:
		reason = capital(from) + " could not fully check " + plural(s.Uncovered, "area", "areas") + "."
	case s.Capped:
		reason = capital(from) + " found more than a report can hold, so some findings are missing."
	default:
		reason = "Part of " + from + " is missing."
	}
	add(Issue{Rule: RuleScanIncomplete, Level: Info, Title: "Security scan incomplete", Reason: reason,
		Fix: "An admin can see why on the device's Security scan card (for example, a tool that Settings does not allow). Then scan again."})
}
