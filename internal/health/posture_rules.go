package health

import (
	"fmt"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/posture"
	"github.com/jchirayath/remotehound/internal/tasks"
)

// Posture rules (ADR-0015 §4): what a security.posture report says about the
// machine's protection, under a Security heading. Weaknesses never block
// anything; only the quarantine (posture_at_risk) does, and that is decided
// by the posture package, not here.
const (
	RulePostureAtRisk     = "posture_at_risk"
	RulePostureProtection = "posture_protection"
	RulePostureHardening  = "posture_hardening"
	RulePostureDetections = "posture_detections"
	RulePostureScanner    = "posture_no_scanner"
	RulePostureUnknown    = "posture_unknown"
	RulePostureIncomplete = "posture_incomplete"
)

// PostureUnknownAfter: a device that was reporting and has sent nothing for
// this long shows "posture unknown" (ADR-0015 decision 4).
const PostureUnknownAfter = 48 * time.Hour

// maxAtRiskNames is how many reasons the at-risk issue names.
const maxAtRiskNames = 20

// postureRules lists the posture rules for Rules.
var postureRules = []struct{ ID, Checks string }{
	{RulePostureAtRisk, "quarantined: its protection reported a threat, or an admin marked it (critical)"},
	{RulePostureProtection, "antivirus off, passive or absent, real-time or tamper protection off, signatures older than 7 days (warning) or 30 days (critical)"},
	{RulePostureHardening, "firewall, Gatekeeper, SIP or disk encryption off, or /etc/ld.so.preload in use (warning)"},
	{RulePostureDetections, "removed threats that never ran, ignored detections (info); rkhunter warnings or chkrootkit infected lines (warning)"},
	{RulePostureScanner, "Linux with no ClamAV signatures, rkhunter or chkrootkit (info)"},
	{RulePostureUnknown, "a device that was reporting its posture has sent nothing for 2 days (warning)"},
	{RulePostureIncomplete, "the latest report could not read the machine's detections: a threat probe failed or its detections were refused (warning)"},
}

func init() { Rules = append(Rules, postureRules...) }

func postureIssues(in Input, set *model.Settings, now time.Time, add func(Issue)) {
	p, d := in.Posture, in.Device
	if p == nil {
		return
	}
	if p.State == model.PostureAtRisk {
		var what []string
		more := 0
		for _, f := range p.Findings {
			switch {
			case f.Reason == posture.ReasonMore:
				more += len(f.More)
			case len(what) >= maxAtRiskNames:
				more++
			case f.Threat != nil:
				what = append(what, f.Threat.Name+" ("+f.Threat.State+")")
			case f.Reason == posture.ReasonManual:
				what = append(what, "marked by an admin")
			case f.Reason == posture.ReasonReenrolled:
				what = append(what, "re-enrolled while at risk")
			}
		}
		if more > 0 {
			what = append(what, fmt.Sprintf("+%d more", more))
		}
		since := ""
		if p.Since != nil {
			since = "Since " + p.Since.UTC().Format("2006-01-02 15:04") + " UTC: "
		}
		add(Issue{Rule: RulePostureAtRisk, Level: Critical, Title: "At risk: new sessions refused",
			Reason: capital(since + strings.Join(what, ", ") + "."),
			Fix:    "Check the machine (its protection's own history, a full scan), then Clear on the Posture card. Tasks still run; open sessions were not ended."})
	}
	rep := p.Latest
	if rep == nil {
		return
	}
	if now.Sub(rep.CollectedAt) > PostureUnknownAfter && d.Status == model.DeviceActive {
		add(Issue{Rule: RulePostureUnknown, Level: Warning, Title: "Security posture unknown",
			Reason:  "The last posture report is from " + rep.CollectedAt.UTC().Format("2006-01-02") + ".",
			Fix:     "Check it now. If it keeps failing, look at the device's task history and task level; something on the machine may have stopped it.",
			FixTask: fix(d, tasks.PostureTask, map[string]string{}, set)})
		return // the rest would describe an old report
	}
	if miss := posture.Incomplete(rep); len(miss) > 0 && p.State != model.PostureAtRisk {
		add(Issue{Rule: RulePostureIncomplete, Level: Warning, Title: "Threat check incomplete",
			Reason:  "The latest report could not read the machine's detections (" + strings.Join(miss, ", ") + "), so it says nothing about threats.",
			Fix:     "Check it again. If it keeps failing, read the run's output in the device's task history; the protection's log or service may be unreadable or stopped.",
			FixTask: fix(d, tasks.PostureTask, map[string]string{}, set)})
	}
	protectionIssue(rep, d, add)
	hardeningIssue(rep, d, add)
	detectionIssues(rep, set, now, add)
	if d.OS == "linux" && rep.Clamd == "" && rep.AVSigAgeHours == nil && rep.RKHunterAgeHours == nil && rep.ChkrootkitAgeHours == nil {
		add(Issue{Rule: RulePostureScanner, Level: Info, Title: "No malware scanner",
			Reason: "No ClamAV signatures, rkhunter or chkrootkit were found, so nothing can report a threat on this machine.",
			Fix:    "Install ClamAV (with clamd or a scheduled scan) if this machine should report malware."})
	}
}

func protectionIssue(rep *model.PostureReport, d *model.Device, add func(Issue)) {
	var bad []string
	lvl := Warning
	if d.OS != "linux" {
		switch rep.AVState {
		case "off":
			bad = append(bad, "antivirus off")
		case "passive":
			bad = append(bad, "antivirus passive")
		case "absent":
			bad = append(bad, "no antivirus")
		}
	}
	if rep.AVRealtime == "off" {
		bad = append(bad, "real-time protection off")
	}
	if rep.AVTamper == "off" {
		bad = append(bad, "tamper protection off")
	}
	if h := rep.AVSigAgeHours; h != nil && *h > 7*24 {
		bad = append(bad, fmt.Sprintf("signatures %d days old", *h/24))
		if *h > 30*24 {
			lvl = Critical
		}
	}
	if len(bad) == 0 {
		return
	}
	add(Issue{Rule: RulePostureProtection, Level: lvl, Title: "Malware protection weak", Reason: capital(strings.Join(bad, ", ")) + ".",
		Fix: "Turn the protection back on and let it update its signatures. RemoteHound only reads these settings; it never changes them."})
}

func hardeningIssue(rep *model.PostureReport, d *model.Device, add func(Issue)) {
	var bad []string
	if rep.Firewall == "off" {
		bad = append(bad, "firewall off")
	}
	if rep.Firewall == "partial" {
		bad = append(bad, "firewall off for some networks")
	}
	if rep.Gatekeeper == "off" {
		bad = append(bad, "Gatekeeper off")
	}
	if rep.SIP == "off" {
		bad = append(bad, "System Integrity Protection off")
	}
	if rep.Encryption == "off" {
		bad = append(bad, "disk encryption off")
	}
	if rep.LDPreload == "on" {
		bad = append(bad, "/etc/ld.so.preload in use (a rootkit trick, or a legitimate preload)")
	}
	if len(bad) == 0 {
		return
	}
	add(Issue{Rule: RulePostureHardening, Level: Warning, Title: "OS protections off", Reason: capital(strings.Join(bad, ", ")) + ".",
		Fix: "Turn them back on unless there is a reason; RemoteHound only reads them."})
}

func detectionIssues(rep *model.PostureReport, set *model.Settings, now time.Time, add func(Issue)) {
	var info []string
	for _, t := range rep.Threats {
		if posture.Quarantines(t, *set, now) {
			continue // a finding: the at-risk issue names it
		}
		switch {
		case posture.Quarantines(t, model.Settings{}, now):
			info = append(info, t.Name+" (on the ignore list)")
		case t.State == "remediated":
			info = append(info, t.Name+" (removed)")
		default:
			info = append(info, t.Name+" ("+t.State+")")
		}
	}
	if len(info) > 0 {
		add(Issue{Rule: RulePostureDetections, Level: Info, Title: "Threats seen and handled", Reason: capital(strings.Join(info, ", ")) + ".",
			Fix: "Nothing to do unless they keep coming back; then check how they arrive."})
	}
	var noisy []string
	if n := rep.RKHunterWarnings; n != nil && *n > 0 {
		noisy = append(noisy, plural(*n, "rkhunter warning", "rkhunter warnings"))
	}
	if n := rep.ChkrootkitInfected; n != nil && *n > 0 {
		noisy = append(noisy, plural(*n, "chkrootkit infected line", "chkrootkit infected lines"))
	}
	if len(noisy) > 0 {
		add(Issue{Rule: RulePostureDetections, Level: Warning, Title: "Rootkit checker warnings", Reason: capital(strings.Join(noisy, ", ")) + ".",
			Fix: "Read the checker's own log on the machine. Both tools often warn about legitimate changes after updates."})
	}
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
