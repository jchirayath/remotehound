package health

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/client"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/tasks"
)

// Levels, best first. A device's status is its worst issue's level, or ok.
const (
	OK       = "ok"
	Info     = "info"
	Warning  = "warning"
	Critical = "critical"
)

// Rank orders levels (unknown values rank as ok).
func Rank(level string) int {
	switch level {
	case Info:
		return 1
	case Warning:
		return 2
	case Critical:
		return 3
	}
	return 0
}

// Rule IDs (stable: the UI, the notifier's once-a-day key and the docs use them).
const (
	RuleOffline        = "offline"
	RuleUnsupportedOS  = "os_unsupported"
	RuleSecurity       = "security_updates"
	RuleUpdates        = "updates_pending"
	RuleMacOSUpgrade   = "macos_upgrade"
	RuleDisk           = "disk_low"
	RuleBattery        = "battery_service"
	RuleSleepAC        = "sleep_on_ac"
	RuleClientOld      = "client_old"
	RuleInventoryStale = "inventory_stale"
)

// Rules lists every rule in evaluation (and display) order, with what it checks.
var Rules = []struct{ ID, Checks string }{
	{RuleOffline, "offline longer than the warning / critical days (Settings)"},
	{RuleUnsupportedOS, "macOS older than the oldest version Apple still patches (critical)"},
	{RuleSecurity, "security updates pending (warning), for longer than the critical days (critical)"},
	{RuleUpdates, "more pending updates than the threshold (warning)"},
	{RuleMacOSUpgrade, "a newer major macOS is on offer (info; never a fix task: upgrades are done at the Mac)"},
	{RuleDisk, "free space on / under the warning / critical percent"},
	{RuleBattery, "battery condition is not Normal (warning)"},
	{RuleSleepAC, "sleeps on AC power, which drops the tunnel (warning)"},
	{RuleClientOld, "client older than this server's (info; warning when it cannot collect health)"},
	{RuleInventoryStale, "no inventory for longer than the stale days while collection is on (warning)"},
}

// MacOSOldestSupported is the oldest macOS that still gets security updates.
// Keep it equal to MACOS_OLDEST_SUPPORTED in web/ui/lib/format.js (a test
// checks); raise it each autumn.
const MacOSOldestSupported = 15

// tooOld: d's client is older than the first version that runs task
// (tasks.Def.MinClient), so the server never sends it there.
func tooOld(d *model.Device, task string) bool {
	def := tasks.Lookup(task)
	return def != nil && tasks.ClientTooOld(d, def) != ""
}

// FixTask is a catalog task that fixes an issue, with its parameters.
type FixTask struct {
	Task   string            `json:"task"`
	Params map[string]string `json:"params"`
	// Available: the device can run it now (level, OS, transport); when not,
	// Why says why (the same reasons as the Run task dialog).
	Available bool   `json:"available"`
	Why       string `json:"why,omitempty"`
}

// Issue is one rule that is not ok.
type Issue struct {
	Rule    string   `json:"rule"`
	Level   string   `json:"level"`
	Title   string   `json:"title"`
	Reason  string   `json:"reason"`
	Fix     string   `json:"fix"`
	FixTask *FixTask `json:"fix_task,omitempty"`
}

// MutedIssue is a muted finding with who muted it and when.
type MutedIssue struct {
	Issue
	MutedBy    string    `json:"muted_by"`
	MutedAt    time.Time `json:"muted_at"`
	MutedUntil time.Time `json:"muted_until"`
}

// Mute lengths, in days.
const (
	MuteDaysDefault = 90
	MuteDaysMax     = 365
)

// Mutable says whether rule is a finding that can be muted on a device: every
// rule except the security ones. posture_* are cleared or acknowledged in the
// posture flow, by an admin with a passkey (ADR-0015, S10). scan_* each stand
// for every finding of the security scans, so a mute would hide new ones too,
// and who may edit a device may not even read them (ADR-0025).
func Mutable(rule string) bool {
	return Known(rule) && !strings.HasPrefix(rule, "posture_") && !strings.HasPrefix(rule, "scan_")
}

// Known reports whether rule is one of this server's health rules.
func Known(rule string) bool {
	for _, r := range Rules {
		if r.ID == rule {
			return true
		}
	}
	return false
}

// Inventory states.
const (
	InvFresh    = "fresh"     // collected within the stale days
	InvStale    = "stale"     // older than that
	InvNone     = "none"      // the device can run it, but nothing has arrived yet
	InvTasksOff = "tasks_off" // the device cannot run system.inventory (InventoryWhy says why)
)

// Report is a device's health.
type Report struct {
	Status string  `json:"status"`
	Issues []Issue `json:"issues"`
	// Muted: findings someone muted on this device, at or below the level they
	// had then; they count for nothing (status, lists, digests). A finding
	// that gets worse leaves this list and is an issue again.
	Muted          []MutedIssue `json:"muted"`
	Inventory      string       `json:"inventory"`
	InventoryWhy   string       `json:"inventory_why,omitempty"`
	CollectedAt    *time.Time   `json:"collected_at,omitempty"`
	CollectEnabled bool         `json:"collect_enabled"`
	EvaluatedAt    time.Time    `json:"evaluated_at"`
}

// Brief is the health in the device list: the worst level, how many issues
// are warning or worse, and the worst issue's title.
type Brief struct {
	Status string `json:"status"`
	Issues int    `json:"issues"`
	Top    string `json:"top,omitempty"`
}

// BriefOf shortens a report for the device list.
func BriefOf(r Report) Brief {
	b := Brief{Status: r.Status}
	for _, i := range r.Issues {
		if Rank(i.Level) >= Rank(Warning) {
			b.Issues++
		}
	}
	if len(r.Issues) > 0 {
		b.Top = r.Issues[0].Title
	}
	return b
}

// Input is everything one evaluation reads. Health may be nil (no record).
type Input struct {
	Device   *model.Device
	Health   *model.DeviceHealth
	Settings model.Settings
	Online   bool
	Now      time.Time
	// CollectSince: when the live health schedule was created (nil = collection off).
	CollectSince *time.Time
	// Posture: the device's posture reports and quarantine (ADR-0015); may be nil.
	Posture *model.DevicePosture
	// Scan: the device's security scan reports (ADR-0025); may be nil.
	Scan *model.DeviceScan
}

// CollectSince returns when the live health collection schedule was created,
// or nil when collection is off.
func CollectSince(st *model.State) *time.Time {
	if !st.Settings.HealthCollect {
		return nil
	}
	var since *time.Time
	for _, sch := range st.TaskSchedules {
		if sch.System == model.SystemHealth && !sch.Finished && (since == nil || sch.CreatedAt.Before(*since)) {
			t := sch.CreatedAt
			since = &t
		}
	}
	return since
}

var (
	clientSHRe  = regexp.MustCompile(`(?m)^RH_CLIENT_VERSION=([0-9]{1,6})\b`)
	clientPS1Re = regexp.MustCompile(`\$ClientVersion = '([0-9]{1,6})'`)
	currentSH   = firstInt(clientSHRe, client.BootstrapSH)
	currentPS1  = firstInt(clientPS1Re, client.BootstrapPS1)
)

func firstInt(re *regexp.Regexp, s string) int {
	if m := re.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// CurrentClient is the client version this server ships for an OS (0 = unknown).
func CurrentClient(os string) int {
	switch os {
	case "macos", "linux":
		return currentSH
	case "windows":
		return currentPS1
	}
	return 0
}

func days(d time.Duration) int { return int(d.Hours() / 24) }

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

func fix(d *model.Device, task string, params map[string]string, set *model.Settings) *FixTask {
	f := &FixTask{Task: task, Params: params}
	f.Available, f.Why = tasks.Eligible(d, tasks.Lookup(task), set)
	return f
}

// MacPatchSkipsUpgrades is the first macOS/Linux client whose os.patch never
// installs a newer major macOS (CLIENT_PROTOCOL 12.6). An older Mac gets no
// os.patch fix task: on it the task would install the upgrade too.
const MacPatchSkipsUpgrades = 17

// patchFix is the os.patch fix task for d, or nil (with the words to use
// instead) where running it could upgrade a Mac to a new major macOS.
func patchFix(d *model.Device, set *model.Settings) (string, *FixTask) {
	if d.OS == "macos" {
		if v, err := strconv.Atoi(d.ClientVersion); err != nil || v < MacPatchSkipsUpgrades {
			return fmt.Sprintf("Install them at the Mac (System Settings, Software Update), one by one. The Install OS updates task on this client would also install a new major macOS: update the client to v%d or later first.", MacPatchSkipsUpgrades), nil
		}
	}
	return "Install OS updates (the Install OS updates task, or on the machine).", fix(d, "os.patch", map[string]string{"restart": "never"}, set)
}

func macMajor(v string) int {
	n, err := strconv.Atoi(strings.SplitN(strings.TrimSpace(v), ".", 2)[0])
	if err != nil {
		return 0
	}
	return n
}

// Evaluate runs every rule. It is pure: the same input gives the same report.
func Evaluate(in Input) Report {
	d, now, set := in.Device, in.Now.UTC(), in.Settings
	set.HealthDefaults()
	rep := Report{Status: OK, Issues: []Issue{}, Muted: []MutedIssue{}, EvaluatedAt: now, CollectEnabled: in.CollectSince != nil}
	var inv *model.Inventory
	if in.Health != nil && in.Health.Latest != nil {
		inv = in.Health.Latest
		t := inv.CollectedAt
		rep.CollectedAt = &t
	}
	staleAfter := time.Duration(set.HealthInventoryStaleDays) * 24 * time.Hour
	invOK, invWhy := tasks.Eligible(d, tasks.Lookup(tasks.InventoryTask), &set)
	switch {
	case inv != nil && now.Sub(inv.CollectedAt) <= staleAfter:
		rep.Inventory = InvFresh
	case inv != nil:
		rep.Inventory = InvStale
	case invOK:
		rep.Inventory = InvNone
	default:
		rep.Inventory = InvTasksOff
	}
	if !invOK {
		rep.InventoryWhy = invWhy
	}
	if d.Status != model.DeviceActive {
		return rep // a disabled device needs no attention
	}
	add := func(i Issue) { rep.Issues = append(rep.Issues, i) }

	// Offline for long (what the server knows).
	if !in.Online && !d.LastSeenAt.IsZero() {
		off := now.Sub(d.LastSeenAt)
		lvl := ""
		switch {
		case off > time.Duration(set.HealthOfflineCritDays)*24*time.Hour:
			lvl = Critical
		case off > time.Duration(set.HealthOfflineWarnDays)*24*time.Hour:
			lvl = Warning
		}
		if lvl != "" {
			add(Issue{Rule: RuleOffline, Level: lvl, Title: "Offline for " + plural(days(off), "day", "days"),
				Reason: "Last seen " + d.LastSeenAt.UTC().Format("2006-01-02") + ".",
				Fix:    "Check that the machine is on and has a network; its tunnel reconnects by itself. If it was retired, disable or delete it."})
		}
	}

	// Unsupported OS (the support badge: macOS older than the oldest patched).
	osVer := d.OSVersion
	if inv != nil && inv.OSVersion != "" {
		osVer = inv.OSVersion
	}
	if d.OS == "macos" {
		if m := macMajor(osVer); m > 0 && m < MacOSOldestSupported {
			// Only the parsed major number goes into the title and reason (they reach
			// the health digest email): no device-supplied text.
			add(Issue{Rule: RuleUnsupportedOS, Level: Critical, Title: fmt.Sprintf("No security updates (macOS %d)", m),
				Reason: fmt.Sprintf("Apple no longer patches macOS %d; only %d and newer get security fixes.", m, MacOSOldestSupported),
				Fix:    "Upgrade macOS if the hardware allows it, or plan to replace the Mac."})
		}
	}

	if inv != nil {
		// Security updates pending (and for how long).
		if inv.UpdatesSecurity != nil && *inv.UpdatesSecurity > 0 {
			n := *inv.UpdatesSecurity
			lvl, reason := Warning, plural(n, "security update is", "security updates are")+" waiting to be installed."
			if h := in.Health; h != nil && h.SecuritySince != nil {
				age := now.Sub(*h.SecuritySince)
				reason += " First seen " + h.SecuritySince.UTC().Format("2006-01-02") + "."
				if age > time.Duration(set.HealthSecurityCritDays)*24*time.Hour {
					lvl = Critical
					reason += fmt.Sprintf(" Pending for over %d days.", set.HealthSecurityCritDays)
				}
			}
			words, ft := patchFix(d, &set)
			add(Issue{Rule: RuleSecurity, Level: lvl, Title: "Security updates pending", Reason: reason, Fix: words, FixTask: ft})
		}
		// Many updates pending.
		if inv.UpdatesPending != nil && *inv.UpdatesPending > set.HealthUpdatesWarn {
			words, ft := patchFix(d, &set)
			add(Issue{Rule: RuleUpdates, Level: Warning, Title: plural(*inv.UpdatesPending, "update", "updates") + " pending",
				Reason: fmt.Sprintf("More than %d updates are waiting.", set.HealthUpdatesWarn), Fix: words, FixTask: ft})
		}
		// A newer major macOS on offer: worth knowing, never installed by a task.
		if d.OS == "macos" && inv.UpdatesMajor != nil && *inv.UpdatesMajor > 0 {
			add(Issue{Rule: RuleMacOSUpgrade, Level: Info, Title: "New major macOS available",
				Reason: "Apple offers an upgrade to a newer major version of macOS. The Install OS updates task never installs it (client 17 and later).",
				Fix:    "Upgrade at the Mac when you are ready, after checking that the Mac and its apps support the new version. On a Mac that runs OpenCore Legacy Patcher, upgrade only through the patcher, never Apple's own upgrade button."})
		}
		// Low disk.
		if inv.DiskTotalKB != nil && inv.DiskFreeKB != nil && *inv.DiskTotalKB > 0 {
			pct := float64(*inv.DiskFreeKB) * 100 / float64(*inv.DiskTotalKB)
			lvl := ""
			switch {
			case pct < float64(set.HealthDiskCritPct):
				lvl = Critical
			case pct < float64(set.HealthDiskWarnPct):
				lvl = Warning
			}
			if lvl != "" {
				add(Issue{Rule: RuleDisk, Level: lvl, Title: fmt.Sprintf("Low disk space (%.0f%% free)", pct),
					Reason: fmt.Sprintf("%.1f GiB free of %.1f GiB on /.", float64(*inv.DiskFreeKB)/(1<<20), float64(*inv.DiskTotalKB)/(1<<20)),
					Fix:    "Free space on the machine (empty the trash, remove old downloads and caches). OS updates need about 2 GiB free."})
			}
		}
		// Battery service.
		if inv.BatteryCondition != "" && !strings.EqualFold(inv.BatteryCondition, "Normal") {
			r := "The battery reports \"" + inv.BatteryCondition + "\"."
			if inv.BatteryCycles != nil {
				r += " " + plural(*inv.BatteryCycles, "charge cycle", "charge cycles") + "."
			}
			add(Issue{Rule: RuleBattery, Level: Warning, Title: "Battery needs service", Reason: r,
				Fix: "Have the battery checked or replaced; keep the machine on AC power meanwhile."})
		}
		// Sleep on AC drops the tunnel.
		if inv.SleepACMinutes != nil && *inv.SleepACMinutes > 0 {
			add(Issue{Rule: RuleSleepAC, Level: Warning, Title: "Sleeps on AC power",
				Reason:  fmt.Sprintf("The computer sleeps after %s idle on AC power: the device will drop its tunnel when idle.", plural(*inv.SleepACMinutes, "minute", "minutes")),
				Fix:     "Turn computer sleep off on AC power with the Power settings task (sleep 0 on AC).",
				FixTask: fix(d, "power.set", map[string]string{"on": "ac", "sleep_minutes": "0"}, &set)})
		}
	}

	// Client older than this server's.
	if d.Transport == model.TransportScript {
		cur := CurrentClient(d.OS)
		if have, err := strconv.Atoi(d.ClientVersion); err == nil && cur > 0 && have < cur {
			lvl, reason := Info, fmt.Sprintf("The device runs client v%d; this server ships v%d.", have, cur)
			if in.CollectSince != nil && tooOld(d, tasks.InventoryTask) {
				lvl = Warning
				reason += " It cannot collect health facts until it is updated."
			}
			if set.PostureCollect && tooOld(d, tasks.PostureTask) {
				lvl = Warning
				reason += " It cannot check its security posture until it is updated."
			}
			ft := fix(d, "client.update", map[string]string{}, &set)
			how := "Update the client: the Update the RemoteHound client task (needs task level custom, or a signed version from Settings, Client updates), or re-run the enroll command on the machine."
			if d.OS == "windows" {
				how = "Update the client: the Update the RemoteHound client task (Windows client 10 or later at level catalog, with a signed version from Settings, Client updates), or re-run the enroll command on the machine."
			}
			add(Issue{Rule: RuleClientOld, Level: lvl, Title: "Client update available", Reason: reason, Fix: how, FixTask: ft})
		}
	}

	// Inventory missing or old while collection is on.
	if in.CollectSince != nil && invOK {
		switch {
		case inv != nil && now.Sub(inv.CollectedAt) > staleAfter:
			add(Issue{Rule: RuleInventoryStale, Level: Warning, Title: "Health facts out of date",
				Reason: "The last inventory is from " + inv.CollectedAt.UTC().Format("2006-01-02") + ".",
				Fix:    "Collect them now; if it keeps failing, look at the device's task history.", FixTask: fix(d, tasks.InventoryTask, map[string]string{}, &set)})
		case inv == nil && now.Sub(*in.CollectSince) > staleAfter:
			add(Issue{Rule: RuleInventoryStale, Level: Warning, Title: "No health facts yet",
				Reason: "Collection has been on since " + in.CollectSince.UTC().Format("2006-01-02") + " but this device has sent none.",
				Fix:    "Collect them now; if it keeps failing, look at the device's task history.", FixTask: fix(d, tasks.InventoryTask, map[string]string{}, &set)})
		}
	}

	// Security posture (ADR-0015).
	postureIssues(in, &set, now, add)

	// Security scan (ADR-0025).
	scanIssues(in.Scan, now, add)

	slices.SortStableFunc(rep.Issues, func(a, b Issue) int { return Rank(b.Level) - Rank(a.Level) })
	if h := in.Health; h != nil && len(h.Muted) > 0 {
		shown := make([]Issue, 0, len(rep.Issues))
		for _, i := range rep.Issues {
			if m, ok := h.Muted[i.Rule]; ok && Mutable(i.Rule) && Rank(i.Level) <= Rank(m.Level) && in.Now.Before(m.Until) {
				rep.Muted = append(rep.Muted, MutedIssue{Issue: i, MutedBy: m.By, MutedAt: m.At, MutedUntil: m.Until})
				continue
			}
			shown = append(shown, i)
		}
		rep.Issues = shown
	}
	if len(rep.Issues) > 0 {
		rep.Status = rep.Issues[0].Level
	}
	return rep
}
