// Package tasks is device tasks on the server (ADR-0007): the catalog the
// server knows, schedules and their targets, one run per occurrence × device,
// the scheduler job that sends runs to online devices, and the broker the
// tunnel calls for `task-fetch v1` / `task-result v1`.
//
// The device is the authority on what it runs (its level, its own parameter
// schema); the server checks the same rules first so mistakes are caught in
// the console, and never sends a run to a device whose level is too low.
package tasks

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/secscan"
)

// Param is one parameter of a catalog task (all values are strings on the wire).
type Param struct {
	Name     string   `json:"name"`
	Label    string   `json:"label"`
	Type     string   `json:"type"` // enum | int | bool | string | secret | set
	Enum     []string `json:"enum,omitempty"`
	Min      *int     `json:"min,omitempty"`
	Max      *int     `json:"max,omitempty"`
	Pattern  string   `json:"pattern,omitempty"`
	Required bool     `json:"required"`
	Default  string   `json:"default,omitempty"`
	// Choices are the allowed values of a set: a comma-separated subset,
	// every entry known, no duplicates, at most MaxItems (CLIENT_PROTOCOL §12.8).
	Choices  []Choice `json:"choices,omitempty"`
	MaxItems int      `json:"max_items,omitempty"`
	re       *regexp.Regexp
}

// Choice is one allowed value of a set parameter and what the console shows
// for it. Packages is set for a software bundle: the package IDs it installs.
type Choice struct {
	Value    string   `json:"value"`
	Label    string   `json:"label"`
	Packages []string `json:"packages,omitempty"`
}

// Def is a catalog task as the server knows it (docs/specs/CLIENT_PROTOCOL.md §12.6).
type Def struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	// Tab groups the task in the console (CLIENT_PROTOCOL §12.10): software
	// (installs and updates) | platform (OS patches, restarts, client updates) |
	// targeted (per-machine settings and facts) | scripts. Presentation only.
	Tab            string   `json:"tab"`
	Level          string   `json:"level"` // catalog | custom
	OS             []string `json:"os"`
	Idempotent     bool     `json:"idempotent"`
	Restarts       bool     `json:"restarts"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	Recurring      bool     `json:"recurring"`
	// ReadOnly: the task only reads facts and changes nothing (system.inventory).
	ReadOnly bool `json:"read_only,omitempty"`
	// AdminOutput: the output may hold personal data (log lines), so only
	// those who may read logs (admins) see it, and operators cannot run it.
	AdminOutput bool    `json:"admin_output,omitempty"`
	Params      []Param `json:"params"`
	// AtLeastOne: at least one of these parameters must be non-empty
	// (power.set's timers, software.install's bundles and packages).
	AtLeastOne []string `json:"at_least_one,omitempty"`
	// MinClient: the first client version, per OS, whose runner knows the
	// task. An older client refuses it as unknown, so Eligible does not send
	// it there (the Health view's client update issue says why).
	MinClient map[string]int `json:"min_client,omitempty"`
}

// ClientTooOld reports why d's client cannot run def (empty: it can): its
// version is below def.MinClient for its OS, or not reported.
func ClientTooOld(d *model.Device, def *Def) string {
	want := def.MinClient[d.OS]
	if want == 0 {
		return ""
	}
	have, err := strconv.Atoi(d.ClientVersion)
	if err != nil {
		return fmt.Sprintf("the device has not reported its client version (client v%d or later needed)", want)
	}
	if have < want {
		return fmt.Sprintf("the client is v%d; this task needs v%d or later (update the client)", have, want)
	}
	return ""
}

func ip(n int) *int { return &n }

// InventoryTask is the read-only health facts task (ADR-0010).
const InventoryTask = "system.inventory"

// LogsErrorsTask is the read-only error log summary (CLIENT_PROTOCOL §12.11).
const LogsErrorsTask = "logs.errors"

// PostureTask is the read-only security posture check (ADR-0015,
// CLIENT_PROTOCOL §12.13).
const PostureTask = "security.posture"

// ScanTask is the security scan (ADR-0025, CLIENT_PROTOCOL §12.15). Its time
// limit depends on its level (RunTimeout).
const ScanTask = "security.scan"

var (
	unixOS = []string{"macos", "linux"}
	allOS  = []string{"macos", "linux", "windows"}
)

const minutes = "0–180 minutes; 0 = never"

// Catalog is the server's copy of the client catalog, in display order.
var Catalog = []Def{
	// ── software: installs and updates ──
	{Name: SoftwareInstallTask, Title: "Install software", Description: "Installs packages the VM-on-Demand platform deploys, as bundles plus individual packages: Homebrew on macOS (if an administrator installed it; RemoteHound does not install Homebrew), apt or dnf on Linux, Chocolatey on Windows (WhatsApp from the Microsoft Store, for the person signed in). Packages already present are left alone; a package not available on a device's OS is skipped, not failed.",
		Tab: "software", Level: model.TaskLevelCatalog, OS: allOS, Idempotent: true, TimeoutSeconds: 3600, Recurring: true,
		Params: []Param{
			{Name: "bundles", Label: "Bundles", Type: "set", Pattern: setPattern, Choices: softwareBundles, MaxItems: setMaxItems},
			{Name: "packages", Label: "Packages", Type: "set", Pattern: setPattern, Choices: softwarePackages, MaxItems: setMaxItems},
		}, AtLeastOne: []string{"bundles", "packages"}},
	{Name: "software.update", Title: "Update software", Description: "Updates installed software: Homebrew (as the signed-in user) and the App Store CLI on macOS; apt, dnf, snap and flatpak on Linux, where present; every Chocolatey package on Windows.",
		Tab: "software", Level: model.TaskLevelCatalog, OS: allOS, Idempotent: true, TimeoutSeconds: 1800, Recurring: true},
	// ── platform: the operating system and the RemoteHound client ──
	{Name: "os.patch", Title: "Install OS updates", Description: "Installs operating system updates (softwareupdate on macOS; apt-get or dnf on Linux). On macOS it never installs a new major version such as Tahoe on Sequoia, nor any macOS update on a Mac with OpenCore Legacy Patcher (client 17 and later): install those by hand. Needs 2 GiB free and, on laptops, AC power.",
		Tab: "platform", Level: model.TaskLevelCatalog, OS: unixOS, Idempotent: true, Restarts: true, TimeoutSeconds: 3 * 3600, Recurring: true,
		Params: []Param{
			{Name: "restart", Label: "Restart", Type: "enum", Enum: []string{"never", "if-required"}, Default: "never"},
			{Name: "allow_battery", Label: "Also on battery", Type: "bool", Default: "false"},
		}},
	{Name: "system.restart", Title: "Restart", Description: "Restarts the machine after a delay (macOS, Linux and Windows). Skipped while someone is signed in at the screen unless forced.",
		Tab: "platform", Level: model.TaskLevelCatalog, OS: allOS, Restarts: true, TimeoutSeconds: 1800, Recurring: true,
		Params: []Param{
			{Name: "delay_minutes", Label: "Delay", Type: "int", Min: ip(1), Max: ip(60), Default: "1"},
			{Name: "force", Label: "Even if someone is signed in", Type: "bool", Default: "false"},
		}},
	{Name: "client.update", Title: "Update the RemoteHound client", Description: "Replaces the device's watchdog and task runner, keeping its key and registration. At task level custom the device gets this server's version; at catalog it gets the newest signed version, if Settings, Client updates offers them. Windows devices (client 10 and later) take only signed versions, at catalog.",
		Tab: "platform", Level: model.TaskLevelCustom, OS: allOS, TimeoutSeconds: 1800},
	// ── targeted: per-machine settings and facts ──
	{Name: "power.set", Title: "Power settings", Description: "Sets sleep timers (pmset on macOS; systemd-logind and GNOME settings on Linux).",
		Tab: "targeted", Level: model.TaskLevelCatalog, OS: unixOS, Idempotent: true, TimeoutSeconds: 1800, Recurring: true,
		Params: []Param{
			{Name: "on", Label: "Applies on", Type: "enum", Enum: []string{"ac", "battery", "both"}, Required: true, Default: "ac"},
			{Name: "sleep_minutes", Label: "Computer sleep (" + minutes + ")", Type: "int", Min: ip(0), Max: ip(180)},
			{Name: "display_sleep_minutes", Label: "Display sleep (" + minutes + ")", Type: "int", Min: ip(0), Max: ip(180)},
			{Name: "disk_sleep_minutes", Label: "Disk sleep (" + minutes + ")", Type: "int", Min: ip(0), Max: ip(180)},
		}, AtLeastOne: []string{"sleep_minutes", "display_sleep_minutes", "disk_sleep_minutes"}},
	// Linux only: macOS has no way to set a password unattended without putting
	// it on a command line other local users can read (CLIENT_PROTOCOL §12.6).
	{Name: "user.add", Title: "Add a user", Description: "Creates a local account on Linux (useradd; the password goes to chpasswd on stdin). Skipped if the user exists. Not on Macs: macOS cannot set a password unattended without exposing it. The password is delivered once and never shown again.",
		Tab: "targeted", Level: model.TaskLevelCatalog, OS: []string{"linux"}, TimeoutSeconds: 1800,
		Params: []Param{
			{Name: "username", Label: "Username", Type: "string", Pattern: `^[a-z_][a-z0-9_-]{0,30}$`, Required: true},
			{Name: "full_name", Label: "Full name", Type: "string", Pattern: `^[A-Za-z0-9 .,'-]{0,64}$`},
			{Name: "admin", Label: "Administrator", Type: "bool", Default: "false"},
			{Name: "password", Label: "Password", Type: "secret", Required: true},
		}},
	// Read-only (ADR-0010): facts for the Health view; every probe has a
	// timeout and the output is one capped JSON line (CLIENT_PROTOCOL §12.7).
	{Name: InventoryTask, Title: "Collect health facts", Description: "Reads OS version, pending updates, disk space, uptime, battery, sleep, encryption, firewall and sharing settings for the Health view. Reads only; changes nothing.",
		Tab: "targeted", Level: model.TaskLevelCatalog, OS: unixOS, Idempotent: true, ReadOnly: true, TimeoutSeconds: 600, Recurring: true,
		MinClient: map[string]int{"macos": 2, "linux": 2}},
	// Read-only (CLIENT_PROTOCOL §12.11): the device reads its own error log
	// and sends back a summary it worked out itself, never the raw log. Log
	// lines may name people, so the output is for admins only (AdminOutput).
	{Name: LogsErrorsTask, Title: "Analyze error logs", Description: "Reads the error and fault entries of the last hours (log show on macOS, the journal or syslog on Linux, the System and Application event logs on Windows) and summarizes them on the device: how many, the top sources, the most frequent messages and the latest entries. Reads only; changes nothing. The output is shown to admins only.",
		Tab: "targeted", Level: model.TaskLevelCatalog, OS: allOS, Idempotent: true, ReadOnly: true, AdminOutput: true, TimeoutSeconds: 600, Recurring: true,
		MinClient: map[string]int{"macos": 4, "linux": 4, "windows": 4},
		Params: []Param{
			{Name: "hours", Label: "Hours to look back (1–168)", Type: "int", Min: ip(1), Max: ip(168), Default: "24"},
		}},
	// Read-only (ADR-0015): what the machine's own malware protection knows
	// (Defender, XProtect, ClamAV / rkhunter / chkrootkit) and its OS
	// protections. Never scans, updates or changes anything.
	{Name: PostureTask, Title: "Check security posture", Description: "Reads what the machine's own protection already knows: Microsoft Defender's state and detections on Windows, the XProtect version and the OS protections on macOS, ClamAV, rkhunter and chkrootkit on Linux where installed, and the firewall and disk encryption. A detection the server's policy treats as a finding marks the device at risk. Reads only; never scans or changes anything.",
		Tab: "targeted", Level: model.TaskLevelCatalog, OS: allOS, Idempotent: true, ReadOnly: true, TimeoutSeconds: 300, Recurring: true,
		MinClient: map[string]int{"macos": 10, "linux": 10, "windows": 6}},
	// Not read-only (ADR-0025): levels 2 and 3 may install approved tools, so
	// it needs step-up. Findings name people, addresses and files: AdminOutput.
	// Without a level, scanParams fills in the one from Settings.
	{Name: ScanTask, Title: "Security scan", Description: "Looks for signs of unauthorized access, programs that start by themselves, weak settings and, from level 2, malware. Level 1 uses what the system has; levels 2 and 3 may install the approved tools that Settings allows. On Windows, Microsoft Defender may quarantine what it finds, by its own policy; RemoteHound removes nothing. Confirmed malware marks the device at risk. The results are shown to admins only.",
		Tab: "targeted", Level: model.TaskLevelCatalog, OS: allOS, Idempotent: true, AdminOutput: true, TimeoutSeconds: secscan.Timeout(1), Recurring: true,
		MinClient: map[string]int{"macos": 18, "linux": 18, "windows": 13},
		Params: []Param{
			{Name: "level", Label: "Level (left out: the one in Settings)", Type: "enum", Enum: []string{"1", "2", "3"}},
			{Name: "tools", Label: "Approved tools (left out: every tool Settings allows)", Type: "set", Pattern: setPattern, Choices: scanToolChoices(), MaxItems: setMaxItems},
		}},
	// ── scripts ──
	{Name: "script", Title: "Custom script", Description: "An admin-written sh script, run as root. Only on devices whose level is custom; the device checks its SHA-256.",
		Tab: "scripts", Level: model.TaskLevelCustom, OS: unixOS, TimeoutSeconds: 1800, Recurring: true},
}

func init() {
	for i := range Catalog {
		for j := range Catalog[i].Params {
			// A set's pattern exceeds RE2's repeat limit; checkSet applies
			// the same rule per entry (setItemRe) plus the count.
			if p := &Catalog[i].Params[j]; p.Pattern != "" && p.Type != "set" {
				p.re = regexp.MustCompile(p.Pattern)
			}
		}
	}
}

// Lookup returns the catalog entry for name, or nil.
func Lookup(name string) *Def {
	for i := range Catalog {
		if Catalog[i].Name == name {
			return &Catalog[i]
		}
	}
	return nil
}

// RunTimeout is how long a run of task may take once its device has fetched
// it, in seconds: the catalog's limit, else 30 minutes (what the device's
// runner allows every task it has no ceiling for, protocol 12.5). A security
// scan's limit follows the level in the run's params.
func RunTimeout(task string, params map[string]string) int {
	if task == ScanTask {
		return secscan.Timeout(scanLevel(params))
	}
	if d := Lookup(task); d != nil && d.TimeoutSeconds > 0 {
		return d.TimeoutSeconds
	}
	return 1800
}

// HasSecret reports whether the task takes a secret (user.add).
func (d *Def) HasSecret() bool {
	for _, p := range d.Params {
		if p.Type == "secret" {
			return true
		}
	}
	return false
}

// Validate checks params (and the secret) against the definition. It
// returns the cleaned params (defaults filled, never the secret).
func (d *Def) Validate(params map[string]string, secret string) (map[string]string, []apierr.FieldError) {
	var fe []apierr.FieldError
	add := func(name, code, detail string) {
		fe = append(fe, apierr.FieldError{Pointer: "/params/" + name, Code: code, Detail: detail})
	}
	known := map[string]*Param{}
	for i := range d.Params {
		known[d.Params[i].Name] = &d.Params[i]
	}
	out := map[string]string{}
	for k := range params {
		if p, ok := known[k]; !ok || p.Type == "secret" {
			add(k, "UNKNOWN", "This task has no parameter "+strconv.Quote(k)+".")
		}
	}
	for _, p := range d.Params {
		if p.Type == "secret" {
			switch {
			case secret == "" && p.Required:
				fe = append(fe, apierr.FieldError{Pointer: "/secret", Code: "REQUIRED", Detail: "Enter the password (it is delivered once and never shown again)."})
			case secret != "" && (len(secret) < 8 || len(secret) > 128):
				fe = append(fe, apierr.FieldError{Pointer: "/secret", Code: "INVALID", Detail: "8 to 128 characters."})
			case strings.ContainsAny(secret, "\x00\n\r"):
				fe = append(fe, apierr.FieldError{Pointer: "/secret", Code: "INVALID", Detail: "No line breaks or NUL characters."})
			}
			continue
		}
		v, given := params[p.Name]
		if !given || v == "" {
			if p.Required && p.Default == "" {
				add(p.Name, "REQUIRED", p.Label+" is required.")
			} else if p.Default != "" {
				out[p.Name] = p.Default
			}
			continue
		}
		switch p.Type {
		case "enum":
			ok := false
			for _, e := range p.Enum {
				ok = ok || e == v
			}
			if !ok {
				add(p.Name, "INVALID", "One of: "+strings.Join(p.Enum, ", ")+".")
				continue
			}
		case "bool":
			if v != "true" && v != "false" {
				add(p.Name, "INVALID", "true or false.")
				continue
			}
		case "int":
			n, err := strconv.Atoi(v)
			if err != nil || strconv.Itoa(n) != v || (p.Min != nil && n < *p.Min) || (p.Max != nil && n > *p.Max) {
				add(p.Name, "OUT_OF_RANGE", "A whole number from "+strconv.Itoa(*p.Min)+" to "+strconv.Itoa(*p.Max)+".")
				continue
			}
		case "string":
			if p.re != nil && !p.re.MatchString(v) {
				add(p.Name, "INVALID", p.Label+" has characters or a length the device will refuse.")
				continue
			}
		case "set":
			if code, detail := p.checkSet(v); code != "" {
				add(p.Name, code, detail)
				continue
			}
		}
		out[p.Name] = v
	}
	if len(d.AtLeastOne) > 0 {
		any := false
		for _, n := range d.AtLeastOne {
			_, ok := params[n]
			any = any || (ok && params[n] != "")
		}
		if !any {
			add(d.AtLeastOne[0], "REQUIRED", "Set at least one of: "+strings.Join(d.atLeastOneLabels(), ", ")+".")
		}
	}
	return out, fe
}

// checkSet applies the set rules (CLIENT_PROTOCOL §12.8) to a non-empty value:
// the pattern (as setItemRe per entry, which is the same rule), every entry
// one of Choices, no duplicates, at most MaxItems. It returns an error code
// and detail, or "" when the value is valid.
func (p *Param) checkSet(v string) (string, string) {
	items := strings.Split(v, ",")
	for _, it := range items {
		if !setItemRe.MatchString(it) {
			return "INVALID", p.Label + ": comma-separated IDs (lower-case letters, digits and -), with no spaces."
		}
	}
	if len(items) > p.MaxItems {
		return "INVALID", p.Label + ": at most " + strconv.Itoa(p.MaxItems) + "."
	}
	known := map[string]bool{}
	for _, c := range p.Choices {
		known[c.Value] = true
	}
	seen := map[string]bool{}
	var unknown []string
	for _, it := range items {
		if seen[it] {
			return "DUPLICATE", p.Label + ": " + strconv.Quote(it) + " is listed twice."
		}
		seen[it] = true
		if !known[it] {
			unknown = append(unknown, it)
		}
	}
	if len(unknown) > 0 {
		return "UNKNOWN", p.Label + ": not on the allowlist: " + strings.Join(unknown, ", ") + "."
	}
	return "", ""
}

// atLeastOneLabels names the AtLeastOne parameters for a message, without
// the explanation some labels carry in parentheses.
func (d *Def) atLeastOneLabels() []string {
	var out []string
	for _, n := range d.AtLeastOne {
		label := n
		for _, p := range d.Params {
			if p.Name == n {
				label, _, _ = strings.Cut(p.Label, " (")
			}
		}
		out = append(out, label)
	}
	return out
}

// IdempotentScript reports whether a custom script declares itself safe to
// run again after an interruption (a line `# remotehound: idempotent`).
func IdempotentScript(body string) bool {
	for _, l := range strings.Split(body, "\n") {
		if strings.TrimSpace(l) == "# remotehound: idempotent" {
			return true
		}
	}
	return false
}
