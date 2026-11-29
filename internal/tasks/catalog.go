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
	"regexp"
	"strconv"
	"strings"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/model"
)

// Param is one parameter of a catalog task (all values are strings on the wire).
type Param struct {
	Name     string   `json:"name"`
	Label    string   `json:"label"`
	Type     string   `json:"type"` // enum | int | bool | string | secret
	Enum     []string `json:"enum,omitempty"`
	Min      *int     `json:"min,omitempty"`
	Max      *int     `json:"max,omitempty"`
	Pattern  string   `json:"pattern,omitempty"`
	Required bool     `json:"required"`
	Default  string   `json:"default,omitempty"`
	re       *regexp.Regexp
}

// Def is a catalog task as the server knows it (docs/specs/CLIENT_PROTOCOL.md §12.6).
type Def struct {
	Name           string   `json:"name"`
	Title          string   `json:"title"`
	Description    string   `json:"description"`
	Tab            string   `json:"tab"`   // catalog | targeted | scripts
	Level          string   `json:"level"` // catalog | custom
	OS             []string `json:"os"`
	Idempotent     bool     `json:"idempotent"`
	Restarts       bool     `json:"restarts"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	Recurring      bool     `json:"recurring"`
	// ReadOnly: the task only reads facts and changes nothing (system.inventory).
	ReadOnly bool    `json:"read_only,omitempty"`
	Params   []Param `json:"params"`
	// AtLeastOne: at least one of these parameters must be given (power.set).
	AtLeastOne []string `json:"-"`
}

func ip(n int) *int { return &n }

// InventoryTask is the read-only health facts task (ADR-0010).
const InventoryTask = "system.inventory"

var unixOS = []string{"macos", "linux"}

const minutes = "0–180 minutes; 0 = never"

// Catalog is the server's copy of the client catalog, in display order.
var Catalog = []Def{
	{Name: "os.patch", Title: "Install OS updates", Description: "Installs operating system updates (softwareupdate on macOS; apt-get or dnf on Linux). Needs 2 GiB free and, on laptops, AC power.",
		Tab: "catalog", Level: model.TaskLevelCatalog, OS: unixOS, Idempotent: true, Restarts: true, TimeoutSeconds: 3 * 3600, Recurring: true,
		Params: []Param{
			{Name: "restart", Label: "Restart", Type: "enum", Enum: []string{"never", "if-required"}, Default: "never"},
			{Name: "allow_battery", Label: "Also on battery", Type: "bool", Default: "false"},
		}},
	{Name: "software.update", Title: "Update software", Description: "Updates installed software: Homebrew (as the signed-in user) and the App Store CLI on macOS; apt, dnf, snap and flatpak on Linux, where present.",
		Tab: "catalog", Level: model.TaskLevelCatalog, OS: unixOS, Idempotent: true, TimeoutSeconds: 1800, Recurring: true},
	// Linux only: macOS has no way to set a password unattended without putting
	// it on a command line other local users can read (CLIENT_PROTOCOL §12.6).
	{Name: "user.add", Title: "Add a user", Description: "Creates a local account on Linux (useradd; the password goes to chpasswd on stdin). Skipped if the user exists. Not on Macs: macOS cannot set a password unattended without exposing it. The password is delivered once and never shown again.",
		Tab: "catalog", Level: model.TaskLevelCatalog, OS: []string{"linux"}, TimeoutSeconds: 1800,
		Params: []Param{
			{Name: "username", Label: "Username", Type: "string", Pattern: `^[a-z_][a-z0-9_-]{0,30}$`, Required: true},
			{Name: "full_name", Label: "Full name", Type: "string", Pattern: `^[A-Za-z0-9 .,'-]{0,64}$`},
			{Name: "admin", Label: "Administrator", Type: "bool", Default: "false"},
			{Name: "password", Label: "Password", Type: "secret", Required: true},
		}},
	{Name: "system.restart", Title: "Restart", Description: "Restarts the machine after a delay. Skipped while someone is signed in at the screen unless forced.",
		Tab: "catalog", Level: model.TaskLevelCatalog, OS: unixOS, Restarts: true, TimeoutSeconds: 1800, Recurring: true,
		Params: []Param{
			{Name: "delay_minutes", Label: "Delay", Type: "int", Min: ip(1), Max: ip(60), Default: "1"},
			{Name: "force", Label: "Even if someone is signed in", Type: "bool", Default: "false"},
		}},
	{Name: "client.update", Title: "Update the RemoteHound client", Description: "Replaces the device's watchdog and task runner with this server's version, keeping its key and registration. Needs task level custom.",
		Tab: "catalog", Level: model.TaskLevelCustom, OS: unixOS, TimeoutSeconds: 1800},
	{Name: "power.set", Title: "Power settings", Description: "Sets sleep timers (pmset on macOS; systemd-logind and GNOME settings on Linux).",
		Tab: "targeted", Level: model.TaskLevelCatalog, OS: unixOS, Idempotent: true, TimeoutSeconds: 1800, Recurring: true,
		Params: []Param{
			{Name: "on", Label: "Applies on", Type: "enum", Enum: []string{"ac", "battery", "both"}, Required: true, Default: "ac"},
			{Name: "sleep_minutes", Label: "Computer sleep (" + minutes + ")", Type: "int", Min: ip(0), Max: ip(180)},
			{Name: "display_sleep_minutes", Label: "Display sleep (" + minutes + ")", Type: "int", Min: ip(0), Max: ip(180)},
			{Name: "disk_sleep_minutes", Label: "Disk sleep (" + minutes + ")", Type: "int", Min: ip(0), Max: ip(180)},
		}, AtLeastOne: []string{"sleep_minutes", "display_sleep_minutes", "disk_sleep_minutes"}},
	// Read-only (ADR-0010): facts for the Health view; every probe has a
	// timeout and the output is one capped JSON line (CLIENT_PROTOCOL §12.7).
	{Name: InventoryTask, Title: "Collect health facts", Description: "Reads OS version, pending updates, disk space, uptime, battery, sleep, encryption, firewall and sharing settings for the Health view. Reads only; changes nothing.",
		Tab: "targeted", Level: model.TaskLevelCatalog, OS: unixOS, Idempotent: true, ReadOnly: true, TimeoutSeconds: 600, Recurring: true},
	{Name: "script", Title: "Custom script", Description: "An admin-written sh script, run as root. Only on devices whose level is custom; the device checks its SHA-256.",
		Tab: "scripts", Level: model.TaskLevelCustom, OS: unixOS, TimeoutSeconds: 1800, Recurring: true},
}

func init() {
	for i := range Catalog {
		for j := range Catalog[i].Params {
			if p := &Catalog[i].Params[j]; p.Pattern != "" {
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
			add(d.AtLeastOne[0], "REQUIRED", "Set at least one of the sleep timers.")
		}
	}
	return out, fe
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
