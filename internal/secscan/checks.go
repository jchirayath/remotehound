// Package secscan is the security.scan task on the server (ADR-0025,
// CLIENT_PROTOCOL §12.15): what each check means, the approved tools and the
// levels, the parser for the report a device sends (never trusted as it
// arrives), the last reports of each device and how the newest differs from
// the one before.
//
// A device reports on itself and a compromised one can lie, so a scan only
// ever adds: confirmed malware goes to the posture policy, which can put the
// device at risk; a scan without findings clears nothing.
package secscan

import (
	"slices"

	"github.com/jchirayath/remotehound/internal/model"
)

// Severities, worst first.
const (
	Critical = "critical"
	High     = "high"
	Medium   = "medium"
	Low      = "low"
	Info     = "info"
	// sevTool: the device sends the severity, mapped from the tool's own.
	sevTool = "tool"
)

var severities = []string{Critical, High, Medium, Low, Info}

// Areas of a scan, in the order findings are kept and shown.
const (
	AreaMalware = "malware"
	AreaSignin  = "signin"
	AreaAccount = "account"
	AreaPersist = "persist"
	AreaConfig  = "config"
	AreaYara    = "yara"
	AreaVuln    = "vuln"
	AreaEvents  = "events"
	AreaHarden  = "harden"
)

// area is one part of a scan: the first level that has it, and where.
type area struct {
	ID, Title string
	Level     int
	OS        []string
}

var (
	allOS  = []string{"macos", "linux", "windows"}
	unixOS = []string{"macos", "linux"}
	linux  = []string{"linux"}
	macos  = []string{"macos"}
	win    = []string{"windows"}
	linWin = []string{"linux", "windows"}
	macWin = []string{"macos", "windows"}
)

var areas = []area{
	{AreaMalware, "Malware scan", 2, allOS},
	{AreaSignin, "Sign-ins", 1, allOS},
	{AreaAccount, "Accounts", 1, allOS},
	{AreaPersist, "Programs that start by themselves", 1, allOS},
	{AreaConfig, "Settings", 1, allOS},
	{AreaYara, "YARA rules", 3, unixOS},
	{AreaVuln, "Known vulnerabilities", 3, linux},
	{AreaEvents, "Event log rules", 3, win},
	{AreaHarden, "Hardening advice", 2, unixOS},
}

func areaOf(id string) *area {
	for i := range areas {
		if areas[i].ID == id {
			return &areas[i]
		}
	}
	return nil
}

func areaRank(id string) int {
	return slices.IndexFunc(areas, func(a area) bool { return a.ID == id })
}

// Check is what the server knows about one check ID.
type Check struct {
	ID       string
	Area     string
	Severity string // or sevTool
	OS       []string
	Title    string
	Why      string
	Fix      string
}

// checks is the table of §12.15 (a test compares the two).
var checks = []Check{
	{"malware.detected", AreaMalware, Critical, allOS, "Malware found",
		"The antivirus on this machine recognized a known malicious file.",
		"Disconnect the machine if you can, remove the file with the antivirus, and change passwords used on it. Then Clear it on the Posture card. RemoteHound removes nothing."},
	{"malware.yara", AreaYara, High, unixOS, "File matches a malware rule",
		"A YARA rule matched this file. Rules describe patterns, so a match can be a false alarm.",
		"Check where the file came from, and look up its name and the rule. Delete it if nobody can explain it."},

	{"signin.failed_burst", AreaSignin, Medium, allOS, "Many failed sign-ins",
		"Someone or something tried to sign in 10 times or more from this address and failed.",
		"Block the address, or stop offering the sign-in service to it. Use keys or long passwords."},
	{"signin.success_after_failures", AreaSignin, High, allOS, "Sign-in after many failures",
		"A sign-in worked within an hour after 10 or more failures from the same address. A guessed password looks like this.",
		"Ask the user if it was them. If not, change the password, end their sessions and look at what was done."},
	{"signin.new_source", AreaSignin, Low, allOS, "Sign-in from a new address",
		"This user signed in remotely from an address not seen on this machine before.",
		"Check with the user that they know the address."},
	{"signin.admin_remote", AreaSignin, Medium, allOS, "Remote sign-in as root or Administrator",
		"Every attacker knows the built-in administrator account, and its use cannot be traced to a person.",
		"Sign in with a personal account and raise rights when needed. Turn off remote sign-in for the built-in account."},
	{"signin.log_cleared", AreaSignin, High, allOS, "Sign-in log was cleared",
		"Clearing logs hides what happened before. Attackers do it to remove their traces.",
		"Find out who cleared it and why. If nobody can say, treat the machine as broken into."},

	{"account.uid0", AreaAccount, Critical, unixOS, "Second account with root rights",
		"An account other than root has user ID 0, so it is root under another name.",
		"Remove the account or give it an ID of its own, and find out who made it."},
	{"account.empty_password", AreaAccount, Critical, linux, "Account without a password",
		"Anyone who can reach a sign-in screen can use this account.",
		"Set a password or disable the account."},
	{"account.new_admin", AreaAccount, High, allOS, "New administrator",
		"This account was first seen as an administrator in the last 14 days.",
		"Check that someone you trust did this on purpose. Otherwise remove the rights."},
	{"account.new_user", AreaAccount, Low, allOS, "New account",
		"This account was first seen in the last 14 days.",
		"Check that it is expected; remove it if not."},
	{"account.guest_enabled", AreaAccount, Medium, macWin, "Guest account is on",
		"Anyone at the machine can use it without a password.",
		"Turn the guest account off."},

	{"persist.new_ssh_key", AreaPersist, High, allOS, "New SSH key",
		"A key first seen in the last 14 days lets its owner sign in as this user without a password.",
		"Check whose key it is. Remove it from authorized_keys if nobody knows it."},
	{"persist.new_startup", AreaPersist, Medium, allOS, "New startup item",
		"A program that starts with the machine or at sign-in was added or changed in the last 14 days. Malware uses this to stay.",
		"Check that it belongs to software you installed or updated; remove it if not."},
	{"persist.new_task", AreaPersist, Medium, allOS, "New scheduled task",
		"A cron job, timer or scheduled task was added or changed in the last 14 days. Malware uses this to stay.",
		"Check what it runs and who added it; remove it if nobody knows it."},
	{"persist.new_service", AreaPersist, Medium, linWin, "New service",
		"A background service was added or changed in the last 14 days. Malware uses this to stay.",
		"Check that it belongs to software you installed or updated; remove it if not."},
	{"persist.new_extension", AreaPersist, Low, allOS, "New browser extension",
		"An extension first seen in the last 14 days. Extensions can often read what their user does in the browser.",
		"Look up the ID in the browser's store; remove the extension if the user did not add it."},
	{"persist.new_root_cert", AreaPersist, High, allOS, "New trusted root certificate",
		"Whoever holds this certificate's key can read and change this machine's encrypted traffic.",
		"Keep it only if your organization or a tool you know installed it."},
	{"persist.new_profile", AreaPersist, Medium, macos, "New configuration profile",
		"A profile can change security settings, certificates and network routes.",
		"Check in System Settings that your organization installed it; remove it if not."},
	{"persist.temp_path", AreaPersist, High, allOS, "Starts from a temporary or open folder",
		"Something that starts by itself runs from a folder other users can write to, so they can replace it. Real software rarely does this.",
		"Find out what it is; remove it, or move the program to a protected folder."},
	{"persist.unsigned_startup", AreaPersist, Medium, macWin, "Unsigned startup program",
		"This program starts by itself and has no valid signature, so nothing proves who made it or that it is unchanged.",
		"Check where it came from; install a signed version or remove it."},
	{"persist.wmi_consumer", AreaPersist, High, win, "WMI event consumer",
		"A WMI consumer runs code when something happens in Windows. Normal software seldom uses it; attackers use it to stay hidden.",
		"Find out which software made it. Remove the consumer, its filter and their binding if none did."},
	{"persist.image_hijack", AreaPersist, High, win, "Program start is redirected",
		"Windows is told to start something else in place of this program, or the sign-in process was changed.",
		"Remove the debugger or restore the Winlogon value, unless a tool you know set it."},
	{"persist.ld_preload", AreaPersist, High, linux, "Library loaded into every program",
		"/etc/ld.so.preload puts a library into every program that starts. Rootkits use it to hide.",
		"Check which package owns the library it names; remove the entry if none does."},

	{"config.firewall_off", AreaConfig, Medium, allOS, "Firewall is off",
		"Every service on the machine can be reached from the networks it joins.",
		"Turn the firewall on."},
	{"config.disk_unencrypted", AreaConfig, Medium, allOS, "Disk is not encrypted",
		"Anyone who takes the disk or the machine can read its files.",
		"Turn on FileVault, BitLocker or LUKS, and keep the recovery key somewhere safe."},
	{"config.auto_updates_off", AreaConfig, Medium, allOS, "Automatic updates are off",
		"Known holes stay open until someone installs updates by hand.",
		"Turn automatic security updates on."},
	{"config.reboot_required", AreaConfig, Low, linWin, "Restart needed",
		"Some installed updates take effect only after a restart.",
		"Restart the machine."},
	{"config.av_off", AreaConfig, High, win, "Antivirus is off",
		"Nothing checks files when they are opened.",
		"Turn real-time protection on again. Find out who or what turned it off."},
	{"config.av_exclusion", AreaConfig, Medium, win, "Antivirus skips something",
		"The antivirus does not check this path, file type or program. Malware adds exclusions to hide.",
		"Remove the exclusion unless software you know needs it."},
	{"config.gatekeeper_off", AreaConfig, High, macos, "Gatekeeper is off",
		"macOS runs downloaded apps without checking who made them.",
		"Turn it on in System Settings, Privacy and Security."},
	{"config.sip_off", AreaConfig, High, macos, "System Integrity Protection is off",
		"Programs running as root can change macOS itself.",
		"Turn it on from Recovery with csrutil enable, unless this Mac needs it off (for example with OpenCore Legacy Patcher)."},
	{"config.auto_login", AreaConfig, Medium, allOS, "Signs in without a password",
		"Whoever starts the machine is signed in as this user.",
		"Turn automatic sign-in off."},
	{"config.ssh_root_login", AreaConfig, Medium, unixOS, "SSH allows root",
		"Attackers can try to sign in directly as root.",
		"Set PermitRootLogin no in the SSH server's configuration and reload it."},
	{"config.ssh_password_login", AreaConfig, Low, unixOS, "SSH allows passwords",
		"Passwords can be guessed; keys cannot.",
		"Once keys work for everyone, set PasswordAuthentication no."},
	{"config.ssh_empty_passwords", AreaConfig, Critical, unixOS, "SSH allows empty passwords",
		"An account without a password can be used from the network.",
		"Set PermitEmptyPasswords no and reload the SSH server now."},
	{"config.sudo_nopasswd", AreaConfig, Medium, unixOS, "sudo without a password",
		"Anything running as this user or group can become root without asking.",
		"Remove NOPASSWD, or limit it to the commands that need it."},
	{"config.writable_root_file", AreaConfig, Critical, unixOS, "Others can change a file root runs",
		"A user who can write this file can make root run their commands.",
		"Check its content, then make root the owner and remove write access for others (chmod go-w)."},
	{"config.setuid_unusual", AreaConfig, Medium, linux, "Unusual setuid program",
		"This program runs with its owner's rights, usually root's, whoever starts it, and the system does not normally have it.",
		"Find out which package it belongs to; remove the setuid bit or the file if none."},
	{"config.wide_listener", AreaConfig, Low, allOS, "Service open to every network",
		"This program accepts connections on all addresses of the machine.",
		"If only this machine needs it, make it listen on 127.0.0.1; otherwise limit it in the firewall."},
	{"config.cleartext_service", AreaConfig, High, allOS, "Service without encryption",
		"Passwords and data of this service can be read on the network.",
		"Turn it off and use SSH, SFTP or an encrypted version."},
	{"config.docker_exposed", AreaConfig, High, linux, "Docker gives root on the host",
		"A privileged container, a container with the Docker socket, or a Docker API on the network can take over the machine.",
		"Remove the privileged flag and the docker.sock mount where possible; never offer the Docker API on TCP without TLS."},
	{"config.smb1", AreaConfig, High, win, "SMB 1 is on",
		"This old file sharing protocol has holes that worms use.",
		"Turn the SMB 1.0 Windows feature off."},
	{"config.rdp_no_nla", AreaConfig, High, win, "Remote Desktop without NLA",
		"Without Network Level Authentication anyone can reach the Windows sign-in screen before proving who they are.",
		"Require Network Level Authentication in the Remote Desktop settings."},
	{"config.uac_off", AreaConfig, High, win, "User Account Control is off",
		"Programs of an administrator get full rights without asking.",
		"Turn User Account Control on and restart."},
	{"config.lsa_unprotected", AreaConfig, Low, win, "LSA protection is off",
		"Malware with administrator rights can read saved passwords from memory more easily.",
		"Turn on Local Security Authority protection in Windows Security, Device security."},

	{"vuln.package", AreaVuln, sevTool, linux, "Package with a known vulnerability",
		"The installed version has a published hole, and a fixed version exists.",
		"Install the distribution's updates (the OS update task does this)."},
	{"harden.lynis", AreaHarden, sevTool, unixOS, "Hardening advice from Lynis",
		"Lynis, a security audit tool, suggests changing this.",
		"Look up the test ID in the Lynis documentation, and change it where it fits this machine."},
	{"evt.rule", AreaEvents, sevTool, win, "Event log matches a rule",
		"Hayabusa found events that look like an attack technique. Administration work can look the same.",
		"Open the Windows event log around that time and check who did it."},
}

var checkByID = func() map[string]*Check {
	m := make(map[string]*Check, len(checks))
	for i := range checks {
		m[checks[i].ID] = &checks[i]
	}
	return m
}()

// severityOf is a stored finding's severity ("" for an ID the table no longer has).
func severityOf(f *model.ScanFinding) string {
	c := checkByID[f.ID]
	switch {
	case c == nil:
		return ""
	case c.Severity == sevTool:
		return f.Severity
	}
	return c.Severity
}

// Tool is one approved tool (ADR-0025 §2). Its version, address and hash are
// in the signed client only; the server sends the ID.
type Tool struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	OS          []string `json:"os"`
	MinLevel    int      `json:"min_level"`
	License     string   `json:"license"`
}

// For reports whether id is an approved tool that exists for os.
func For(id, os string) bool {
	return slices.ContainsFunc(Tools, func(t Tool) bool { return t.ID == id && slices.Contains(t.OS, os) })
}

// Tools are the approved tools, in display order. YARA is not for Windows
// (owner's decision 2027-01-01): Microsoft Defender takes the rules file for
// a trojan and deletes it.
var Tools = []Tool{
	{"clamav", "ClamAV", "Free antivirus: scans files for known malware. Removes nothing.", unixOS, 2, "GPL-2.0"},
	{"lynis", "Lynis", "Audits the system's settings and suggests how to harden them.", unixOS, 2, "GPL-3.0"},
	{"yara", "YARA-X", "Searches files for patterns of malware, with the YARA Forge core rules.", unixOS, 3, "BSD-3-Clause; rules by their authors"},
	{"trivy", "Trivy", "Finds installed packages with known vulnerabilities that have a fix.", linux, 3, "Apache-2.0"},
	{"hayabusa", "Hayabusa", "Checks the Windows event logs against rules for attack techniques.", win, 3, "AGPL-3.0"},
}

// ToolIDs are the IDs of Tools, sorted.
func ToolIDs() []string {
	out := make([]string, len(Tools))
	for i, t := range Tools {
		out[i] = t.ID
	}
	slices.Sort(out)
	return out
}

// Level is what one scan level is.
type Level struct {
	Level          int      `json:"level"`
	Title          string   `json:"title"`
	Adds           string   `json:"adds"`
	Installs       string   `json:"installs"`
	Tools          []string `json:"tools"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

// Levels are the scan levels; each includes the ones below it.
var Levels = []Level{
	{1, "Basic", "Sign-ins, accounts, programs that start by themselves, and settings, with the tools the system has.", "", []string{}, 900},
	{2, "Standard", "A malware scan of the usual places (a Microsoft Defender quick scan on Windows, ClamAV on macOS and Linux) and a Lynis audit on macOS and Linux.",
		"ClamAV and Lynis, on macOS and Linux.", []string{"clamav", "lynis"}, 3600},
	{3, "Deep", "A full malware scan, YARA rules (macOS and Linux), known vulnerabilities (Linux) and event log rules (Windows).",
		"YARA-X with the YARA Forge core rules on macOS and Linux; Trivy on Linux; Hayabusa on Windows.", []string{"yara", "trivy", "hayabusa"}, 10800},
}

// Timeout is the time limit of a scan of level, in seconds (level 1's for a
// level that does not exist).
func Timeout(level int) int {
	for _, l := range Levels {
		if l.Level == level {
			return l.TimeoutSeconds
		}
	}
	return Levels[0].TimeoutSeconds
}

// DefaultLevel is the level Settings gives a scan started without one.
func DefaultLevel(set *model.Settings) int {
	if set.SecurityScanLevel < 1 || set.SecurityScanLevel > len(Levels) {
		return 1
	}
	return set.SecurityScanLevel
}

// Allowed are the approved tools Settings allows, sorted: all while it was
// never set (nil), none for an empty list. Never nil.
func Allowed(set *model.Settings) []string {
	all := ToolIDs()
	if set.SecurityScanTools == nil {
		return all
	}
	return slices.DeleteFunc(all, func(id string) bool { return !slices.Contains(set.SecurityScanTools, id) })
}

// Areas are the areas a scan of level covers on os.
func Areas(level int, os string) []string {
	var out []string
	for _, a := range areas {
		if a.Level <= level && slices.Contains(a.OS, os) {
			out = append(out, a.ID)
		}
	}
	return out
}
