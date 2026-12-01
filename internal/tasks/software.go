package tasks

// The software.install allowlist (docs/specs/CLIENT_PROTOCOL.md §12.8): the
// package IDs the server may send and the bundles of them the VM-on-Demand
// platform deploys. This file is the server's single source of truth; a test
// compares it with the protocol's bundle table so the two cannot drift. The
// server never sends package-manager names or commands: each client maps an
// ID to its own package manager's name.

import "regexp"

// SoftwareInstallTask is the catalog name of the package install task.
const SoftwareInstallTask = "software.install"

// setPattern is the §12.8 set rule: comma-separated IDs, at most 64. It is
// sent to the console as the parameter's pattern; Go's RE2 refuses its nested
// repeat counts, so the server checks setItemRe per entry and the count.
const setPattern = `^[a-z0-9][a-z0-9-]{0,30}(,[a-z0-9][a-z0-9-]{0,30}){0,63}$`

// setItemRe is one entry of a set; setMaxItems is the most entries.
var setItemRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

const setMaxItems = 64

// softwarePackages is the package allowlist, in the order of the §12.8 bundle
// table (admin-tools, then network-tools), then the standalone packages.
var softwarePackages = []Choice{
	// admin-tools
	{Value: "chrome", Label: "Google Chrome"},
	{Value: "putty", Label: "PuTTY"},
	{Value: "sysinternals", Label: "Sysinternals Suite"},
	{Value: "powershell", Label: "PowerShell"},
	{Value: "vscode", Label: "Visual Studio Code"},
	{Value: "7zip", Label: "7-Zip"},
	{Value: "notepadplusplus", Label: "Notepad++"},
	{Value: "winscp", Label: "WinSCP"},
	{Value: "wireshark", Label: "Wireshark"},
	{Value: "git", Label: "Git"},
	// network-tools
	{Value: "mtr", Label: "mtr"},
	{Value: "traceroute", Label: "traceroute"},
	{Value: "tcptraceroute", Label: "tcptraceroute"},
	{Value: "tracepath", Label: "tracepath"},
	{Value: "arping", Label: "arping"},
	{Value: "iperf3", Label: "iperf3"},
	{Value: "speedtest", Label: "Speedtest CLI"},
	{Value: "iftop", Label: "iftop"},
	{Value: "nload", Label: "nload"},
	{Value: "bmon", Label: "bmon"},
	{Value: "nethogs", Label: "NetHogs"},
	{Value: "iptraf-ng", Label: "iptraf-ng"},
	{Value: "vnstat", Label: "vnStat"},
	{Value: "termshark", Label: "termshark"},
	{Value: "ngrep", Label: "ngrep"},
	{Value: "tcpflow", Label: "tcpflow"},
	{Value: "socat", Label: "socat"},
	{Value: "net-tools", Label: "net-tools (ifconfig, netstat)"},
	{Value: "conntrack", Label: "conntrack"},
	{Value: "ethtool", Label: "ethtool"},
	{Value: "ipcalc", Label: "ipcalc"},
	{Value: "drill", Label: "drill"},
	{Value: "lsof", Label: "lsof"},
	{Value: "httpie", Label: "HTTPie"},
	{Value: "swaks", Label: "Swaks"},
	{Value: "nmap", Label: "Nmap"},
	{Value: "tcpdump", Label: "tcpdump"},
	{Value: "dig", Label: "dig"},
	{Value: "whois", Label: "whois"},
	{Value: "netcat", Label: "netcat"},
	// standalone (no bundle)
	{Value: "whatsapp", Label: "WhatsApp"},
}

// softwareBundles are the platform's toolsets; Packages lists the package IDs
// each installs.
var softwareBundles = []Choice{
	{Value: "admin-tools", Label: "Admin tools (the AVD session host's toolset)", Packages: []string{
		"chrome", "putty", "sysinternals", "powershell", "vscode", "7zip", "notepadplusplus", "winscp", "wireshark", "git"}},
	{Value: "network-tools", Label: "Network tools (the AXA server's debugging toolkit)", Packages: []string{
		"mtr", "traceroute", "tcptraceroute", "tracepath", "arping", "iperf3", "speedtest", "iftop", "nload", "bmon",
		"nethogs", "iptraf-ng", "vnstat", "termshark", "ngrep", "tcpflow", "socat", "net-tools", "conntrack", "ethtool",
		"ipcalc", "drill", "lsof", "httpie", "swaks", "nmap", "tcpdump", "dig", "whois", "netcat"}},
}

// BundlePackages returns the package IDs a bundle installs (nil if unknown).
func BundlePackages(bundle string) []string {
	for _, b := range softwareBundles {
		if b.Value == bundle {
			return append([]string(nil), b.Packages...)
		}
	}
	return nil
}
