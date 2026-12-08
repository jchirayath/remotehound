// Package firewall is the host firewall feature (ADR-0006): the rh-firewall
// helper (`remotehound firewall`, host network, NET_ADMIN) that owns one
// nftables table, RemoteHound's client for it, and the allowlist service that
// turns stored entries into the helper's desired state.
//
// The helper is deliberately dumb: protected ports (profiles) and the
// break-glass always-allow list are its own static configuration, and
// RemoteHound can only replace the address sets inside them.
package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Modes.
const (
	ModeMonitor = "monitor" // count and remember would-be drops; accept everything
	ModeEnforce = "enforce" // drop protected-port traffic from addresses not allowed
)

// Port is one protected transport port.
type Port struct {
	Proto string `json:"proto"` // tcp | udp
	Port  int    `json:"port"`
}

func (p Port) String() string { return p.Proto + "/" + strconv.Itoa(p.Port) }

// Profile is a named set of protected ports, e.g. tunnel=tcp/2222.
type Profile struct {
	Name  string `json:"name"`
	Ports []Port `json:"ports"`
}

var profileNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,23}$`)

// ValidProfileName reports whether s is a well-formed profile name.
func ValidProfileName(s string) bool { return profileNameRe.MatchString(s) }

// unprotectable TCP ports: inbound mail (other mail servers cannot be
// allowlisted or knock) and plain HTTP (ACME HTTP-01 certificate renewal
// comes from addresses nobody can list). ADR-0006.
var unprotectable = map[int]string{25: "inbound mail; other servers cannot be allowlisted", 80: "plain HTTP; certificate renewal (ACME) comes from unlisted addresses"}

// ParseProfiles parses "tunnel=tcp/2222;admin-ssh=tcp/22,tcp/2200".
func ParseProfiles(s string) ([]Profile, error) {
	var out []Profile
	seenName := map[string]bool{}
	seenPort := map[Port]string{}
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, ports, ok := strings.Cut(part, "=")
		name = strings.TrimSpace(name)
		if !ok || !ValidProfileName(name) {
			return nil, fmt.Errorf("profile %q: want name=proto/port[,proto/port] with a name like admin-ssh", part)
		}
		if seenName[name] {
			return nil, fmt.Errorf("profile %q listed twice", name)
		}
		seenName[name] = true
		p := Profile{Name: name}
		for _, ps := range strings.Split(ports, ",") {
			proto, num, ok := strings.Cut(strings.TrimSpace(ps), "/")
			n, err := strconv.Atoi(num)
			if !ok || (proto != "tcp" && proto != "udp") || err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("profile %s: port %q: want tcp/N or udp/N", name, ps)
			}
			if why, bad := unprotectable[n]; bad && proto == "tcp" {
				return nil, fmt.Errorf("profile %s: tcp/%d cannot be protected (%s)", name, n, why)
			}
			port := Port{Proto: proto, Port: n}
			if other, dup := seenPort[port]; dup {
				return nil, fmt.Errorf("profile %s: %s is already in profile %s", name, port, other)
			}
			seenPort[port] = name
			p.Ports = append(p.Ports, port)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errors.New("at least one profile is required, e.g. tunnel=tcp/2222")
	}
	if len(out) > 16 {
		return nil, errors.New("at most 16 profiles")
	}
	return out, nil
}

// Minimum prefix lengths for allowlist entries: anything broader is refused,
// so no console action can open a port to a large part of the internet.
const (
	MinBitsV4 = 16
	MinBitsV6 = 48 // a /32 is a whole ISP or cloud allocation; /48 is one site
)

// ParseEntryPrefix accepts "203.0.113.7", "203.0.113.0/24", "2001:db8::/48"
// and returns the canonical (masked) prefix. It refuses ranges broader than
// MinBitsV4/MinBitsV6 and addresses that are never a real client.
func ParseEntryPrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return netip.Prefix{}, errors.New("not an IP address or CIDR")
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, errors.New("not an IP address or CIDR")
		}
		if a.Zone() != "" {
			return netip.Prefix{}, errors.New("zoned addresses are not allowed")
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		if p.Bits() < 0 {
			return netip.Prefix{}, errors.New("not an IP address or CIDR")
		}
	}
	p = p.Masked()
	a := p.Addr()
	if a.Is4() && p.Bits() < MinBitsV4 {
		return netip.Prefix{}, fmt.Errorf("IPv4 ranges may be at most /%d", MinBitsV4)
	}
	if a.Is6() && p.Bits() < MinBitsV6 {
		return netip.Prefix{}, fmt.Errorf("IPv6 ranges may be at most /%d", MinBitsV6)
	}
	if a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() ||
		a.IsLoopback() || a.IsLinkLocalUnicast() {
		return netip.Prefix{}, errors.New("that address is never a remote client")
	}
	return p, nil
}

// ParseCIDRList parses a comma-separated list of addresses/CIDRs with no
// breadth limit (helper configuration: the always-allow list).
func ParseCIDRList(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		var p netip.Prefix
		var err error
		if strings.Contains(f, "/") {
			p, err = netip.ParsePrefix(f)
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(f); err == nil && a.Zone() == "" {
				p = netip.PrefixFrom(a, a.BitLen())
			} else if err == nil {
				err = errors.New("zoned")
			}
		}
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address or CIDR", f)
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("%q would allow everyone, which turns the firewall off", f)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Aggregate splits prefixes by family, drops duplicates and any prefix inside
// another one (nftables interval sets refuse overlapping elements), and sorts.
// Sorted by start address (shorter first on a tie), a prefix is inside an
// earlier one exactly when it is inside the last one kept (CIDR prefixes are
// nested or disjoint), so one pass suffices: country sets have hundreds of
// thousands of networks.
func Aggregate(ps []netip.Prefix) (v4, v6 []netip.Prefix) {
	cp := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		cp = append(cp, p.Masked())
	}
	sort.Slice(cp, func(i, j int) bool {
		if a, b := cp[i].Addr(), cp[j].Addr(); a != b {
			return a.Less(b) // IPv4 sorts before IPv6
		}
		return cp[i].Bits() < cp[j].Bits()
	})
	var last netip.Prefix
	for _, p := range cp {
		if last.IsValid() && last.Addr().Is4() == p.Addr().Is4() && last.Bits() <= p.Bits() && last.Contains(p.Addr()) {
			continue
		}
		last = p
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return v4, v6
}
