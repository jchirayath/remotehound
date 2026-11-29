package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Table is the one nftables table rh-firewall owns. Nothing else is touched.
const (
	TableFamily = "inet"
	TableName   = "remotehound"
	tableRef    = TableFamily + " " + TableName
	// MaxSetElements bounds every address set (desired state is refused above it).
	MaxSetElements = 4096
	// MaxKnockTTL bounds a temporary (knocked) opening.
	MaxKnockTTL = 24 * time.Hour
	// seenTimeout is how long a would-be-dropped address is remembered.
	seenTimeout = "1d"
)

// setBase turns a profile name into an nft identifier ("admin-ssh" →
// "admin_ssh"); profile names never contain "_", so two profiles never share
// a base.
func setBase(profile string) string { return strings.ReplaceAll(profile, "-", "_") }

// Object names for a profile. Each kind has its own prefix, so no profile
// name can produce another kind's name or the break-glass sets (always_v4,
// always_v6): a profile called "always" or "x-knock" is harmless.
func staticSet(p, fam string) string { return "st_" + setBase(p) + "_" + fam }
func knockSet(p, fam string) string  { return "kn_" + setBase(p) + "_" + fam }
func seenSet(p, fam string) string   { return "sn_" + setBase(p) + "_" + fam }
func dropCounter(p string) string    { return "ct_" + setBase(p) }
func profileChain(p string) string   { return "p_" + setBase(p) }

// TableSpec is the static part of the table: everything but the allowlist.
type TableSpec struct {
	Profiles    []Profile
	AlwaysAllow []netip.Prefix
	Mode        string
}

// renderBody renders the table body without its comment.
func (t TableSpec) renderBody() string {
	var b strings.Builder
	v4, v6 := Aggregate(t.AlwaysAllow)
	b.WriteString("\tset always_v4 { type ipv4_addr; flags interval; auto-merge;" + elements(v4) + " }\n")
	b.WriteString("\tset always_v6 { type ipv6_addr; flags interval; auto-merge;" + elements(v6) + " }\n")
	for _, p := range t.Profiles {
		fmt.Fprintf(&b, "\tcounter %s { }\n", dropCounter(p.Name))
		for _, fam := range []string{"v4", "v6"} {
			typ := "ipv4_addr"
			if fam == "v6" {
				typ = "ipv6_addr"
			}
			fmt.Fprintf(&b, "\tset %s { type %s; flags interval; auto-merge; }\n", staticSet(p.Name, fam), typ)
			fmt.Fprintf(&b, "\tset %s { type %s; flags timeout; }\n", knockSet(p.Name, fam), typ)
			fmt.Fprintf(&b, "\tset %s { type %s; size %d; flags dynamic,timeout; timeout %s; }\n", seenSet(p.Name, fam), typ, MaxSetElements, seenTimeout)
		}
	}
	b.WriteString("\tchain prerouting {\n")
	// −150: after conntrack (−200), before Docker's DNAT (−100), so published
	// container ports are filtered on the port the client dialled.
	b.WriteString("\t\ttype filter hook prerouting priority -150; policy accept;\n")
	b.WriteString("\t\tct state established,related accept\n")
	b.WriteString("\t\tiif \"lo\" accept\n")
	b.WriteString("\t\tip saddr @always_v4 accept\n")
	b.WriteString("\t\tip6 saddr @always_v6 accept\n")
	for _, p := range t.Profiles {
		for _, proto := range []string{"tcp", "udp"} {
			var ports []string
			for _, pt := range p.Ports {
				if pt.Proto == proto {
					ports = append(ports, strconv.Itoa(pt.Port))
				}
			}
			if len(ports) > 0 {
				// Only traffic addressed to the host itself: before DNAT a
				// published port's destination is still a local address,
				// while container traffic routed out through the host (mail
				// relays, git over ssh) has a foreign one and is untouched.
				fmt.Fprintf(&b, "\t\tfib daddr type local %s dport { %s } jump %s\n", proto, strings.Join(ports, ", "), profileChain(p.Name))
			}
		}
	}
	b.WriteString("\t}\n")
	verdict := "drop"
	if t.Mode == ModeMonitor {
		verdict = "accept"
	}
	for _, p := range t.Profiles {
		fmt.Fprintf(&b, "\tchain %s {\n", profileChain(p.Name))
		fmt.Fprintf(&b, "\t\tip saddr @%s accept\n", staticSet(p.Name, "v4"))
		fmt.Fprintf(&b, "\t\tip saddr @%s accept\n", knockSet(p.Name, "v4"))
		fmt.Fprintf(&b, "\t\tip6 saddr @%s accept\n", staticSet(p.Name, "v6"))
		fmt.Fprintf(&b, "\t\tip6 saddr @%s accept\n", knockSet(p.Name, "v6"))
		fmt.Fprintf(&b, "\t\tupdate @%s { ip saddr }\n", seenSet(p.Name, "v4"))
		fmt.Fprintf(&b, "\t\tupdate @%s { ip6 saddr }\n", seenSet(p.Name, "v6"))
		fmt.Fprintf(&b, "\t\tcounter name \"%s\" %s\n", dropCounter(p.Name), verdict)
		b.WriteString("\t}\n")
	}
	return b.String()
}

// Signature identifies the static table; stored as the table's comment so a
// restarted helper keeps a matching live table (and its address sets).
func (t TableSpec) Signature() string {
	sum := sha256.Sum256([]byte(t.renderBody()))
	return "rh-firewall:" + hex.EncodeToString(sum[:8])
}

// RuleCount is how many rules the live table must hold. Compared with the
// live table so a flushed chain (comment intact, rules gone) is detected.
func (t TableSpec) RuleCount() int {
	n := 0
	for _, line := range strings.Split(t.renderBody(), "\n") {
		if strings.HasPrefix(line, "\t\t") && !strings.HasPrefix(line, "\t\ttype ") {
			n++
		}
	}
	return n
}

// CreateScript replaces the table atomically (one nft transaction). carry
// holds address-set elements to load into the new table in the same
// transaction (the old table's allowlist and knocks, so a rebuild — a mode
// change, a restart after a reboot template — never opens a window where only
// the break-glass list gets in).
func (t TableSpec) CreateScript(carry map[string][]string) string {
	var b strings.Builder
	b.WriteString("add table " + tableRef + "\n" +
		"delete table " + tableRef + "\n" +
		"table " + tableRef + " {\n\tcomment \"" + t.Signature() + "\"\n" + t.renderBody() + "}\n")
	names := make([]string, 0, len(carry))
	for n := range carry {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if len(carry[n]) > 0 {
			fmt.Fprintf(&b, "add element %s %s { %s }\n", tableRef, n, strings.Join(carry[n], ", "))
		}
	}
	return b.String()
}

// carrySets lists the sets whose contents survive a rebuild.
func (t TableSpec) carrySets() map[string]bool {
	out := map[string]bool{}
	for _, p := range t.Profiles {
		for _, fam := range []string{"v4", "v6"} {
			out[staticSet(p.Name, fam)] = true
			out[knockSet(p.Name, fam)] = true
		}
	}
	return out
}

// TempEntry is a knocked opening for a single address.
type TempEntry struct {
	Addr      string    `json:"addr"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ProfileState is one profile's desired address sets.
type ProfileState struct {
	Static []string    `json:"static"`
	Temp   []TempEntry `json:"temp"`
}

// DesiredState is what RemoteHound pushes: the complete contents of every
// profile's address sets. Profiles not listed are emptied.
type DesiredState struct {
	Generation int64                   `json:"generation"`
	Profiles   map[string]ProfileState `json:"profiles"`
}

// compiled is a validated desired state.
type compiled struct {
	static map[string][2][]netip.Prefix // profile → v4, v6
	temp   map[string][2][]tempElem
}

type tempElem struct {
	addr netip.Addr
	ttl  time.Duration
}

// Compile validates d against the helper's profiles. The breadth limits are
// enforced here too (defence in depth: the helper does not trust RemoteHound
// to have checked).
func (t TableSpec) Compile(d DesiredState, now time.Time) (*compiled, error) {
	known := map[string]bool{}
	for _, p := range t.Profiles {
		known[p.Name] = true
	}
	c := &compiled{static: map[string][2][]netip.Prefix{}, temp: map[string][2][]tempElem{}}
	for name, ps := range d.Profiles {
		if !known[name] {
			return nil, fmt.Errorf("unknown profile %q", name)
		}
		if len(ps.Static) > MaxSetElements || len(ps.Temp) > MaxSetElements {
			return nil, fmt.Errorf("profile %s: more than %d entries", name, MaxSetElements)
		}
		var pfx []netip.Prefix
		for _, s := range ps.Static {
			p, err := ParseEntryPrefix(s)
			if err != nil {
				return nil, fmt.Errorf("profile %s: %q: %v", name, s, err)
			}
			pfx = append(pfx, p)
		}
		v4, v6 := Aggregate(pfx)
		c.static[name] = [2][]netip.Prefix{v4, v6}
		var t4, t6 []tempElem
		seen := map[netip.Addr]bool{}
		for _, te := range ps.Temp {
			a, err := netip.ParseAddr(te.Addr)
			if err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
				return nil, fmt.Errorf("profile %s: temporary entry %q is not a single client address", name, te.Addr)
			}
			a = a.Unmap()
			ttl := te.ExpiresAt.Sub(now).Truncate(time.Second)
			if ttl < time.Second || seen[a] {
				continue // expired (or duplicate): leave it out
			}
			if ttl > MaxKnockTTL {
				return nil, fmt.Errorf("profile %s: temporary entry %s lasts longer than %s", name, a, MaxKnockTTL)
			}
			seen[a] = true
			if a.Is4() {
				t4 = append(t4, tempElem{a, ttl})
			} else {
				t6 = append(t6, tempElem{a, ttl})
			}
		}
		c.temp[name] = [2][]tempElem{t4, t6}
	}
	return c, nil
}

// ApplyScript replaces every profile's address sets in one transaction.
func (t TableSpec) ApplyScript(c *compiled) string {
	var b strings.Builder
	for _, p := range t.Profiles {
		st := c.static[p.Name]
		tm := c.temp[p.Name]
		for i, fam := range []string{"v4", "v6"} {
			fmt.Fprintf(&b, "flush set %s %s\n", tableRef, staticSet(p.Name, fam))
			if len(st[i]) > 0 {
				fmt.Fprintf(&b, "add element %s %s { %s }\n", tableRef, staticSet(p.Name, fam), elemList(st[i]))
			}
			fmt.Fprintf(&b, "flush set %s %s\n", tableRef, knockSet(p.Name, fam))
			if len(tm[i]) > 0 {
				parts := make([]string, len(tm[i]))
				for j, e := range tm[i] {
					parts[j] = e.addr.String() + " timeout " + strconv.Itoa(int(e.ttl/time.Second)) + "s"
				}
				fmt.Fprintf(&b, "add element %s %s { %s }\n", tableRef, knockSet(p.Name, fam), strings.Join(parts, ", "))
			}
		}
	}
	return b.String()
}

// elements renders " elements = { a, b/24 }" or "" for an empty list.
func elements(ps []netip.Prefix) string {
	if len(ps) == 0 {
		return ""
	}
	return " elements = { " + elemList(ps) + " }"
}

// elemList renders "a, b/24" (single addresses without a prefix length).
func elemList(ps []netip.Prefix) string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		if p.IsSingleIP() {
			parts[i] = p.Addr().String()
		} else {
			parts[i] = p.String()
		}
	}
	return strings.Join(parts, ", ")
}
