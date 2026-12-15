package integrity

import (
	"encoding/hex"
	"slices"
)

// MAC is a keyed hash (HMAC-SHA256 under a key only the server has); see
// auth.Sessions.MAC.
type MAC func(b []byte) []byte

// Fingerprint returns, per name, a keyed fingerprint of its value as lookup
// finds it ("" and unset differ). A fingerprint never reveals the value and
// cannot be recomputed without the key. extra adds values that are not
// environment keys (resolved key material), under their own names.
func Fingerprint(names []string, lookup func(string) (string, bool), mac MAC, extra map[string][]byte) map[string]string {
	out := make(map[string]string, len(names)+len(extra))
	fp := func(name string, set bool, v []byte) string {
		b := append([]byte("env\x00"+name+"\x00"), boolByte(set))
		return hex.EncodeToString(mac(append(b, v...)))[:24]
	}
	for _, n := range names {
		v, ok := lookup(n)
		out[n] = fp(n, ok, []byte(v))
	}
	for n, v := range extra {
		out[n] = fp(n, true, v)
	}
	return out
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}

// Diff is what differs between two starts.
type Diff struct {
	Changed, Added, Removed []string
	// AllChanged: every name both starts know changed, which is what a new
	// server key looks like (every fingerprint is keyed with it), so the names
	// say nothing about which values changed.
	AllChanged bool
}

// Empty reports whether nothing differs.
func (d Diff) Empty() bool { return len(d.Changed)+len(d.Added)+len(d.Removed) == 0 }

// Compare lists the names whose fingerprint differs, sorted.
func Compare(prev, cur map[string]string) Diff {
	var d Diff
	common := 0
	for n, v := range cur {
		p, ok := prev[n]
		switch {
		case !ok:
			d.Added = append(d.Added, n)
		case p != v:
			common++
			d.Changed = append(d.Changed, n)
		default:
			common++
		}
	}
	for n := range prev {
		if _, ok := cur[n]; !ok {
			d.Removed = append(d.Removed, n)
		}
	}
	slices.Sort(d.Changed)
	slices.Sort(d.Added)
	slices.Sort(d.Removed)
	d.AllChanged = common >= 3 && len(d.Changed) == common
	return d
}
