// Package firewalltest is an in-memory stand-in for nft, so the real
// rh-firewall helper can run in tests without root or a kernel table.
package firewalltest

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// NFT models one table: its comment, how many rules it holds, the elements
// of each set and named counters, driven by the scripts the helper generates
// (create table / flush set / add element).
type NFT struct {
	mu       sync.Mutex
	Scripts  []string
	comment  string // "" = no table
	rules    int
	sets     map[string]map[string]bool
	counters map[string]int64
	Fail     error // when set, Apply fails
}

// New returns an empty fake (no table).
func New() *NFT { return &NFT{sets: map[string]map[string]bool{}, counters: map[string]int64{}} }

// Apply implements firewall.NFT.
func (f *NFT) Apply(_ context.Context, script string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Fail != nil {
		return f.Fail
	}
	f.Scripts = append(f.Scripts, script)
	inTable := false
	for _, raw := range strings.Split(script, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "delete table inet remotehound"):
			f.comment, f.rules, f.sets = "", 0, map[string]map[string]bool{}
		case strings.HasPrefix(line, "table inet remotehound {"):
			inTable = true
		case inTable && raw == "}":
			inTable = false
		case inTable && strings.HasPrefix(line, "comment \""):
			f.comment = strings.TrimSuffix(strings.TrimPrefix(line, "comment \""), "\"")
		case inTable && strings.HasPrefix(raw, "\t\t") && !strings.HasPrefix(line, "type "):
			f.rules++
		case strings.HasPrefix(line, "flush set inet remotehound "):
			f.sets[strings.TrimPrefix(line, "flush set inet remotehound ")] = map[string]bool{}
		case strings.HasPrefix(line, "add element inet remotehound "):
			rest := strings.TrimPrefix(line, "add element inet remotehound ")
			name, body, ok := strings.Cut(rest, " { ")
			if !ok {
				return errors.New("fake nft: bad add element: " + line)
			}
			if f.sets[name] == nil {
				f.sets[name] = map[string]bool{}
			}
			for _, e := range strings.Split(strings.TrimSuffix(body, " }"), ", ") {
				f.sets[name][strings.TrimSpace(e)] = true
			}
		}
	}
	return nil
}

// ListJSON implements firewall.NFT, in nft's JSON shapes: plain strings,
// prefixes, and {"elem":{"val","expires"}} for elements with a timeout.
func (f *NFT) ListJSON(context.Context) ([]byte, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.comment == "" {
		return nil, false, nil
	}
	objs := []any{map[string]any{"metainfo": map[string]any{}},
		map[string]any{"table": map[string]any{"family": "inet", "name": "remotehound", "comment": f.comment}}}
	names := make([]string, 0, len(f.sets))
	for n := range f.sets {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		elems := []any{}
		keys := make([]string, 0, len(f.sets[n]))
		for e := range f.sets[n] {
			keys = append(keys, e)
		}
		sort.Strings(keys)
		for _, e := range keys {
			if v, ttl, ok := strings.Cut(e, " timeout "); ok {
				secs, _ := strconv.Atoi(strings.TrimSuffix(ttl, "s"))
				elems = append(elems, map[string]any{"elem": map[string]any{"val": v, "expires": secs}})
			} else if a, l, ok := strings.Cut(e, "/"); ok {
				n, _ := strconv.Atoi(l)
				elems = append(elems, map[string]any{"prefix": map[string]any{"addr": a, "len": n}})
			} else {
				elems = append(elems, e)
			}
		}
		objs = append(objs, map[string]any{"set": map[string]any{"family": "inet", "table": "remotehound", "name": n, "elem": elems}})
	}
	for n, c := range f.counters {
		objs = append(objs, map[string]any{"counter": map[string]any{"name": n, "packets": c}})
	}
	for i := 0; i < f.rules; i++ {
		objs = append(objs, map[string]any{"rule": map[string]any{"family": "inet", "table": "remotehound"}})
	}
	b, err := json.Marshal(map[string]any{"nftables": objs})
	return b, true, err
}

// Set returns the elements of a set, sorted.
func (f *NFT) Set(name string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []string{}
	for e := range f.sets[name] {
		out = append(out, e)
	}
	sort.Strings(out)
	return out
}

// Put adds elements to a set directly (what the kernel would add, e.g. seen addresses).
func (f *NFT) Put(name string, elems ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sets[name] == nil {
		f.sets[name] = map[string]bool{}
	}
	for _, e := range elems {
		f.sets[name][e] = true
	}
}

// Counter sets a named counter's packet count.
func (f *NFT) Counter(name string, packets int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counters[name] = packets
}

// FlushRules simulates `nft flush table`: rules gone, comment kept.
func (f *NFT) FlushRules() { f.mu.Lock(); defer f.mu.Unlock(); f.rules = 0 }

// Drop simulates `nft delete table`.
func (f *NFT) Drop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.comment, f.rules, f.sets = "", 0, map[string]map[string]bool{}
}

// Comment returns the live table's comment ("" = no table).
func (f *NFT) Comment() string { f.mu.Lock(); defer f.mu.Unlock(); return f.comment }

// Count returns how many scripts were applied.
func (f *NFT) Count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.Scripts) }

// Last returns the last applied script.
func (f *NFT) Last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.Scripts) == 0 {
		return ""
	}
	return f.Scripts[len(f.Scripts)-1]
}
