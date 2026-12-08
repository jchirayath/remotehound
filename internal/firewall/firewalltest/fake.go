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

// rule is one rule of a chain: only its comment matters (it names the
// rule's counter).
type rule struct{ comment string }

// NFT models one table: its comment, chains (comment and rules), the
// elements of each declared set and the rule counters, driven by the scripts
// the helper generates (create table / flush set / add element).
type NFT struct {
	mu       sync.Mutex
	Scripts  []string
	comment  string // "" = no table
	chains   map[string]*chain
	order    []string
	sets     map[string]map[string]bool
	counters map[string]int64 // by rule comment
	Listed   []string         // "kind name" of every List call (tests check what is read)
	Fail     error            // when set, Apply fails
}

type chain struct {
	comment string
	rules   []rule
}

// New returns an empty fake (no table).
func New() *NFT {
	return &NFT{chains: map[string]*chain{}, sets: map[string]map[string]bool{}, counters: map[string]int64{}}
}

func (f *NFT) reset() {
	f.comment, f.chains, f.order, f.sets = "", map[string]*chain{}, nil, map[string]map[string]bool{}
}

// Apply implements firewall.NFT.
func (f *NFT) Apply(_ context.Context, script string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Fail != nil {
		return f.Fail
	}
	f.Scripts = append(f.Scripts, script)
	inTable := false
	var cur *chain
	for _, raw := range strings.Split(script, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "delete table inet remotehound"):
			f.reset()
		case strings.HasPrefix(line, "table inet remotehound {"):
			inTable = true
		case inTable && raw == "}":
			inTable, cur = false, nil
		case inTable && strings.HasPrefix(raw, "\tcomment \""):
			f.comment = unquote(line)
		case inTable && strings.HasPrefix(raw, "\tset "):
			name, _, _ := strings.Cut(strings.TrimPrefix(raw, "\tset "), " ")
			f.sets[name] = map[string]bool{}
		case inTable && strings.HasPrefix(raw, "\tchain "):
			name, _, _ := strings.Cut(strings.TrimPrefix(raw, "\tchain "), " ")
			cur = &chain{}
			f.chains[name] = cur
			f.order = append(f.order, name)
		case inTable && raw == "\t}":
			cur = nil
		case inTable && cur != nil && strings.HasPrefix(raw, "\t\tcomment \""):
			cur.comment = unquote(line)
		case inTable && cur != nil && strings.HasPrefix(raw, "\t\t") && !strings.HasPrefix(line, "type "):
			r := rule{}
			if i := strings.LastIndex(line, " comment \""); i >= 0 {
				r.comment = strings.TrimSuffix(line[i+len(" comment \""):], "\"")
			}
			cur.rules = append(cur.rules, r)
		case strings.HasPrefix(line, "flush set inet remotehound "):
			name := strings.TrimPrefix(line, "flush set inet remotehound ")
			if _, ok := f.sets[name]; !ok {
				return errors.New("fake nft: no such set " + name)
			}
			f.sets[name] = map[string]bool{}
		case strings.HasPrefix(line, "add element inet remotehound "):
			rest := strings.TrimPrefix(line, "add element inet remotehound ")
			name, body, ok := strings.Cut(rest, " { ")
			if !ok {
				return errors.New("fake nft: bad add element: " + line)
			}
			if _, ok := f.sets[name]; !ok {
				return errors.New("fake nft: no such set " + name)
			}
			for _, e := range strings.Split(strings.TrimSuffix(body, " }"), ", ") {
				f.sets[name][strings.TrimSpace(e)] = true
			}
		}
	}
	return nil
}

func unquote(line string) string {
	return strings.TrimSuffix(strings.TrimPrefix(line, "comment \""), "\"")
}

// List implements firewall.NFT, in nft's JSON shapes: a chain with its
// comment and rules (each with an anonymous counter when it has a comment),
// or a set with plain strings, prefixes, ranges and {"elem":{"val","expires"}}
// for elements with a timeout.
func (f *NFT) List(_ context.Context, kind, name string) ([]byte, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Listed = append(f.Listed, kind+" "+name)
	if f.comment == "" && len(f.chains) == 0 {
		return nil, false, nil
	}
	objs := []any{map[string]any{"metainfo": map[string]any{}}}
	switch kind {
	case "chain":
		c, ok := f.chains[name]
		if !ok {
			return nil, false, nil
		}
		ch := map[string]any{"family": "inet", "table": "remotehound", "name": name}
		if c.comment != "" {
			ch["comment"] = c.comment
		}
		objs = append(objs, map[string]any{"chain": ch})
		for _, r := range c.rules {
			ro := map[string]any{"family": "inet", "table": "remotehound", "chain": name, "expr": []any{}}
			if r.comment != "" {
				ro["comment"] = r.comment
				ro["expr"] = []any{map[string]any{"counter": map[string]any{"packets": f.counters[r.comment], "bytes": 0}}}
			}
			objs = append(objs, map[string]any{"rule": ro})
		}
	case "set":
		set, ok := f.sets[name]
		if !ok {
			return nil, false, nil
		}
		elems := []any{}
		keys := make([]string, 0, len(set))
		for e := range set {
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
			} else if lo, hi, ok := strings.Cut(e, "-"); ok {
				elems = append(elems, map[string]any{"range": []any{lo, hi}})
			} else {
				elems = append(elems, e)
			}
		}
		objs = append(objs, map[string]any{"set": map[string]any{"family": "inet", "table": "remotehound", "name": name, "elem": elems}})
	default:
		return nil, false, errors.New("fake nft: bad kind " + kind)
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

// Counter sets the packet count of the counters of rules commented name.
func (f *NFT) Counter(name string, packets int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counters[name] = packets
}

// FlushRules simulates `nft flush table`: rules gone, comments and sets kept.
func (f *NFT) FlushRules() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.chains {
		c.rules = nil
	}
}

// Rules returns how many rules the table holds.
func (f *NFT) Rules() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.chains {
		n += len(c.rules)
	}
	return n
}

// Drop simulates `nft delete table`.
func (f *NFT) Drop() { f.mu.Lock(); defer f.mu.Unlock(); f.reset() }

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
