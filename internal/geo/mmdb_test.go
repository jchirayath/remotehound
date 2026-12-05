// @feature:settings @feature:notifications
package geo

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"sort"
	"testing"
)

// ---- a small MaxMind DB writer, for tests only ----

func encSize(typ int, size int) []byte {
	var ctrl []byte
	var ext []byte
	t := typ
	if typ > 7 {
		t, ext = 0, []byte{byte(typ - 7)}
	}
	var extra []byte
	switch {
	case size < 29:
	case size < 285:
		extra, size = []byte{byte(size - 29)}, 29
	case size < 65821:
		v := size - 285
		extra, size = []byte{byte(v >> 8), byte(v)}, 30
	default:
		v := size - 65821
		extra, size = []byte{byte(v >> 16), byte(v >> 8), byte(v)}, 31
	}
	ctrl = []byte{byte(t<<5 | size)}
	return append(append(ctrl, ext...), extra...)
}

func enc(v any) []byte {
	switch x := v.(type) {
	case string:
		return append(encSize(2, len(x)), x...)
	case int:
		b := binary.BigEndian.AppendUint32(nil, uint32(x))
		b = bytes.TrimLeft(b, "\x00")
		return append(encSize(6, len(b)), b...)
	case bool:
		n := 0
		if x {
			n = 1
		}
		return encSize(14, n)
	case []any:
		out := encSize(11, len(x))
		for _, e := range x {
			out = append(out, enc(e)...)
		}
		return out
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := encSize(7, len(x))
		for _, k := range keys {
			out = append(append(out, enc(k)...), enc(x[k])...)
		}
		return out
	}
	panic("enc: unsupported type")
}

// testEpoch is the build_epoch buildMMDB writes (2025-12-01 unless a test
// changes it).
var testEpoch = 1764547200

type entry struct {
	prefix string
	rec    map[string]any
}

// buildMMDB writes a database (IPv6 tree unless ipv4) with the given record
// size. IPv4 prefixes in an IPv6 tree go under ::/96, as MaxMind's do.
func buildMMDB(t *testing.T, ipVersion, recordSize int, dbType string, entries []entry) []byte {
	t.Helper()
	type ref struct{ kind, idx int } // kind 0 empty, 1 node, 2 data offset
	nodes := [][2]ref{{}}
	var data []byte
	for _, e := range entries {
		p := netip.MustParsePrefix(e.prefix)
		var ip []byte
		bits := p.Bits()
		if ipVersion == 6 {
			a := p.Addr().As16()
			if p.Addr().Is4() { // ::a.b.c.d
				v4 := p.Addr().As4()
				a = [16]byte{}
				copy(a[12:], v4[:])
				bits += 96
			}
			ip = a[:]
		} else {
			a := p.Addr().As4()
			ip = a[:]
		}
		off := len(data)
		data = append(data, enc(e.rec)...)
		n := 0
		for i := 0; i < bits; i++ {
			bit := int(ip[i/8] >> (7 - uint(i%8)) & 1)
			if i == bits-1 {
				nodes[n][bit] = ref{2, off}
				break
			}
			if nodes[n][bit].kind != 1 {
				nodes = append(nodes, [2]ref{})
				nodes[n][bit] = ref{1, len(nodes) - 1}
			}
			n = nodes[n][bit].idx
		}
	}
	nc := len(nodes)
	val := func(r ref) uint32 {
		switch r.kind {
		case 1:
			return uint32(r.idx)
		case 2:
			return uint32(nc + 16 + r.idx)
		}
		return uint32(nc)
	}
	var tree []byte
	for _, nd := range nodes {
		l, r := val(nd[0]), val(nd[1])
		switch recordSize {
		case 24:
			tree = append(tree, byte(l>>16), byte(l>>8), byte(l), byte(r>>16), byte(r>>8), byte(r))
		case 28:
			tree = append(tree, byte(l>>16), byte(l>>8), byte(l), byte((l>>24)<<4|(r>>24)&0x0f), byte(r>>16), byte(r>>8), byte(r))
		case 32:
			tree = binary.BigEndian.AppendUint32(tree, l)
			tree = binary.BigEndian.AppendUint32(tree, r)
		}
	}
	out := append(tree, make([]byte, 16)...)
	out = append(out, data...)
	out = append(out, metaMarker...)
	out = append(out, enc(map[string]any{
		"binary_format_major_version": 2, "binary_format_minor_version": 0,
		"node_count": nc, "record_size": recordSize, "ip_version": ipVersion,
		"database_type": dbType, "build_epoch": testEpoch,
		"languages": []any{"en"}, "description": map[string]any{"en": "test"},
	})...)
	return out
}

func country(code, name string) map[string]any {
	return map[string]any{"country": map[string]any{"iso_code": code, "names": map[string]any{"en": name}}}
}

var testEntries = []entry{
	{"203.0.113.0/24", country("DE", "Germany")},
	{"198.51.100.0/25", country("US", "United States")},
	{"2001:db8::/32", country("JP", "Japan")},
}

func open(t *testing.T, b []byte) *mmdb {
	t.Helper()
	db, err := openMMDB(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func iso(t *testing.T, db *mmdb, ip string) string {
	t.Helper()
	v, err := db.lookup(netip.MustParseAddr(ip))
	if err != nil {
		t.Fatalf("%s: %v", ip, err)
	}
	if v == nil {
		return ""
	}
	c, _ := v.(map[string]any)["country"].(map[string]any)
	s, _ := c["iso_code"].(string)
	return s
}

func TestLookupEveryRecordSize(t *testing.T) {
	for _, rs := range []int{24, 28, 32} {
		db := open(t, buildMMDB(t, 6, rs, "DBIP-Country-Lite", testEntries))
		if db.dbType != "DBIP-Country-Lite" || db.buildEpoch != 1764547200 {
			t.Fatalf("metadata %q %d", db.dbType, db.buildEpoch)
		}
		for ip, want := range map[string]string{
			"203.0.113.9": "DE", "198.51.100.1": "US", "198.51.100.200": "", "192.0.2.1": "",
			"2001:db8::1": "JP", "2001:db9::1": "", "::ffff:203.0.113.9": "DE",
		} {
			if got := iso(t, db, ip); got != want {
				t.Errorf("record size %d, %s: %q, want %q", rs, ip, got, want)
			}
		}
	}
}

func TestIPv4OnlyDatabase(t *testing.T) {
	db := open(t, buildMMDB(t, 4, 24, "test", testEntries[:2]))
	if iso(t, db, "203.0.113.200") != "DE" || iso(t, db, "2001:db8::1") != "" {
		t.Fatal("IPv4 database lookups")
	}
}

// 28-bit records with values above 2^24 exercise the shared middle nibble.
func TestRecord28HighBits(t *testing.T) {
	b := make([]byte, 7)
	l, r := uint32(0x0abcdef1), uint32(0x05432101)
	copy(b, []byte{byte(l >> 16), byte(l >> 8), byte(l), byte((l>>24)<<4 | (r>>24)&0x0f), byte(r >> 16), byte(r >> 8), byte(r)})
	db := &mmdb{r: bytes.NewReader(b), recordSize: 28}
	if got, _ := db.record(0, 0); got != l {
		t.Fatalf("left %x", got)
	}
	if got, _ := db.record(0, 1); got != r {
		t.Fatalf("right %x", got)
	}
}

func TestPointersAndLimits(t *testing.T) {
	// A pointer to a string, then a pointer to that pointer (refused).
	data := append(enc("hello"), 0x20, 0x00) // [0] "hello", [6] pointer → 0
	data = append(data, 0x20, 0x06)          // [8] pointer → 6 (a pointer): illegal
	d := &decoder{read: sliceReader(data), budget: maxDecoded}
	if v, _, err := d.decode(6, 0); err != nil || v != "hello" {
		t.Fatalf("pointer: %v %v", v, err)
	}
	if _, _, err := d.decode(8, 0); err == nil {
		t.Fatal("pointer to a pointer accepted")
	}
	// Fan-out bomb: a map whose 1000 values all point back to the map's
	// own earlier copy, nested — the budget stops it.
	var bomb []byte
	prev := -1
	for level := 0; level < 20; level++ {
		start := len(bomb)
		bomb = append(bomb, encSize(11, 1000)...)
		for i := 0; i < 1000; i++ {
			if prev < 0 {
				bomb = append(bomb, enc("x")...)
			} else {
				bomb = append(bomb, 0x38, byte(prev>>24), byte(prev>>16), byte(prev>>8), byte(prev)) // SS=3 pointer
			}
		}
		prev = start
	}
	d = &decoder{read: sliceReader(bomb), budget: maxDecoded}
	if _, _, err := d.decode(uint64(prev), 0); err == nil {
		t.Fatal("fan-out bomb decoded")
	}
	// Strings over the limit, truncated values.
	if _, _, err := (&decoder{read: sliceReader(encSize(2, maxBlob+1)), budget: maxDecoded}).decode(0, 0); err == nil {
		t.Fatal("oversized string accepted")
	}
}

func TestOpenRefusesBadFiles(t *testing.T) {
	meta := func(m map[string]any) []byte {
		base := map[string]any{"binary_format_major_version": 2, "node_count": 1, "record_size": 24, "ip_version": 6, "database_type": "t"}
		for k, v := range m {
			base[k] = v
		}
		return append(append(make([]byte, 6+16), metaMarker...), enc(base)...)
	}
	for name, b := range map[string][]byte{
		"empty":              nil,
		"no marker":          bytes.Repeat([]byte{0}, 1000),
		"tree past the data": meta(map[string]any{"node_count": 1000000}),
		"format version 3":   meta(map[string]any{"binary_format_major_version": 3}),
		"record size 20":     meta(map[string]any{"record_size": 20}),
		"IP version 5":       meta(map[string]any{"ip_version": 5}),
		"no nodes":           meta(map[string]any{"node_count": 0}),
	} {
		if _, err := openMMDB(bytes.NewReader(b), int64(len(b))); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}

// Damaged files never panic: random byte flips and truncations either open
// and look up cleanly or return an error.
func TestDamagedFilesDoNotPanic(t *testing.T) {
	good := buildMMDB(t, 6, 28, "t", testEntries)
	rng := rand.New(rand.NewPCG(1, 2))
	ips := []netip.Addr{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("198.51.100.3")}
	for i := 0; i < 3000; i++ {
		b := append([]byte(nil), good...)
		for k := 0; k < 1+rng.IntN(4); k++ {
			b[rng.IntN(len(b))] = byte(rng.IntN(256))
		}
		if rng.IntN(5) == 0 {
			b = b[:rng.IntN(len(b))]
		}
		db, err := openMMDB(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			continue
		}
		for _, ip := range ips {
			_, _ = db.lookup(ip)
		}
	}
}

func FuzzOpenAndLookup(f *testing.F) {
	f.Add(buildMMDB(&testing.T{}, 6, 24, "t", testEntries))
	f.Fuzz(func(t *testing.T, b []byte) {
		db, err := openMMDB(bytes.NewReader(b), int64(len(b)))
		if err == nil {
			_, _ = db.lookup(netip.MustParseAddr("203.0.113.9"))
		}
	})
}
