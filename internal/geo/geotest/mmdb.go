// Package geotest writes small MaxMind DB files for tests (internal/geo's own
// tests, and integration tests of the country rules). Not for production use.
package geotest

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sort"
)

// MetaMarker starts the metadata section of a MaxMind DB file.
var MetaMarker = []byte("\xab\xcd\xefMaxMind.com")

// EncSize is a data-section control byte (and extensions) for typ and size.
func EncSize(typ int, size int) []byte {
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
	ctrl := []byte{byte(t<<5 | size)}
	return append(append(ctrl, ext...), extra...)
}

// Enc encodes a string, int, bool, []any or map[string]any.
func Enc(v any) []byte {
	switch x := v.(type) {
	case string:
		return append(EncSize(2, len(x)), x...)
	case int:
		b := binary.BigEndian.AppendUint32(nil, uint32(x))
		b = bytes.TrimLeft(b, "\x00")
		return append(EncSize(6, len(b)), b...)
	case bool:
		n := 0
		if x {
			n = 1
		}
		return EncSize(14, n)
	case []any:
		out := EncSize(11, len(x))
		for _, e := range x {
			out = append(out, Enc(e)...)
		}
		return out
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := EncSize(7, len(x))
		for _, k := range keys {
			out = append(append(out, Enc(k)...), Enc(x[k])...)
		}
		return out
	}
	panic("geotest.Enc: unsupported type")
}

// Entry is one network and its record.
type Entry struct {
	Prefix string
	Rec    map[string]any
}

// Country is a country-edition record.
func Country(code, name string) map[string]any {
	return map[string]any{"country": map[string]any{"iso_code": code, "names": map[string]any{"en": name}}}
}

// Build writes a database (IPv6 tree unless ipVersion is 4) with the given
// record size (24, 28 or 32), type and build epoch. IPv4 prefixes in an IPv6
// tree go under ::/96, as MaxMind's do.
func Build(ipVersion, recordSize int, dbType string, epoch int, entries []Entry) []byte {
	type ref struct{ kind, idx int } // kind 0 empty, 1 node, 2 data offset
	nodes := [][2]ref{{}}
	var data []byte
	for _, e := range entries {
		p := netip.MustParsePrefix(e.Prefix)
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
		data = append(data, Enc(e.Rec)...)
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
	out = append(out, MetaMarker...)
	out = append(out, Enc(map[string]any{
		"binary_format_major_version": 2, "binary_format_minor_version": 0,
		"node_count": nc, "record_size": recordSize, "ip_version": ipVersion,
		"database_type": dbType, "build_epoch": epoch,
		"languages": []any{"en"}, "description": map[string]any{"en": "test"},
	})...)
	return out
}
