package geo

// A reader for MaxMind DB files (format v2, https://maxmind.github.io/MaxMind-DB/),
// the format DB-IP Lite ships in. Written here because the repo allows one
// external Go module (ADR-0002). The file is read with ReadAt, never loaded:
// the city edition is ~130 MB. Every read is bounds-checked against its
// section, and decoding is limited in depth and size, so a damaged or hostile
// file returns an error, never a panic or a huge allocation.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
)

var metaMarker = []byte("\xab\xcd\xefMaxMind.com")

const (
	metaMax     = 128 << 10 // the metadata section, marker included, is at most 128 KiB
	maxDepth    = 32        // maps/arrays/pointers nested deeper are refused
	maxEntries  = 4096      // entries in one map or array
	maxBlob     = 64 << 10  // bytes in one string or byte array
	maxDecoded  = 1 << 20   // bytes one lookup may materialise in total
	dataSepSize = 16        // NUL bytes between the search tree and the data section
)

var errCorrupt = errors.New("geo: damaged database file")

// mmdb is one open database file.
type mmdb struct {
	r          io.ReaderAt
	nodeCount  uint32
	recordSize int // 24, 28 or 32 bits
	ipVersion  int // 4 or 6
	dbType     string
	buildEpoch uint64
	treeSize   int64 // bytes
	dataStart  int64
	dataEnd    int64 // where the metadata marker starts
	v4Start    uint32
}

// openMMDB reads the metadata of a database of size bytes and checks that
// its search tree fits the file.
func openMMDB(r io.ReaderAt, size int64) (*mmdb, error) {
	tail := int64(metaMax)
	if size < tail {
		tail = size
	}
	buf := make([]byte, tail)
	if _, err := r.ReadAt(buf, size-tail); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	i := bytes.LastIndex(buf, metaMarker)
	if i < 0 {
		return nil, fmt.Errorf("geo: not a MaxMind DB file (no metadata)")
	}
	meta := buf[i+len(metaMarker):]
	d := &decoder{read: sliceReader(meta), budget: maxDecoded}
	v, _, err := d.decode(0, 0)
	if err != nil {
		return nil, fmt.Errorf("geo: metadata: %w", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errCorrupt
	}
	db := &mmdb{r: r, dataEnd: size - tail + int64(i)}
	major, _ := m["binary_format_major_version"].(uint64)
	nodes, _ := m["node_count"].(uint64)
	rs, _ := m["record_size"].(uint64)
	ipv, _ := m["ip_version"].(uint64)
	db.dbType, _ = m["database_type"].(string)
	db.buildEpoch, _ = m["build_epoch"].(uint64)
	if major != 2 {
		return nil, fmt.Errorf("geo: format version %d is not 2", major)
	}
	if rs != 24 && rs != 28 && rs != 32 {
		return nil, fmt.Errorf("geo: record size %d", rs)
	}
	if ipv != 4 && ipv != 6 {
		return nil, fmt.Errorf("geo: IP version %d", ipv)
	}
	if nodes == 0 || nodes > math.MaxUint32/2 {
		return nil, errCorrupt
	}
	db.nodeCount, db.recordSize, db.ipVersion = uint32(nodes), int(rs), int(ipv)
	db.treeSize = int64(nodes) * int64(rs) * 2 / 8
	db.dataStart = db.treeSize + dataSepSize
	if db.dataStart > db.dataEnd {
		return nil, errCorrupt
	}
	if db.ipVersion == 6 { // IPv4 lives at ::/96: follow 96 left branches
		n := uint32(0)
		for k := 0; k < 96 && n < db.nodeCount; k++ {
			if n, err = db.record(n, 0); err != nil {
				return nil, err
			}
		}
		db.v4Start = n
	}
	return db, nil
}

// record returns one of node's two records (bit 0 = left, 1 = right).
func (db *mmdb) record(node uint32, bit int) (uint32, error) {
	nb := int64(db.recordSize) * 2 / 8
	var b [8]byte
	if _, err := db.r.ReadAt(b[:nb], int64(node)*nb); err != nil {
		return 0, errCorrupt
	}
	switch db.recordSize {
	case 24:
		if bit == 0 {
			return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2]), nil
		}
		return uint32(b[3])<<16 | uint32(b[4])<<8 | uint32(b[5]), nil
	case 28:
		if bit == 0 {
			return uint32(b[3]>>4)<<24 | uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2]), nil
		}
		return uint32(b[3]&0x0f)<<24 | uint32(b[4])<<16 | uint32(b[5])<<8 | uint32(b[6]), nil
	default:
		return binary.BigEndian.Uint32(b[bit*4 : bit*4+4]), nil
	}
}

// lookup returns the record stored for addr, or nil when there is none.
func (db *mmdb) lookup(addr netip.Addr) (any, error) {
	addr = addr.Unmap()
	var ip []byte
	node := uint32(0)
	switch {
	case addr.Is4() && db.ipVersion == 6:
		a := addr.As4()
		ip, node = a[:], db.v4Start
	case addr.Is4():
		a := addr.As4()
		ip = a[:]
	case db.ipVersion == 6:
		a := addr.As16()
		ip = a[:]
	default:
		return nil, nil // an IPv6 address in an IPv4-only database
	}
	for i := 0; i < len(ip)*8 && node < db.nodeCount; i++ {
		var err error
		if node, err = db.record(node, int(ip[i/8]>>(7-uint(i%8))&1)); err != nil {
			return nil, err
		}
	}
	switch {
	case node == db.nodeCount:
		return nil, nil
	case node < db.nodeCount:
		return nil, errCorrupt // ran out of address bits inside the tree
	}
	off := int64(node) - int64(db.nodeCount) - dataSepSize
	if off < 0 {
		return nil, errCorrupt
	}
	d := &decoder{read: sectionReader(db.r, db.dataStart, db.dataEnd), budget: maxDecoded}
	v, _, err := d.decode(uint64(off), 0)
	return v, err
}

// decoder reads values of the data (or metadata) section. read returns n
// bytes at off within the section, or an error past its end.
type decoder struct {
	read   func(off uint64, n int) ([]byte, error)
	budget int
}

func sliceReader(b []byte) func(uint64, int) ([]byte, error) {
	return func(off uint64, n int) ([]byte, error) {
		if off > uint64(len(b)) || uint64(n) > uint64(len(b))-off {
			return nil, errCorrupt
		}
		return b[off : off+uint64(n)], nil
	}
}

func sectionReader(r io.ReaderAt, start, end int64) func(uint64, int) ([]byte, error) {
	return func(off uint64, n int) ([]byte, error) {
		if off > uint64(end-start) || uint64(n) > uint64(end-start)-off {
			return nil, errCorrupt
		}
		b := make([]byte, n)
		if _, err := r.ReadAt(b, start+int64(off)); err != nil {
			return nil, errCorrupt
		}
		return b, nil
	}
}

func beUint(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

// decode returns the value at off and the offset just after it.
func (d *decoder) decode(off uint64, depth int) (any, uint64, error) {
	// Every value costs one unit of the budget strings also draw on, so
	// pointers reused to fan out (a map of maps of maps) stay bounded.
	if d.budget--; depth > maxDepth || d.budget < 0 {
		return nil, 0, errCorrupt
	}
	b, err := d.read(off, 1)
	if err != nil {
		return nil, 0, err
	}
	ctrl := b[0]
	off++
	typ := int(ctrl >> 5)
	if typ == 1 { // pointer: 001SSVVV
		ss := int(ctrl>>3) & 3
		pb, err := d.read(off, ss+1)
		if err != nil {
			return nil, 0, err
		}
		off += uint64(ss + 1)
		vvv := uint64(ctrl & 7)
		var p uint64
		switch ss {
		case 0:
			p = vvv<<8 | beUint(pb)
		case 1:
			p = (vvv<<16 | beUint(pb)) + 2048
		case 2:
			p = (vvv<<24 | beUint(pb)) + 526336
		default:
			p = beUint(pb)
		}
		if t, err := d.read(p, 1); err != nil || t[0]>>5 == 1 {
			return nil, 0, errCorrupt // pointers to pointers are not allowed
		}
		v, _, err := d.decode(p, depth+1)
		return v, off, err
	}
	if typ == 0 { // extended type
		e, err := d.read(off, 1)
		if err != nil {
			return nil, 0, err
		}
		typ = 7 + int(e[0])
		off++
	}
	size := uint64(ctrl & 0x1f)
	if size >= 29 {
		n := int(size - 28)
		sb, err := d.read(off, n)
		if err != nil {
			return nil, 0, err
		}
		off += uint64(n)
		size = []uint64{29, 285, 65821}[n-1] + beUint(sb)
	}
	switch typ {
	case 2, 4: // UTF-8 string, bytes
		if size > maxBlob || int(size) > d.budget {
			return nil, 0, errCorrupt
		}
		d.budget -= int(size)
		s, err := d.read(off, int(size))
		if err != nil {
			return nil, 0, err
		}
		if typ == 2 {
			return string(s), off + size, nil
		}
		return append([]byte(nil), s...), off + size, nil
	case 3, 15: // double (8 bytes), float (4)
		want := uint64(8)
		if typ == 15 {
			want = 4
		}
		if size != want {
			return nil, 0, errCorrupt
		}
		s, err := d.read(off, int(size))
		if err != nil {
			return nil, 0, err
		}
		if typ == 3 {
			return math.Float64frombits(binary.BigEndian.Uint64(s)), off + 8, nil
		}
		return float64(math.Float32frombits(binary.BigEndian.Uint32(s))), off + 4, nil
	case 5, 6, 9, 8: // uint16, uint32, uint64, int32
		maxLen := map[int]uint64{5: 2, 6: 4, 9: 8, 8: 4}[typ]
		if size > maxLen {
			return nil, 0, errCorrupt
		}
		s, err := d.read(off, int(size))
		if err != nil {
			return nil, 0, err
		}
		v := beUint(s)
		if typ == 8 {
			return int64(int32(uint32(v))), off + size, nil
		}
		return v, off + size, nil
	case 10: // uint128: kept as bytes (nothing here needs its value)
		if size > 16 {
			return nil, 0, errCorrupt
		}
		s, err := d.read(off, int(size))
		if err != nil {
			return nil, 0, err
		}
		return append([]byte(nil), s...), off + size, nil
	case 14: // boolean: the size is the value
		if size > 1 {
			return nil, 0, errCorrupt
		}
		return size == 1, off, nil
	case 7: // map
		if size > maxEntries {
			return nil, 0, errCorrupt
		}
		m := make(map[string]any, size)
		for i := uint64(0); i < size; i++ {
			k, next, err := d.decode(off, depth+1)
			if err != nil {
				return nil, 0, err
			}
			key, ok := k.(string)
			if !ok {
				return nil, 0, errCorrupt
			}
			if _, dup := m[key]; dup {
				return nil, 0, errCorrupt
			}
			v, after, err := d.decode(next, depth+1)
			if err != nil {
				return nil, 0, err
			}
			m[key], off = v, after
		}
		return m, off, nil
	case 11: // array
		if size > maxEntries {
			return nil, 0, errCorrupt
		}
		a := make([]any, 0, size)
		for i := uint64(0); i < size; i++ {
			v, next, err := d.decode(off, depth+1)
			if err != nil {
				return nil, 0, err
			}
			a, off = append(a, v), next
		}
		return a, off, nil
	}
	return nil, 0, errCorrupt // container, end marker, unknown
}
