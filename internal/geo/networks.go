package geo

// Every network of a set of countries, by walking the database's search tree
// (ADR-0014): RemoteHound turns them into the firewall helper's country sets,
// so the helper never parses a downloaded file.

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
)

// walkWindow is how much of the search tree is read at a time. Writers lay
// nodes out roughly depth-first, so a depth-first walk mostly stays inside
// one window: a few hundred reads instead of one per node.
const walkWindow = 1 << 20

// treeReader reads search-tree records through a window.
type treeReader struct {
	db    *mmdb
	buf   []byte
	start int64
}

func (t *treeReader) record(node uint32, bit int) (uint32, error) {
	nb := int64(t.db.recordSize) * 2 / 8
	off := int64(node) * nb
	if off < t.start || off+nb > t.start+int64(len(t.buf)) {
		n := min(int64(walkWindow), t.db.treeSize-off)
		if n < nb {
			return 0, errCorrupt
		}
		if cap(t.buf) < int(n) {
			t.buf = make([]byte, n)
		}
		t.buf = t.buf[:n]
		if _, err := t.db.r.ReadAt(t.buf, off); err != nil && !errors.Is(err, io.EOF) {
			return 0, errCorrupt
		}
		t.start = off
	}
	b := t.buf[off-t.start : off-t.start+nb]
	switch t.db.recordSize {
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
		return uint32(b[bit*4])<<24 | uint32(b[bit*4+1])<<16 | uint32(b[bit*4+2])<<8 | uint32(b[bit*4+3]), nil
	}
}

// walk calls fn for every network that has a record, with the record's data
// offset. IPv4 networks of an IPv6 tree (under ::/96) come out as IPv4;
// aliases of the IPv4 subtree (::ffff:0:0/96, 2002::/16) are skipped. A
// damaged tree (a loop, a pointer past the data) is an error, not a hang:
// no node is visited more than twice the node count in total.
func (db *mmdb) walk(fn func(p netip.Prefix, off uint64) error) error {
	t := &treeReader{db: db}
	bits := 32
	if db.ipVersion == 6 {
		bits = 128
	}
	budget := int64(db.nodeCount)*2 + 2
	var ip [16]byte
	var visit func(node uint32, depth int) error
	visit = func(node uint32, depth int) error {
		switch {
		case node == db.nodeCount:
			return nil // no record
		case node > db.nodeCount:
			off := int64(node) - int64(db.nodeCount) - dataSepSize
			if off < 0 || off >= db.dataEnd-db.dataStart {
				return errCorrupt
			}
			return fn(db.prefixAt(ip, depth), uint64(off))
		}
		if depth >= bits {
			return errCorrupt
		}
		if budget--; budget < 0 {
			return errCorrupt
		}
		if db.ipVersion == 6 && node == db.v4Start && depth > 0 && !(depth == 96 && zeroBits(ip, 96)) {
			return nil // an alias of the IPv4 subtree
		}
		for bit := 0; bit < 2; bit++ {
			child, err := t.record(node, bit)
			if err != nil {
				return err
			}
			if bit == 1 {
				ip[depth/8] |= 1 << (7 - uint(depth%8))
			}
			err = visit(child, depth+1)
			ip[depth/8] &^= 1 << (7 - uint(depth%8))
			if err != nil {
				return err
			}
		}
		return nil
	}
	return visit(0, 0)
}

// prefixAt turns a tree path into a prefix (IPv4 for ::/96 in an IPv6 tree).
func (db *mmdb) prefixAt(ip [16]byte, depth int) netip.Prefix {
	if db.ipVersion == 4 {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte(ip[:4])), depth)
	}
	if depth >= 96 && zeroBits(ip, 96) {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte(ip[12:16])), depth-96)
	}
	return netip.PrefixFrom(netip.AddrFrom16(ip), depth)
}

func zeroBits(ip [16]byte, n int) bool {
	for i := 0; i < n/8; i++ {
		if ip[i] != 0 {
			return false
		}
	}
	return true
}

// countryAt decodes the country code of the record at a data offset.
func (db *mmdb) countryAt(off uint64) (string, error) {
	d := &decoder{read: sectionReader(db.r, db.dataStart, db.dataEnd), budget: maxDecoded}
	v, _, err := d.decode(off, 0)
	if err != nil {
		return "", err
	}
	m, _ := v.(map[string]any)
	return str(m, "country", "iso_code"), nil
}

// maxNetworks bounds what networks returns (a whole real file holds well
// under a million): a hostile but well-formed file cannot make it allocate
// gigabytes.
const maxNetworks = 4_000_000

var errTooManyNetworks = errors.New("location file: more networks than any real database holds")

// networks returns the networks whose country is in codes. Records are
// shared by many networks, so each is decoded once.
func (db *mmdb) networks(codes map[string]bool) ([]netip.Prefix, error) {
	memo := map[uint64]bool{}
	var out []netip.Prefix
	err := db.walk(func(p netip.Prefix, off uint64) error {
		want, seen := memo[off]
		if !seen {
			code, err := db.countryAt(off)
			if err != nil {
				return err
			}
			want = codes[code]
			memo[off] = want
		}
		if want {
			if len(out) >= maxNetworks {
				return errTooManyNetworks
			}
			out = append(out, p)
		}
		return nil
	})
	return out, err
}

// count returns how many networks have a record.
func (db *mmdb) count() (int, error) {
	n := 0
	err := db.walk(func(netip.Prefix, uint64) error { n++; return nil })
	return n, err
}

// Networks returns every network of the given countries (ISO codes) in the
// loaded country or city database. It reads the file outside the lock, so
// lookups never wait for it; a file swapped in meanwhile makes it fail, and
// the caller tries again with the new generation.
func (s *Service) Networks(codes []string) ([]netip.Prefix, error) {
	if s == nil {
		return nil, errors.New("geo: no location data")
	}
	s.mu.RLock()
	o := s.loc
	s.mu.RUnlock()
	if o == nil {
		return nil, errors.New("geo: no location data")
	}
	want := map[string]bool{}
	for _, c := range codes {
		want[c] = true
	}
	ps, err := o.db.networks(want)
	if err != nil {
		return nil, fmt.Errorf("geo: reading the networks: %w", err)
	}
	return ps, nil
}

// Generation changes whenever a different location file is put in use (or
// taken out of use), so derived data (the firewall's country sets) knows
// when to be rebuilt.
func (s *Service) Generation() uint64 {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.gen
}

// checkShrink refuses a new location file with 20% fewer networks than the
// one in use: a damaged or truncated download must not shrink a country
// block (ADR-0014).
func checkShrink(cur, next *mmdb) error {
	if cur == nil {
		return nil
	}
	have, err := cur.count()
	if err != nil || have == 0 {
		return nil // the file in use is unreadable: anything readable is better
	}
	got, err := next.count()
	if err != nil {
		return err
	}
	if got < have*8/10 {
		return fmt.Errorf("it has %d networks, over 20%% fewer than the %d of the file in use", got, have)
	}
	return nil
}
