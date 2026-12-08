package geo

// @feature:geo

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	slices.Sort(out)
	return out
}

// Every record size, both tree kinds: the walk finds exactly the networks of
// the asked countries, IPv4 ones as IPv4.
func TestNetworksWalk(t *testing.T) {
	entries := []entry{
		{"1.0.0.0/24", country("CN", "China")}, {"1.0.4.0/22", country("CN", "China")},
		{"5.8.0.0/16", country("RU", "Russia")}, {"8.8.8.0/24", country("US", "United States")},
		{"2400:da00::/32", country("CN", "China")}, {"2a00:1fa0::/29", country("RU", "Russia")},
		{"2001:4860::/32", country("US", "United States")},
	}
	for _, rs := range []int{24, 28, 32} {
		db := open(t, buildMMDB(t, 6, rs, "DBIP-Country-Lite", entries))
		got, err := db.networks(map[string]bool{"CN": true, "RU": true})
		if err != nil {
			t.Fatalf("record size %d: %v", rs, err)
		}
		want := []string{"1.0.0.0/24", "1.0.4.0/22", "2400:da00::/32", "2a00:1fa0::/29", "5.8.0.0/16"}
		if s := prefixStrings(got); !slices.Equal(s, want) {
			t.Errorf("record size %d: %v, want %v", rs, s, want)
		}
		if n, err := db.count(); err != nil || n != len(entries) {
			t.Errorf("record size %d: count %d %v", rs, n, err)
		}
	}
	v4 := open(t, buildMMDB(t, 4, 24, "DBIP-Country-Lite", entries[:4]))
	if got, err := v4.networks(map[string]bool{"RU": true}); err != nil || !slices.Equal(prefixStrings(got), []string{"5.8.0.0/16"}) {
		t.Errorf("IPv4 tree: %v %v", got, err)
	}
	if got, _ := v4.networks(map[string]bool{"XX": true}); len(got) != 0 {
		t.Errorf("unknown country: %v", got)
	}
}

// A damaged tree is an error, never a hang or a panic.
func TestNetworksDamagedTree(t *testing.T) {
	b := buildMMDB(t, 6, 24, "DBIP-Country-Lite", []entry{{"1.0.0.0/24", country("CN", "China")}})
	// Point node 1's right record back at node 0: a loop.
	loop := slices.Clone(b)
	loop[9], loop[10], loop[11] = 0, 0, 0
	db, err := openMMDB(bytes.NewReader(loop), int64(len(loop)))
	if err == nil {
		if _, err := db.networks(map[string]bool{"CN": true}); err == nil {
			t.Error("a looping tree was walked without an error")
		}
	}
	for i := 0; i < 64 && i < len(b); i++ {
		bad := slices.Clone(b)
		bad[i] ^= 0xff
		if db, err := openMMDB(bytes.NewReader(bad), int64(len(bad))); err == nil {
			_, _ = db.networks(map[string]bool{"CN": true}) // must return
		}
	}
}

// The service: networks of the loaded file, a generation that changes with
// the file, and a new file with 20% fewer networks refused.
func TestServiceNetworksGenerationAndShrink(t *testing.T) {
	r := newRig(t)
	if _, err := r.svc.Networks([]string{"CN"}); err == nil {
		t.Error("networks without data")
	}
	r.on = true
	many := []entry{pubUS}
	for i := 0; i < 20; i++ {
		many = append(many, entry{netip.PrefixFrom(netip.AddrFrom4([4]byte{1, 0, byte(i), 0}), 24).String(), country("CN", "China")})
	}
	r.now = time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	r.publish(t, EditionCountry, 2026, 11, many...)
	r.publish(t, EditionASN, 2026, 11, asnRec)
	if err := r.svc.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	g1 := r.svc.Generation()
	got, err := r.svc.Networks([]string{"CN"})
	if err != nil || len(got) != 20 || g1 == 0 {
		t.Fatalf("networks: %d %v gen %d", len(got), err, g1)
	}
	// December's file lost most of China: refused, November's kept.
	r.now = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	r.publish(t, EditionCountry, 2026, 12, many[:5]...)
	r.publish(t, EditionASN, 2026, 12, asnRec)
	if err := r.svc.Update(context.Background()); err == nil || !strings.Contains(err.Error(), "20%") {
		t.Fatalf("a shrunken file was accepted: %v", err)
	}
	if r.svc.Generation() != g1 {
		t.Error("the generation changed although the file did not")
	}
	if got, _ := r.svc.Networks([]string{"CN"}); len(got) != 20 {
		t.Fatalf("the old file is no longer in use: %d networks", len(got))
	}
	// A file of the same size goes in, and the generation moves.
	r.publish(t, EditionCountry, 2026, 12, append(many[:20], entry{"5.8.0.0/16", country("RU", "Russia")})...)
	if err := r.svc.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.svc.Generation() == g1 {
		t.Error("a new file did not change the generation")
	}
	if got, _ := r.svc.Networks([]string{"CN"}); len(got) != 19 {
		t.Errorf("new file: %d networks of CN", len(got))
	}
}
