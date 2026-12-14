package device

// @feature:devices

import (
	"strconv"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

func TestNoteAddressAlertsOnlyForANewAddressAfterTheFirstLogin(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	d := &model.Device{}
	if NoteAddress(d, "203.0.113.7", now, true) {
		t.Fatal("the enrollment address alerted")
	}
	// First tunnel login, from another address than the enrollment (e.g. IPv6 vs IPv4): no alert.
	if NoteAddress(d, "198.51.100.20", now.Add(time.Minute), false) {
		t.Fatal("the first login after enrollment alerted")
	}
	// The same addresses again: no alert.
	if NoteAddress(d, "198.51.100.20", now.Add(2*time.Minute), false) || NoteAddress(d, "203.0.113.7", now.Add(3*time.Minute), false) {
		t.Fatal("a known address alerted")
	}
	// A new one: alert, once.
	if !NoteAddress(d, "192.0.2.50", now.Add(4*time.Minute), false) {
		t.Fatal("a new address did not alert")
	}
	if NoteAddress(d, "192.0.2.50", now.Add(5*time.Minute), false) {
		t.Fatal("the same new address alerted twice")
	}
	if len(d.SeenAddrs) != 3 || !d.SeenAddrs[0].Enroll || d.SeenAddrs[0].Connects != 1 || d.SeenAddrs[1].Connects != 2 {
		t.Fatalf("history: %+v", d.SeenAddrs)
	}
	// Garbage is ignored.
	if NoteAddress(d, "not an ip", now, false) || len(d.SeenAddrs) != 3 {
		t.Fatal("garbage recorded")
	}
}

func TestNoteAddressMatchesIPv6By64AndUnmaps(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	d := &model.Device{}
	NoteAddress(d, "2001:db8:1:2::10", now, false)
	if NoteAddress(d, "2001:db8:1:2:aaaa::1", now.Add(time.Hour), false) {
		t.Fatal("a privacy address in the same /64 alerted")
	}
	if d.SeenAddrs[0].Addr != "2001:db8:1:2:aaaa::1" || d.SeenAddrs[0].Connects != 2 {
		t.Fatalf("history: %+v", d.SeenAddrs)
	}
	if !NoteAddress(d, "2001:db8:1:3::10", now.Add(2*time.Hour), false) {
		t.Fatal("another /64 did not alert")
	}
	if NoteAddress(d, "::ffff:203.0.113.9", now, false); d.SeenAddrs[2].Addr != "203.0.113.9" {
		t.Fatalf("mapped address kept: %+v", d.SeenAddrs[2])
	}
}

func TestNoteAddressSeedsFromLastIPAndStaysBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	// A device from before the history existed.
	d := &model.Device{LastIP: "203.0.113.7", LastSeenAt: now.Add(-time.Hour)}
	if NoteAddress(d, "203.0.113.7", now, false) {
		t.Fatal("the known last address alerted after an upgrade")
	}
	for i := 0; i < 30; i++ {
		NoteAddress(d, "198.51.100."+strconv.Itoa(i+1), now.Add(time.Duration(i+1)*time.Minute), false)
	}
	if len(d.SeenAddrs) != model.MaxSeenAddrs {
		t.Fatalf("history has %d entries, want %d", len(d.SeenAddrs), model.MaxSeenAddrs)
	}
	for _, s := range d.SeenAddrs {
		if s.Addr == "203.0.113.7" || s.Addr == "198.51.100.1" {
			t.Fatalf("the least recently seen address was kept: %+v", d.SeenAddrs)
		}
	}
	if v := seenView(d); !v[0].LastSeen.After(v[len(v)-1].LastSeen) || v[0].Addr != "198.51.100.30" {
		t.Fatalf("view not newest first: %+v", v[0])
	}
}
