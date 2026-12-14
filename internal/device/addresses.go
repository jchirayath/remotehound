package device

import (
	"net/netip"
	"sort"
	"time"

	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/model"
)

// NoteAddress records that d came from ip (a tunnel login, or its enrollment
// when enroll is true) in its bounded history and reports whether this is a
// NEW address worth an alert: a tunnel login from an address (IPv6: a /64)
// the device has not used before, by a device that has logged in before.
// So the first login after enrollment never alerts — that is the enrollment
// address, or the first address the device ever used. Call it inside the
// store transaction that updates d, before d.LastIP changes.
func NoteAddress(d *model.Device, ip string, now time.Time, enroll bool) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	ip = a.Unmap().WithZone("").String()
	// A device from before this history existed: its last address is known.
	if len(d.SeenAddrs) == 0 && d.LastIP != "" && !enroll {
		if la, err := netip.ParseAddr(d.LastIP); err == nil {
			t := d.LastSeenAt
			if t.IsZero() {
				t = now
			}
			d.SeenAddrs = append(d.SeenAddrs, model.SeenAddr{Addr: la.Unmap().String(), FirstSeen: t, LastSeen: t, Connects: 1})
		}
	}
	key := ids.ClientKey(ip)
	loggedIn := false
	for i := range d.SeenAddrs {
		s := &d.SeenAddrs[i]
		if s.Connects > 0 {
			loggedIn = true
		}
		if ids.ClientKey(s.Addr) == key {
			s.Addr, s.LastSeen = ip, now
			if enroll {
				s.Enroll = true
			} else {
				s.Connects++
			}
			return false
		}
	}
	e := model.SeenAddr{Addr: ip, FirstSeen: now, LastSeen: now, Enroll: enroll}
	if !enroll {
		e.Connects = 1
	}
	d.SeenAddrs = append(d.SeenAddrs, e)
	if len(d.SeenAddrs) > model.MaxSeenAddrs {
		sort.SliceStable(d.SeenAddrs, func(i, j int) bool { return d.SeenAddrs[i].LastSeen.After(d.SeenAddrs[j].LastSeen) })
		d.SeenAddrs = d.SeenAddrs[:model.MaxSeenAddrs]
	}
	return !enroll && loggedIn
}

// seenView returns the history newest first (a copy).
func seenView(d *model.Device) []model.SeenAddr {
	out := append([]model.SeenAddr{}, d.SeenAddrs...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}
