package firewall

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/jchirayath/remotehound/internal/core/logx"
)

// KnockLog is the helper's side of knocking: it listens on the knock port
// range, never replies, and keeps the last datagrams in a bounded ring for
// RemoteHound to fetch and verify (the helper holds no knock secrets).
type KnockLog struct {
	Base, Range int

	mu      sync.Mutex
	ring    []Datagram
	next    int64
	perSrc  map[netip.Addr]*srcRate
	swept   time.Time // last sweep of a full perSrc (at most one a second)
	dropped int64
}

type srcRate struct {
	n     int
	since time.Time
}

const (
	ringSize       = 4096
	srcBurst       = 200 // datagrams per source per srcWindow kept; the rest are dropped
	srcWindow      = 10 * time.Second
	maxPayload     = 64
	maxRateSources = 8192
)

// ParsePortRange reads "40000-41023" (64 to 4096 ports, 1024..65535).
func ParsePortRange(s string) (base, rng int, err error) {
	if strings.TrimSpace(s) == "" {
		return 0, 0, nil
	}
	a, b, ok := strings.Cut(strings.TrimSpace(s), "-")
	lo, e1 := strconv.Atoi(a)
	hi, e2 := strconv.Atoi(b)
	if !ok || e1 != nil || e2 != nil || lo < 1024 || hi > 65535 || hi < lo {
		return 0, 0, errors.New("want LOW-HIGH, e.g. 40000-41023")
	}
	if n := hi - lo + 1; n < 64 || n > 4096 {
		return 0, 0, fmt.Errorf("the range must hold 64 to 4096 ports (has %d)", n)
	}
	return lo, hi - lo + 1, nil
}

// Record stores one datagram (bounded per source and in total).
func (k *KnockLog) Record(src netip.Addr, port int, payload []byte, at time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.perSrc == nil {
		k.perSrc = map[netip.Addr]*srcRate{}
	}
	src = src.Unmap()
	r := k.perSrc[src]
	if r == nil || at.Sub(r.since) >= srcWindow {
		if r == nil && len(k.perSrc) >= maxRateSources {
			// A full table is swept at most once a second: a spoofed-source flood
			// must not cost a scan of every entry per datagram.
			if at.Sub(k.swept) >= time.Second || at.Before(k.swept) {
				k.swept = at
				for a, x := range k.perSrc {
					if at.Sub(x.since) >= srcWindow {
						delete(k.perSrc, a)
					}
				}
			}
			if len(k.perSrc) >= maxRateSources {
				k.dropped++
				return
			}
		}
		r = &srcRate{since: at}
		k.perSrc[src] = r
	}
	r.n++
	if r.n > srcBurst {
		k.dropped++
		return
	}
	if len(payload) > maxPayload {
		payload = payload[:maxPayload]
	}
	p := strings.Map(func(c rune) rune {
		if c > unicode.MaxASCII || !unicode.IsPrint(c) {
			return -1
		}
		return c
	}, string(payload))
	k.next++
	d := Datagram{Seq: k.next, Src: src.String(), Port: port, Payload: p, At: at}
	if len(k.ring) < ringSize {
		k.ring = append(k.ring, d)
	} else {
		k.ring[int(k.next-1)%ringSize] = d
	}
}

// Since returns datagrams with Seq > after, oldest first, and the newest Seq.
func (k *KnockLog) Since(after int64) ([]Datagram, int64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := []Datagram{}
	for _, d := range k.ring {
		if d.Seq > after {
			out = append(out, d)
		}
	}
	// The ring is in insertion order only until it wraps.
	sortBySeq(out)
	return out, k.next
}

func sortBySeq(ds []Datagram) {
	for i := 1; i < len(ds); i++ {
		for j := i; j > 0 && ds[j].Seq < ds[j-1].Seq; j-- {
			ds[j], ds[j-1] = ds[j-1], ds[j]
		}
	}
}

// Listen opens one UDP socket per port in the range and records what
// arrives until ctx ends. Nothing is ever sent back.
func (k *KnockLog) Listen(ctx context.Context) error {
	if k.Range == 0 {
		return nil
	}
	var conns []net.PacketConn
	for p := k.Base; p < k.Base+k.Range; p++ {
		c, err := net.ListenPacket("udp", ":"+strconv.Itoa(p))
		if err != nil {
			for _, o := range conns {
				o.Close()
			}
			return fmt.Errorf("knock port %d: %w", p, err)
		}
		conns = append(conns, c)
	}
	logx.L().Info("Knock listener ready", logx.Event("firewall.knock_listen"), slog.Int("app.base", k.Base), slog.Int("app.range", k.Range))
	for i, c := range conns {
		port := k.Base + i
		go func(c net.PacketConn) {
			buf := make([]byte, 512)
			for {
				n, addr, err := c.ReadFrom(buf)
				if err != nil {
					return // closed
				}
				ua, ok := addr.(*net.UDPAddr)
				if !ok {
					continue
				}
				if ip, ok := netip.AddrFromSlice(ua.IP); ok {
					k.Record(ip, port, buf[:n], time.Now())
				}
			}
		}(c)
	}
	<-ctx.Done()
	for _, c := range conns {
		c.Close()
	}
	return nil
}
