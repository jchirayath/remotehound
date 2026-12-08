//go:build nftdocker

package firewall

// Country sets and kernel limits (ADR-0014) against a real kernel, in a
// throwaway container (ci.yml job "nft"; needs Docker): the country sets drop
// (enforce) or only record (monitor) a source, an allowlist entry beats them,
// the per-source open-connection count and new-connection rate drop the
// excess, knocks meet the sets when bypass is off, and 250,000 ranges load
// and swap within the time budget while status stays quick (the helper never
// lists them).
//
// @feature:firewall

import (
	"context"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestRealNFTGeoAndLimits(t *testing.T) {
	net := "rh-nft-geo-" + time.Now().Format("150405")
	docker(t, "network", "create", net)
	t.Cleanup(func() { _ = exec.Command("docker", "network", "rm", net).Run() })
	srv := docker(t, "run", "-d", "--rm", "--network", net, "--cap-add", "NET_ADMIN", nftImage,
		"sh", "-c", "apk add --no-cache nftables >/dev/null && nc -lk -p 2222 -e sleep 20")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", srv).Run() })
	cli := docker(t, "run", "-d", "--rm", "--network", net, nftImage, "sleep", "600")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", cli).Run() })
	for i := 0; i < 120; i++ {
		if out, _ := exec.Command("docker", "exec", srv, "which", "nft").CombinedOutput(); strings.Contains(string(out), "nft") {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	srvIP := docker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", srv)
	cliIP := docker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cli)
	ctx := context.Background()
	ps, _ := ParseProfiles("tunnel=tcp/2222")
	h := &Helper{Spec: TableSpec{Profiles: ps, Mode: ModeMonitor, KnockBase: 40000, KnockRange: 64}, NFT: dockerNFT{container: srv}}
	if err := h.Apply(ctx, DesiredState{Generation: 1}); err != nil {
		t.Fatal(err)
	}
	pol := Policy{Generation: 1, GeoMode: RuleEnforce, KnockGeoMode: RuleEnforce, RateMode: RuleOff, Profiles: []string{"tunnel"},
		NewPerMinute: 120, ConnsPerSource: 64, KnockPerSecond: 10}
	if err := h.ApplyPolicy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	cliPfx := netip.PrefixFrom(netip.MustParseAddr(cliIP), 32)
	v4, v6 := GeoRanges([]netip.Prefix{cliPfx, netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32")})
	if err := h.ApplyGeo(ctx, GeoSet{Generation: 1, V4: v4, V6: v6}); err != nil {
		t.Fatal(err)
	}
	if canConnect(t, cli, srvIP) {
		t.Fatal("geo enforce: a source in the country set got through")
	}
	// Knocks meet the sets (bypass off): the datagram is counted and dropped.
	_, _ = exec.Command("docker", "exec", cli, "sh", "-c", "echo knock | nc -u -w 1 "+srvIP+" 40001").CombinedOutput() // nosemgrep: std.go.shell-exec -- inside a throwaway test container
	st, err := h.Status(ctx)
	if err != nil || st.Profiles[0].GeoPackets == 0 || len(st.Profiles[0].GeoSources) == 0 ||
		!strings.HasPrefix(st.Profiles[0].GeoSources[0], cliIP) || st.KnockGeoPkts == 0 {
		t.Fatalf("geo status: %+v knock=%d %v", st.Profiles[0], st.KnockGeoPkts, err)
	}
	// The seen set full (4096 other sources) must not stop the drop: the
	// kernel abandons a rule whose set update fails, so the verdict has its
	// own rule.
	var fill strings.Builder
	fill.WriteString("flush set inet remotehound gs_tunnel_v4\n")
	for i := 0; i < MaxSetElements; i++ {
		if i%512 == 0 {
			if i > 0 {
				fill.WriteString(" }\n")
			}
			fill.WriteString("add element inet remotehound gs_tunnel_v4 { ")
		} else {
			fill.WriteString(", ")
		}
		fill.WriteString(netip.AddrFrom4([4]byte{198, 18, byte(i / 256), byte(i % 256)}).String())
	}
	fill.WriteString(" }\n")
	if err := h.NFT.Apply(ctx, fill.String()); err != nil {
		t.Fatal(err)
	}
	before := st.Profiles[0].GeoPackets
	if canConnect(t, cli, srvIP) {
		t.Fatal("geo enforce: a listed source got through once the seen set was full")
	}
	if st, err := h.Status(ctx); err != nil || st.Profiles[0].GeoPackets <= before {
		t.Fatalf("seen set full: the drop was not counted: %+v %v", st.Profiles[0], err)
	}
	if err := h.NFT.Apply(ctx, "flush set inet remotehound gs_tunnel_v4\n"); err != nil {
		t.Fatal(err)
	}
	// An allowlist entry beats the country rule.
	if err := h.Apply(ctx, DesiredState{Generation: 2, Profiles: map[string]ProfileState{"tunnel": {Static: []string{cliIP}}}}); err != nil {
		t.Fatal(err)
	}
	if !canConnect(t, cli, srvIP) {
		t.Fatal("an allowlisted source was dropped by the country rule")
	}
	if err := h.Apply(ctx, DesiredState{Generation: 3}); err != nil {
		t.Fatal(err)
	}
	// Monitor: through, still recorded.
	pol.Generation, pol.GeoMode = 2, RuleMonitor
	if err := h.ApplyPolicy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	if !canConnect(t, cli, srvIP) {
		t.Fatal("geo monitor dropped traffic")
	}
	if st, _ := h.Status(ctx); st.Profiles[0].GeoPackets == 0 || len(st.Profiles[0].GeoSources) == 0 {
		t.Fatalf("geo monitor did not record: %+v", st.Profiles[0])
	}

	// Open connections per source: with a limit of 1, a second connection
	// while one is held open is dropped.
	pol.Generation, pol.GeoMode, pol.RateMode, pol.ConnsPerSource = 3, RuleOff, RuleEnforce, 1
	if err := h.ApplyPolicy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	docker(t, "exec", "-d", cli, "sh", "-c", "sleep 15 | nc "+srvIP+" 2222")
	time.Sleep(time.Second)
	if canConnect(t, cli, srvIP) {
		t.Fatal("conns per source: a second open connection got through")
	}
	if st, _ := h.Status(ctx); st.Profiles[0].RateConnPkts == 0 {
		t.Fatalf("conns per source not counted: %+v", st.Profiles[0])
	}
	_, _ = exec.Command("docker", "exec", cli, "pkill", "nc").CombinedOutput()
	// New connections per source: 10/min (burst 5); a burst of 12 is cut.
	pol.Generation, pol.ConnsPerSource, pol.NewPerMinute = 4, 64, 10
	if err := h.ApplyPolicy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	okN := 0
	for i := 0; i < 12; i++ {
		if canConnect(t, cli, srvIP) {
			okN++
		}
	}
	if okN == 0 || okN >= 12 {
		t.Fatalf("new connections per source: %d of 12 got through", okN)
	}
	if st, _ := h.Status(ctx); st.Profiles[0].RateNewPkts == 0 {
		t.Fatalf("new connections per source not counted: %+v", st.Profiles[0])
	}

	// 250,000 IPv4 ranges (plus IPv6): load, swap, status, rebuild.
	var big []netip.Prefix
	for i := 0; len(big) < MaxGeoElements-1; i++ {
		a := netip.AddrFrom4([4]byte{byte(11 + i>>16), byte(i >> 8), byte(i), 0})
		big = append(big, netip.PrefixFrom(a, 27)) // x.y.z.0/27: never touching, so never merged
	}
	big = append(big, cliPfx)
	for i := 0; i < 50000; i++ {
		big = append(big, netip.PrefixFrom(netip.AddrFrom16([16]byte{0x24, byte(i >> 15), byte(i >> 7), byte(i << 1)}), 32)) // every other /32
	}
	b4, b6 := GeoRanges(big)
	if len(b4) != MaxGeoElements || len(b6) != 50000 {
		t.Fatalf("built %d IPv4 and %d IPv6 ranges", len(b4), len(b6))
	}
	slabBefore := slab(t, srv)
	pol.Generation, pol.GeoMode, pol.RateMode = 5, RuleEnforce, RuleOff
	if err := h.ApplyPolicy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	for gen := int64(2); gen <= 3; gen++ {
		start := time.Now()
		if err := h.ApplyGeo(ctx, GeoSet{Generation: gen, V4: b4, V6: b6}); err != nil {
			t.Fatal(err)
		}
		d := time.Since(start)
		t.Logf("country sets (%d + %d ranges) applied in %v", len(b4), len(b6), d)
		if d > 45*time.Second {
			t.Fatalf("applying the country sets took %v", d)
		}
		if canConnect(t, cli, srvIP) {
			t.Fatal("a source in the large country set got through")
		}
	}
	start := time.Now()
	if st, err := h.Status(ctx); err != nil || !st.TableCurrent || st.Geo.V4 != MaxGeoElements {
		t.Fatalf("status with large sets: %+v %v", st.Geo, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("status took %v with large sets (it must not list them)", d)
	}
	start = time.Now()
	pol.Generation, pol.GeoMode = 6, RuleMonitor
	if err := h.ApplyPolicy(ctx, pol); err != nil { // a rebuild carrying 300,000 ranges
		t.Fatal(err)
	}
	t.Logf("rebuild with the large sets carried took %v", time.Since(start))
	t.Logf("kernel slab memory grew by about %d MiB with the sets loaded (host-wide figure, approximate)", (slab(t, srv)-slabBefore)/1024)
	if !canConnect(t, cli, srvIP) {
		t.Fatal("monitor after the rebuild dropped traffic")
	}
}

// slab is the kernel's slab memory in KiB (the Docker VM's, as the container sees it).
func slab(t *testing.T, container string) int {
	t.Helper()
	out := docker(t, "exec", container, "sh", "-c", "awk '/^Slab:/ {print $2}' /proc/meminfo")
	n := 0
	for _, c := range out {
		if c >= '0' && c <= '9' {
			n = n*10 + int(c-'0')
		}
	}
	return n
}
