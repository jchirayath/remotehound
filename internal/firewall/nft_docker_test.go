//go:build nftdocker

package firewall

// The real helper against a real nft and a real kernel, in a throwaway
// container with its own network namespace (nothing on the host changes).
// Built only with `-tags nftdocker` (ci.yml job "nft"); needs Docker.
//
// It checks that every generated script is accepted by nft, that a restart
// keeps a matching table, and — with packets — that enforce mode drops a
// protected port for an unlisted address, lets an allowlisted or knocked
// address through, that a banned source is dropped even when allowlisted
// while a break-glass address passes despite a ban, and that monitor mode
// only records the source.
//
// @feature:firewall

import (
	"bytes"
	"context"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const nftImage = "alpine:3.20"

// dockerNFT runs nft inside a container.
type dockerNFT struct{ container string }

func (d dockerNFT) Apply(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, "docker", "exec", "-i", d.container, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return &RemoteError{Code: "nft", Detail: err.Error() + ": " + stderr.String() + "\n--- script ---\n" + script}
	}
	return nil
}

func (d dockerNFT) List(ctx context.Context, kind, name string) ([]byte, bool, error) {
	out, err := exec.CommandContext(ctx, "docker", "exec", d.container, "nft", "-j", "list", kind, "inet", "remotehound", name).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "No such file") || strings.Contains(string(out), "does not exist") {
			return nil, false, nil
		}
		return nil, false, &RemoteError{Code: "nft", Detail: string(out)}
	}
	return out, true, nil
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr // pull progress and errors; stdout is the answer
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker %v: %v\n%s", args, err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

// canConnect reports whether the client container reaches server:2222.
func canConnect(t *testing.T, client, serverIP string) bool {
	t.Helper()
	out, _ := exec.Command("docker", "exec", client, "sh", "-c", "nc -z -w 2 "+serverIP+" 2222 && echo OPEN || echo SHUT").CombinedOutput() // nosemgrep: std.go.shell-exec -- probe inside a throwaway test container
	return strings.Contains(string(out), "OPEN")
}

func TestRealNFT(t *testing.T) {
	net := "rh-nft-test-" + time.Now().Format("150405")
	docker(t, "network", "create", net)
	t.Cleanup(func() { _ = exec.Command("docker", "network", "rm", net).Run() })
	srv := docker(t, "run", "-d", "--rm", "--network", net, "--cap-add", "NET_ADMIN", nftImage,
		"sh", "-c", "apk add --no-cache nftables >/dev/null && (while true; do nc -l -p 2222 -e true; done)")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", srv).Run() })
	cli := docker(t, "run", "-d", "--rm", "--network", net, nftImage, "sleep", "300")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", cli).Run() })
	for i := 0; i < 120; i++ { // wait for apk
		if out, _ := exec.Command("docker", "exec", srv, "which", "nft").CombinedOutput(); strings.Contains(string(out), "nft") {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	srvIP := docker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", srv)
	cliIP := docker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cli)
	// nft appears when apk finishes; the listener loop starts just after it.
	reached := false
	for i := 0; i < 20 && !reached; i++ {
		if reached = canConnect(t, cli, srvIP); !reached {
			time.Sleep(250 * time.Millisecond)
		}
	}
	if !reached {
		t.Fatal("baseline: client cannot reach the listener before any table exists")
	}

	ps, _ := ParseProfiles("tunnel=tcp/2222;admin-ssh=tcp/22,udp/60001")
	aa, _ := ParseCIDRList("198.51.100.10, 2001:db8:1::/48")
	nft := dockerNFT{container: srv}
	ctx := context.Background()

	// Enforce: an unlisted client is dropped.
	h := &Helper{Spec: TableSpec{Profiles: ps, AlwaysAllow: aa, Mode: ModeEnforce}, NFT: nft}
	if err := h.Apply(ctx, DesiredState{Generation: 1}); err != nil {
		t.Fatal(err)
	}
	if canConnect(t, cli, srvIP) {
		t.Fatal("enforce: unlisted client got through")
	}
	st, err := h.Status(ctx)
	if err != nil || !st.TableCurrent || st.Profiles[0].Blocked == 0 || len(st.Profiles[0].BlockedFor) == 0 ||
		!strings.HasPrefix(st.Profiles[0].BlockedFor[0], cliIP) {
		t.Fatalf("enforce status: %+v %v", st, err)
	}

	// Allowlisted (as part of a range): through. Overlapping entries are merged.
	if err := h.Apply(ctx, DesiredState{Generation: 2, Profiles: map[string]ProfileState{
		"tunnel": {Static: []string{cliIP, cliIP + "/30", "2001:db8::/48"}}}}); err != nil {
		t.Fatal(err)
	}
	if !canConnect(t, cli, srvIP) {
		t.Fatal("enforce: allowlisted client dropped")
	}

	// Removed again, then knocked (temporary, with a timeout): through.
	if err := h.Apply(ctx, DesiredState{Generation: 3}); err != nil {
		t.Fatal(err)
	}
	if canConnect(t, cli, srvIP) {
		t.Fatal("enforce: client still allowed after removal")
	}
	if err := h.Apply(ctx, DesiredState{Generation: 4, Profiles: map[string]ProfileState{
		"tunnel": {Temp: []TempEntry{{Addr: cliIP, ExpiresAt: time.Now().Add(time.Hour)}}}}}); err != nil {
		t.Fatal(err)
	}
	if !canConnect(t, cli, srvIP) {
		t.Fatal("enforce: knocked client dropped")
	}

	// Banned: dropped even while allowlisted AND knocked (bans come first).
	if err := h.Apply(ctx, DesiredState{Generation: 41, Profiles: map[string]ProfileState{
		"tunnel": {Static: []string{cliIP}, Temp: []TempEntry{{Addr: cliIP, ExpiresAt: time.Now().Add(time.Hour)}},
			Bans: []TempEntry{{Addr: cliIP, ExpiresAt: time.Now().Add(time.Hour)}}}}}); err != nil {
		t.Fatal(err)
	}
	if canConnect(t, cli, srvIP) {
		t.Fatal("enforce: a banned client got through because it is allowlisted")
	}
	if st, _ := h.Status(ctx); len(st.Profiles[0].Banned) != 1 || st.Profiles[0].BannedPkts == 0 {
		t.Fatalf("ban status: %+v", st.Profiles[0])
	}
	// Ban lifted: the allowlist applies again.
	if err := h.Apply(ctx, DesiredState{Generation: 42, Profiles: map[string]ProfileState{"tunnel": {Static: []string{cliIP}}}}); err != nil {
		t.Fatal(err)
	}
	if !canConnect(t, cli, srvIP) {
		t.Fatal("enforce: client still dropped after the ban was lifted")
	}
	// Break-glass beats a ban. The helper leaves bans of always-allowed
	// addresses out of the table, so put one in the kernel set by hand to
	// prove the rule order too: the client is on the always-allow list.
	bg := &Helper{Spec: TableSpec{Profiles: ps, AlwaysAllow: append(aa, netip.PrefixFrom(netip.MustParseAddr(cliIP), 32)), Mode: ModeEnforce}, NFT: nft}
	if err := bg.Apply(ctx, DesiredState{Generation: 43, Profiles: map[string]ProfileState{
		"tunnel": {Bans: []TempEntry{{Addr: cliIP, ExpiresAt: time.Now().Add(time.Hour)}}}}}); err != nil {
		t.Fatal(err)
	}
	if st, _ := bg.Status(ctx); len(st.Profiles[0].Banned) != 0 {
		t.Fatalf("a break-glass address was put in the ban set: %+v", st.Profiles[0])
	}
	if out, err := exec.Command("docker", "exec", srv, "nft", "add", "element", "inet", "remotehound", "bn_tunnel_v4", "{ "+cliIP+" timeout 1h }").CombinedOutput(); err != nil {
		t.Fatalf("add ban by hand: %v %s", err, out)
	}
	if !canConnect(t, cli, srvIP) {
		t.Fatal("a ban locked out a break-glass address")
	}
	// Back to the original spec (rebuild) for the rest of the test.
	if err := h.Apply(ctx, DesiredState{Generation: 44, Profiles: map[string]ProfileState{
		"tunnel": {Temp: []TempEntry{{Addr: cliIP, ExpiresAt: time.Now().Add(time.Hour)}}}}}); err != nil {
		t.Fatal(err)
	}
	// The hand-made ban was carried into the rebuilt table: clear it.
	if err := h.Apply(ctx, DesiredState{Generation: 45, Profiles: map[string]ProfileState{
		"tunnel": {Temp: []TempEntry{{Addr: cliIP, ExpiresAt: time.Now().Add(time.Hour)}}}}}); err != nil {
		t.Fatal(err)
	}
	if !canConnect(t, cli, srvIP) {
		t.Fatal("enforce: knocked client dropped after the ban checks")
	}

	// A restarted helper with the same spec keeps the live table and its sets.
	h2 := &Helper{Spec: h.Spec, NFT: nft}
	if err := h2.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	if !canConnect(t, cli, srvIP) {
		t.Fatal("restart with the same spec dropped the knocked client")
	}

	// A restarted helper with a DIFFERENT spec (still enforcing; e.g. a new
	// break-glass address) rebuilds the table and must carry the knocked
	// address over in the same transaction: real nft's element JSON (with its
	// remaining timeout) round-trips into the new table.
	aa2, _ := ParseCIDRList("198.51.100.11")
	h3 := &Helper{Spec: TableSpec{Profiles: ps, AlwaysAllow: aa2, Mode: ModeEnforce}, NFT: nft}
	if err := h3.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	if !canConnect(t, cli, srvIP) {
		t.Fatal("rebuild with a new spec lost the knocked client")
	}
	st3, _ := h3.Status(ctx)
	if !st3.TableCurrent || len(st3.Profiles[0].Temporary) != 1 {
		t.Fatalf("after rebuild: %+v", st3.Profiles[0])
	}

	// Self-heal: a flushed table (comment kept, rules gone) is detected and rebuilt.
	if out, err := exec.Command("docker", "exec", srv, "nft", "flush", "table", "inet", "remotehound").CombinedOutput(); err != nil {
		t.Fatalf("flush: %v %s", err, out)
	}
	if st4, _ := h3.Status(ctx); st4.TableCurrent {
		t.Fatal("a flushed table still reads as current")
	}
	if err := h3.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	if st5, _ := h3.Status(ctx); !st5.TableCurrent {
		t.Fatal("flushed table not rebuilt")
	}

	// Monitor: a fresh table (mode changes the signature); nothing is dropped,
	// the source is recorded.
	m := &Helper{Spec: TableSpec{Profiles: ps, AlwaysAllow: aa, Mode: ModeMonitor}, NFT: nft}
	if err := m.Apply(ctx, DesiredState{Generation: 5}); err != nil {
		t.Fatal(err)
	}
	if !canConnect(t, cli, srvIP) {
		t.Fatal("monitor mode dropped traffic")
	}
	mst, _ := m.Status(ctx)
	if len(mst.Profiles[0].BlockedFor) == 0 || mst.Profiles[0].Blocked == 0 {
		t.Fatalf("monitor mode did not record the would-be-blocked source: %+v", mst.Profiles[0])
	}
}
