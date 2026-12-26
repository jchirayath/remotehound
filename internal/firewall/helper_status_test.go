package firewall_test

// @feature:firewall

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/firewall/firewalltest"
)

// gatedNFT is the fake nft with Apply held until released (when gated), as
// a long `nft -f` (a country-set push) holds the helper's apply lock.
type gatedNFT struct {
	*firewalltest.NFT
	gate    atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func newGated() *gatedNFT {
	return &gatedNFT{NFT: firewalltest.New(), entered: make(chan struct{}, 1), release: make(chan struct{})}
}

func (g *gatedNFT) Apply(ctx context.Context, script string) error {
	if g.gate.Load() {
		g.entered <- struct{}{}
		<-g.release
	}
	return g.NFT.Apply(ctx, script)
}

func tunnelStatic(st firewall.Status) []string {
	for _, p := range st.Profiles {
		if p.Name == "tunnel" {
			return p.Static
		}
	}
	return nil
}

// statusWithin runs Status and fails the test if it has not returned in d.
func statusWithin(t *testing.T, h *firewall.Helper, ctx context.Context, d time.Duration) (firewall.Status, error) {
	t.Helper()
	type res struct {
		st  firewall.Status
		err error
	}
	ch := make(chan res, 1)
	go func() { st, err := h.Status(ctx); ch <- res{st, err} }()
	select {
	case r := <-ch:
		return r.st, r.err
	case <-time.After(d):
		t.Fatalf("Status did not return within %s", d)
		return firewall.Status{}, nil
	}
}

func TestStatusDoesNotWaitBehindAnApply(t *testing.T) {
	g := newGated()
	h := &firewall.Helper{Spec: testSpec(firewall.ModeEnforce), NFT: g}
	ctx := context.Background()
	one := firewall.DesiredState{Generation: 1, Profiles: map[string]firewall.ProfileState{"tunnel": {Static: []string{"203.0.113.0/24"}}}}
	if err := h.Apply(ctx, one); err != nil {
		t.Fatal(err)
	}
	// Normal path: a fresh read, not flagged.
	st, err := h.Status(ctx)
	if err != nil || st.Applying || st.ReadAt.IsZero() || len(tunnelStatic(st)) != 1 || st.LastApply.Generation != 1 {
		t.Fatalf("fresh status: %+v, %v", st, err)
	}
	readAt := st.ReadAt

	// An apply that hangs in nft holds the lock.
	g.gate.Store(true)
	done := make(chan error, 1)
	two := firewall.DesiredState{Generation: 2, Profiles: map[string]firewall.ProfileState{"tunnel": {Static: []string{"203.0.113.0/24", "198.51.100.0/24"}}}}
	go func() { done <- h.Apply(ctx, two) }()
	<-g.entered

	st, err = statusWithin(t, h, ctx, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Applying || !st.ReadAt.Equal(readAt) || len(tunnelStatic(st)) != 1 || st.LastApply.Generation != 1 || st.Policy == nil || st.Geo == nil {
		t.Fatalf("during an apply: want the last read, flagged applying: %+v", st)
	}

	g.gate.Store(false)
	close(g.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// After the apply: fresh again, with the new sets.
	st, err = h.Status(ctx)
	if err != nil || st.Applying || len(tunnelStatic(st)) != 2 || st.LastApply.Generation != 2 || st.ReadAt.Before(readAt) {
		t.Fatalf("status after the apply: %+v, %v", st, err)
	}
}

func TestStatusDuringAnApplyAnswersTheLatestFinishedApply(t *testing.T) {
	g := newGated()
	h := &firewall.Helper{Spec: testSpec(firewall.ModeEnforce), NFT: g}
	ctx := context.Background()
	if err := h.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Status(ctx); err != nil { // the read the cached answer uses
		t.Fatal(err)
	}
	// An apply finishes after that read: the cached answer must carry it.
	if err := h.Apply(ctx, firewall.DesiredState{Generation: 5}); err != nil {
		t.Fatal(err)
	}
	g.gate.Store(true)
	done := make(chan error, 1)
	go func() { done <- h.Apply(ctx, firewall.DesiredState{Generation: 6}) }()
	<-g.entered
	st, err := statusWithin(t, h, ctx, 500*time.Millisecond)
	if err != nil || !st.Applying || st.LastApply.Generation != 5 {
		t.Fatalf("during an apply: %+v, %v", st, err)
	}
	g.gate.Store(false)
	close(g.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestStatusNeverReadWaitsForTheApply(t *testing.T) {
	g := newGated()
	h := &firewall.Helper{Spec: testSpec(firewall.ModeEnforce), NFT: g}
	g.gate.Store(true)
	done := make(chan error, 1)
	go func() { done <- h.Apply(context.Background(), firewall.DesiredState{Generation: 1}) }()
	<-g.entered

	// Nothing read yet: no made-up answer, an error once ctx runs out.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	st, err := statusWithin(t, h, ctx, 2*time.Second)
	if !errors.Is(err, context.DeadlineExceeded) || st.Applying || st.TablePresent {
		t.Fatalf("status with no earlier read during an apply: %+v, %v", st, err)
	}

	// Waiting longer gets the fresh answer once the apply is done.
	res := make(chan error, 1)
	go func() {
		st, err := h.Status(context.Background())
		if err == nil && (st.Applying || !st.TablePresent) {
			err = errors.New("not a fresh read after the apply")
		}
		res <- err
	}()
	time.Sleep(50 * time.Millisecond)
	g.gate.Store(false)
	close(g.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-res; err != nil {
		t.Fatal(err)
	}
}
