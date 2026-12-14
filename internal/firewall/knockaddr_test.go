// @kind:unit
// @feature:firewall @feature:notifications
package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

func TestKnownAddr(t *testing.T) {
	st := &model.State{
		KnockCreds: map[string]*model.KnockCredential{
			"kn_a": {LastAddr: "198.51.100.5"}, // from before KnownAddrs existed
			"kn_b": {KnownAddrs: []string{"198.51.100.6", "2001:db8:1:2::5"}},
		},
		Devices: map[string]*model.Device{
			"dev_a": {LastIP: "198.51.100.7"},
			"dev_b": {SeenAddrs: []model.SeenAddr{{Addr: "198.51.100.8"}}},
		},
	}
	for addr, want := range map[string]bool{
		"198.51.100.5": true, "198.51.100.6": true, "198.51.100.7": true, "198.51.100.8": true,
		"::ffff:198.51.100.5": true, "2001:db8:1:2::99": true, // the same /64
		"2001:db8:1:3::5": false, "198.51.100.9": false,
	} {
		if got := knownAddr(st, addr); got != want {
			t.Errorf("%s known: %v, want %v", addr, got, want)
		}
	}
	if knownAddr(&model.State{Devices: map[string]*model.Device{"d": {}}, KnockCreds: map[string]*model.KnockCredential{"k": {}}}, "198.51.100.5") {
		t.Error("known with no history")
	}
}

// Knocks are remembered in the state, so a restart does not make them new; the
// list is bounded and keeps the latest.
func TestKnockAddressesAreRemembered(t *testing.T) {
	dir := t.TempDir()
	open := func() *Service {
		fs, err := store.Open(dir, func(s *model.State) { s.Settings = model.DefaultSettings("https://rh", "rh", 2222) })
		if err != nil {
			t.Fatal(err)
		}
		return &Service{Store: fs}
	}
	s := open()
	if err := s.Store.Update(func(st *model.State) error {
		st.KnockCreds["kn_a"] = &model.KnockCredential{LastAddr: "198.51.100.200", Profiles: []string{"tunnel"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= model.MaxSeenAddrs; i++ {
		if !s.open(context.Background(), KnockResult{CredID: "kn_a", Src: netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i))}, time.Now(), "") {
			t.Fatal("the knock opened nothing")
		}
	}
	s.open(context.Background(), KnockResult{CredID: "kn_a", Src: netip.MustParseAddr("198.51.100.1")}, time.Now(), "")
	open().Store.View(func(st *model.State) {
		got := st.KnockCreds["kn_a"].KnownAddrs
		if len(got) != model.MaxSeenAddrs || got[len(got)-1] != "198.51.100.1" || got[0] != "198.51.100.2" || slices.Contains(got, "198.51.100.200") {
			t.Errorf("remembered: %v", got)
		}
		if !knownAddr(st, "198.51.100.1") {
			t.Error("forgotten after a restart")
		}
	})
}
