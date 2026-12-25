// @feature:devices
package device

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

// A store write that did not land is audited as a failure, never a success.
func TestStoreWriteFailureIsAuditedAsFailure(t *testing.T) {
	dir := t.TempDir()
	fs, err := store.Open(dir, func(s *model.State) { s.Settings = model.DefaultSettings("https://rh", "rh", 2222) })
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := fs.Update(func(st *model.State) error {
		st.Devices["dev_1"] = &model.Device{Meta: model.Meta{ID: "dev_1"}, Name: "home", GroupID: "grp_a", Status: model.DeviceActive,
			LoginAccount: "ada"}
		st.PublicLinks["pub_a"] = &model.PublicLink{ID: "pub_a", DeviceID: "dev_1", ServiceID: "svc_1", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: computeThenFail{fs}, Audit: log}

	if ended := s.EndAllPublicLinks(context.Background(), "public_links_off"); len(ended) != 0 {
		t.Fatalf("reported %d links ended although none were saved", len(ended))
	}
	if err := s.DisableLogin("dev_1"); err == nil {
		t.Fatal("DisableLogin hid the store error")
	}
	for _, ev := range []string{"service.public_end", "device.login_disable"} {
		evs, _ := log.List(audit.Query{Event: ev})
		if len(evs) != 1 || evs[0].Outcome != audit.Failure || evs[0].Attrs["error"] == nil {
			t.Fatalf("%s: %+v", ev, evs)
		}
	}
}

// The sweep retries every tick while the store cannot be written: each
// expired link is audited as a failure once, still handed back so its live
// connections close, and audited as a success when the end finally lands.
func TestExpiredLinkFailureAuditedOnce(t *testing.T) {
	dir := t.TempDir()
	fs, err := store.Open(dir, func(s *model.State) { s.Settings = model.DefaultSettings("https://rh", "rh", 2222) })
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := fs.Update(func(st *model.State) error {
		st.Devices["dev_1"] = &model.Device{Meta: model.Meta{ID: "dev_1"}, Name: "home", GroupID: "grp_a", Status: model.DeviceActive}
		st.PublicLinks["pub_a"] = &model.PublicLink{ID: "pub_a", DeviceID: "dev_1", ServiceID: "svc_1", CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	failing := &Service{Store: computeThenFail{fs}, Audit: log}
	for tick := 0; tick < 3; tick++ {
		if ended := failing.ExpirePublicLinks(context.Background(), now); len(ended) != 1 {
			t.Fatalf("tick %d: %d links handed back, want 1", tick, len(ended))
		}
	}
	evs, _ := log.List(audit.Query{Event: "service.public_end"})
	if len(evs) != 1 || evs[0].Outcome != audit.Failure {
		t.Fatalf("after failing ticks: %+v", evs)
	}
	failing.Store = fs // the disk has room again
	if ended := failing.ExpirePublicLinks(context.Background(), now); len(ended) != 1 {
		t.Fatalf("recovered: %d links ended", len(ended))
	}
	evs, _ = log.List(audit.Query{Event: "service.public_end"})
	if len(evs) != 2 {
		t.Fatalf("after recovery: %+v", evs)
	}
	succ := 0
	for _, e := range evs {
		if e.Outcome == audit.Success {
			succ++
		}
	}
	if succ != 1 {
		t.Fatalf("want one success after recovery: %+v", evs)
	}
}

// computeThenFail runs fn on a throwaway copy (so callers see what it would
// have changed), then reports the write failed, like a full disk.
type computeThenFail struct{ store.Store }

func (c computeThenFail) Update(fn func(*model.State) error) error {
	var cp *model.State
	c.Store.View(func(st *model.State) {
		cp = model.NewState()
		cp.Devices, cp.PublicLinks = map[string]*model.Device{}, map[string]*model.PublicLink{}
		for k, v := range st.Devices {
			d := *v
			cp.Devices[k] = &d
		}
		for k, v := range st.PublicLinks {
			l := *v
			cp.PublicLinks[k] = &l
		}
		cp.Settings = st.Settings
	})
	if err := fn(cp); err != nil {
		return err
	}
	return errors.New("persist state: disk full")
}
