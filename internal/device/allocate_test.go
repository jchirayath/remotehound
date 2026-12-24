// @feature:devices
package device

import (
	"testing"

	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

// countingStore counts the writes made through it.
type countingStore struct {
	store.Store
	updates int
}

func (c *countingStore) Update(fn func(s *model.State) error) error {
	c.updates++
	return c.Store.Update(fn)
}

// A reconnect asks for the same port again: it is returned without
// rewriting the state file. A port to avoid still allocates a new one.
func TestAllocatePortReusesWithoutWriting(t *testing.T) {
	fs, err := store.Open(t.TempDir(), func(st *model.State) {
		st.Devices["dev_1"] = &model.Device{Meta: model.Meta{ID: "dev_1"}, Services: []model.Service{{Kind: model.ServiceVNC, RemotePort: 10000}}}
	})
	if err != nil {
		t.Fatal(err)
	}
	cs := &countingStore{Store: fs}
	s := &Service{Store: cs, PortMin: 21000, PortMax: 21010}

	p, err := s.AllocatePort("dev_1", model.ServiceVNC, nil)
	if err != nil || p != 21000 || cs.updates != 1 {
		t.Fatalf("first: port %d err %v updates %d", p, err, cs.updates)
	}
	p, err = s.AllocatePort("dev_1", model.ServiceVNC, nil)
	if err != nil || p != 21000 || cs.updates != 1 {
		t.Fatalf("again: port %d err %v updates %d (want no write)", p, err, cs.updates)
	}
	p, err = s.AllocatePort("dev_1", model.ServiceVNC, []int{21000})
	if err != nil || p != 21001 || cs.updates != 2 {
		t.Fatalf("avoid: port %d err %v updates %d", p, err, cs.updates)
	}
	if _, err := s.AllocatePort("dev_gone", model.ServiceVNC, nil); err == nil {
		t.Fatal("a missing device allocated a port")
	}
}
