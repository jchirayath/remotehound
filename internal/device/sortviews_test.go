package device

// @feature:devices

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

// Devices that tie on the sort key (same name, never seen) still page in one
// fixed order: walking every page by token yields each device exactly once,
// whatever order the map handed them over in.
func TestSortViewsPagesTiesOnce(t *testing.T) {
	for _, order := range []string{"name", "name desc", "last_seen_at", "last_seen_at desc", "health desc"} {
		var all []View
		for i := 0; i < 30; i++ {
			all = append(all, View{ID: fmt.Sprintf("dev_%06d", i), Name: "laptop"})
		}
		seen := map[string]int{}
		token := ""
		for page := 0; page < 20; page++ {
			cp := append([]View(nil), all...)
			rand.Shuffle(len(cp), func(i, j int) { cp[i], cp[j] = cp[j], cp[i] }) // a new map order each request
			sortViews(cp, order)
			got, next, _ := store.PageOf(cp, func(v View) string { return v.ID }, 7, token)
			for _, v := range got {
				seen[v.ID]++
			}
			if next == "" {
				break
			}
			token = next
		}
		if len(seen) != len(all) {
			t.Fatalf("%s: paged %d of %d devices", order, len(seen), len(all))
		}
		for id, n := range seen {
			if n != 1 {
				t.Fatalf("%s: %s on %d pages", order, id, n)
			}
		}
	}
}

// status=pending (never seen) is filtered before paging: each page is full
// and the total counts only pending devices.
func TestListPendingFiltersBeforePaging(t *testing.T) {
	fs, err := store.Open(t.TempDir(), func(s *model.State) { s.Settings = model.DefaultSettings("https://rh", "rh", 2222) })
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := fs.Update(func(st *model.State) error {
		for i := 0; i < 9; i++ {
			d := &model.Device{Meta: model.Meta{ID: fmt.Sprintf("dev_%06d", i), CreatedAt: now}, Name: fmt.Sprintf("d%d", i), GroupID: "grp_a"}
			if i < 6 { // the first six by name were seen: the pending ones sort last
				d.LastSeenAt = now
			}
			st.Devices[d.ID] = d
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: fs}
	admin := &authz.Actor{UserID: "usr_admin", Role: model.RoleAdmin}
	page, next, total, _ := s.List(admin, Filter{Pending: true, OrderBy: "name", PageSize: 2})
	if len(page) != 2 || total != 3 || next == "" {
		t.Fatalf("first page: %d devices, total %d, next %q; want 2, 3, a token", len(page), total, next)
	}
	rest, next, _, _ := s.List(admin, Filter{Pending: true, OrderBy: "name", PageSize: 2, PageToken: next})
	if len(rest) != 1 || next != "" || rest[0].LastSeenAt != nil {
		t.Fatalf("second page: %+v, next %q", rest, next)
	}
}
