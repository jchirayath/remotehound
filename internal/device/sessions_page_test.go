// @feature:sessions
package device

import (
	"fmt"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

// Sessions page newest first; the token is the last ID of the previous
// page, an unknown one is BAD_PAGE_TOKEN, and the total counts
// every visible session.
func TestListSessionsPages(t *testing.T) {
	t0 := time.Now().UTC().Add(-time.Hour)
	fs, err := store.Open(t.TempDir(), func(st *model.State) {
		st.Devices["dev_1"] = &model.Device{Meta: model.Meta{ID: "dev_1"}, Name: "laptop"}
		for i := range 5 {
			id := fmt.Sprintf("ses_%d", i)
			st.Sessions[id] = &model.Session{Meta: model.Meta{ID: id}, DeviceID: "dev_1", UserID: "usr_a", StartedAt: t0.Add(time.Duration(i) * time.Minute)}
		}
		st.Sessions["ses_other"] = &model.Session{Meta: model.Meta{ID: "ses_other"}, DeviceID: "dev_1", UserID: "usr_b", StartedAt: t0}
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: fs}
	a := &authz.Actor{UserID: "usr_a", Role: model.RoleOperator}
	ids := func(v []SessionView) (out []string) {
		for _, x := range v {
			out = append(out, x.ID)
		}
		return out
	}
	p, next, total, _ := s.ListSessions(a, SessionFilter{PageSize: 2})
	if fmt.Sprint(ids(p)) != "[ses_4 ses_3]" || next != "ses_3" || total != 5 || p[0].DeviceName != "laptop" || !p[0].Mine {
		t.Fatalf("page 1: %v %q %d %+v", ids(p), next, total, p)
	}
	p, next, _, _ = s.ListSessions(a, SessionFilter{PageSize: 2, PageToken: next})
	if fmt.Sprint(ids(p)) != "[ses_2 ses_1]" || next != "ses_1" {
		t.Fatalf("page 2: %v %q", ids(p), next)
	}
	p, next, _, _ = s.ListSessions(a, SessionFilter{PageSize: 2, PageToken: next})
	if fmt.Sprint(ids(p)) != "[ses_0]" || next != "" {
		t.Fatalf("page 3: %v %q", ids(p), next)
	}
	// An unknown cursor is BAD_PAGE_TOKEN: the client reloads from page 1.
	if p, _, _, err := s.ListSessions(a, SessionFilter{PageSize: 2, PageToken: "ses_unknown"}); apierr.As(err).Code != apierr.CodeBadPageToken || p != nil {
		t.Fatalf("unknown cursor: %v %v", ids(p), err)
	}
	p, next, total, _ = s.ListSessions(&authz.Actor{UserID: "usr_c", Role: model.RoleViewer}, SessionFilter{})
	if p == nil || len(p) != 0 || next != "" || total != 0 {
		t.Fatalf("none visible: %#v %q %d", p, next, total)
	}
}
