package integration

// @kind:integration
// @feature:overview @feature:setup

import "testing"

// The getting-started checklist's "invite your team" step needs the number of
// users: admins get users_total, an operator (who may not list users) does not.
func TestOverviewCountsUsersOnlyForAdmins(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	var op struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{grp}}, 201, &op)

	var admin struct{ Data map[string]any }
	h.do("GET", "/api/v1/overview", nil, 200, &admin)
	if n, ok := admin.Data["users_total"].(float64); !ok || n < 2 {
		t.Fatalf("admin users_total = %v", admin.Data["users_total"])
	}
	var opView struct{ Data map[string]any }
	h.as(op.Data.ID).do("GET", "/api/v1/overview", nil, 200, &opView)
	if _, leaked := opView.Data["users_total"]; leaked {
		t.Fatal("an operator was told how many users there are")
	}
}
