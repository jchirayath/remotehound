package integration

// @kind:integration
// @feature:users

import (
	"testing"

	"github.com/jchirayath/remotehound/internal/model"
)

// A sign-in never creates a second user with an e-mail another user has: with
// role mapping on, a stranger whose IdP sends the admin's e-mail (any
// preferred_username will do) used to get a look-alike account.
func TestSignInNeverDuplicatesAnEmail(t *testing.T) {
	a, srv := proxyApp(t, nil)
	if c := proxyGet(t, srv, "/api/v1/me", "X-Forwarded-Email", "boss@example.com"); c != 200 {
		t.Fatalf("bootstrap sign-in: %d", c)
	}
	a.API.Auth.ProxySubject = "X-Auth-Request-Sub"
	if c := proxyGet(t, srv, "/api/v1/me", "X-Forwarded-Email", "boss@example.com", "X-Auth-Request-Sub", "sub-boss"); c != 200 {
		t.Fatalf("boss with a subject: %d", c)
	}
	a.Store.Update(func(st *model.State) error { //nolint:errcheck
		st.Settings.RolesMap = map[string]string{"staff": "viewer"}
		return nil
	})
	if c := proxyGet(t, srv, "/api/v1/me", "X-Forwarded-Email", "Boss@Example.com", "X-Auth-Request-Sub", "sub-imp", "X-Forwarded-Groups", "staff"); c == 200 {
		t.Fatal("a look-alike of the admin was created by role mapping")
	}
	if c := proxyGet(t, srv, "/api/v1/me", "X-Forwarded-Email", "new@example.com", "X-Auth-Request-Sub", "sub-new", "X-Forwarded-Groups", "staff"); c != 200 {
		t.Fatalf("a new e-mail with a mapped group was refused: %d", c)
	}
	n := 0
	a.Store.View(func(st *model.State) {
		for _, u := range st.Users {
			if u.Email == "boss@example.com" {
				n++
			}
		}
	})
	if n != 1 {
		t.Fatalf("%d users have the admin's e-mail", n)
	}
}

// An admin cannot give a user another user's e-mail (adding one was already
// refused), and duplicates left from before are flagged in the list.
func TestEditingAUserCannotDuplicateAnEmail(t *testing.T) {
	h := start(t)
	var u1, u2 struct{ Data struct{ ID, ETag string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "one@example.com", "role": "viewer"}, 201, &u1)
	h.do("POST", "/api/v1/users", map[string]any{"email": "two@example.com", "role": "viewer"}, 201, &u2)
	h.do("POST", "/api/v1/users", map[string]any{"email": "ONE@example.com", "role": "viewer"}, 409, nil)
	h.do("PATCH", "/api/v1/users/"+u2.Data.ID, map[string]any{"email": "One@Example.com"}, 409, nil, "If-Match", u2.Data.ETag)
	h.do("PATCH", "/api/v1/users/"+u2.Data.ID, map[string]any{"email": "three@example.com"}, 200, nil, "If-Match", u2.Data.ETag)

	if err := h.app.Store.Update(func(st *model.State) error {
		st.Users["usr_olddup01"] = &model.User{Meta: model.Meta{ID: "usr_olddup01"}, Email: "one@example.com", Role: model.RoleViewer, GroupIDs: []string{}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Data []struct {
			Email       string `json:"email"`
			EmailShared bool   `json:"email_shared"`
		}
	}
	h.do("GET", "/api/v1/users", nil, 200, &list)
	shared := map[string]int{}
	for _, u := range list.Data {
		if u.EmailShared {
			shared[u.Email]++
		}
	}
	if shared["one@example.com"] != 2 || len(shared) != 1 {
		t.Fatalf("flagged duplicates: %v", shared)
	}
}
