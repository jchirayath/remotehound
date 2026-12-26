package integration

// An unknown or expired page_token is a 400 BAD_PAGE_TOKEN on every list,
// never a silent restart at the first page (the UI would append the first
// page's rows again); the UI reloads from page 1 when it sees the code.
//
// @kind:integration
// @feature:devices @feature:users @feature:audit @feature:sessions @feature:tasks

import "testing"

func TestUnknownPageTokenIsBadRequest(t *testing.T) {
	h := start(t)
	dev := newDevice(t, h, "ada-laptop")
	newDevice(t, h, "lab-box")

	// A real token pages on.
	var first struct {
		Data []struct{ ID string }
		Meta struct {
			Next string `json:"next_page_token"`
		}
	}
	h.do("GET", "/api/v1/devices?page_size=1&order_by=name", nil, 200, &first)
	if len(first.Data) != 1 || first.Meta.Next == "" {
		t.Fatalf("first page: %+v", first)
	}
	h.do("GET", "/api/v1/devices?page_size=1&order_by=name&page_token="+first.Meta.Next, nil, 200, nil)

	for _, path := range []string{
		"/api/v1/devices?page_token=dev_gone",
		"/api/v1/users?page_token=usr_gone",
		"/api/v1/enrollments?page_token=enr_gone",
		"/api/v1/sessions?page_token=ses_gone",
		"/api/v1/audit?page_token=aud_gone",
		"/api/v1/tasks/runs?page_token=run_gone",
		"/api/v1/devices/" + dev + "/connections?page_token=con_gone",
		"/api/v1/connections/timeline?page_token=dev_gone",
	} {
		if st, b := h.call("GET", path, nil); st != 400 || code(b) != "BAD_PAGE_TOKEN" {
			t.Errorf("%s: %d %v", path, st, b)
		}
	}
	// A token that was valid, once its item is gone (deleted, or filtered
	// out by the next request), is refused the same way.
	if st, b := h.call("GET", "/api/v1/devices?page_size=1&order_by=name&status=disabled&page_token="+first.Meta.Next, nil); st != 400 || code(b) != "BAD_PAGE_TOKEN" {
		t.Errorf("token filtered out: %d %v", st, b)
	}
}
