package integration

// @kind:integration
// @feature:audit

import (
	"errors"
	"net/http"
	"testing"

	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

// failUpdates reports every write as failed (a full disk); reads still work.
type failUpdates struct{ store.Store }

func (failUpdates) Update(func(*model.State) error) error {
	return errors.New("persist state: disk full")
}

// Sign out still signs the browser out when the store write fails, but the
// audit says it failed: other sessions of the user were not ended.
func TestLogoutStoreFailureIsAuditedHonestly(t *testing.T) {
	h := start(t)
	id := meID(h)
	real := h.app.API.Store
	h.app.API.Store = failUpdates{real}
	hdr := h.do("POST", "/auth/logout", nil, 204, nil)
	h.app.API.Store = real
	cleared := false
	for _, c := range (&http.Response{Header: hdr}).Cookies() {
		if c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("logout did not clear the cookie")
	}
	h2 := h.as(id) // the generation was never bumped
	if !auditHas(t, h2, "auth.logout", "failure") || auditHas(t, h2, "auth.logout", "success") {
		t.Fatal("audit does not record the failed logout as a failure")
	}
}
