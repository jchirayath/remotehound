// The console's version line (sidebar / More sheet) reads `version` from GET
// /api/v1/me. Every signed-in role gets the version string, the same one
// /readyz already shows publicly; the commit and Go version stay on the
// admin-only debug runtime endpoint.
//
// @kind:integration
// @feature:help @feature:debug
package integration

import (
	"encoding/json"
	"testing"
)

func TestMeCarriesServerVersionForEveryRole(t *testing.T) {
	h := start(t)
	want := h.app.API.Version
	if want == "" {
		t.Fatal("server version is empty")
	}
	var op, v struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op-version@example.com", "role": "operator"}, 201, &op)
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer-version@example.com", "role": "viewer"}, 201, &v)

	for role, c := range map[string]*harness{"admin": h, "operator": h.as(op.Data.ID), "viewer": h.as(v.Data.ID)} {
		var me struct{ Data map[string]any }
		c.do("GET", "/api/v1/me", nil, 200, &me)
		if got, _ := me.Data["version"].(string); got != want {
			t.Fatalf("%s: /me version = %q, want %q", role, got, want)
		}
		for _, k := range []string{"commit", "go_version"} {
			if _, ok := me.Data[k]; ok {
				t.Fatalf("%s: /me exposes %s", role, k)
			}
		}
	}

	// /readyz shows the same string without a session.
	var ready struct{ Version string }
	if err := json.Unmarshal([]byte(h.raw("GET", "/readyz")), &ready); err != nil {
		t.Fatalf("/readyz: %v", err)
	}
	if ready.Version != want {
		t.Fatalf("/readyz version = %q, want %q", ready.Version, want)
	}

	// The commit is admin-only: a viewer is refused the debug runtime.
	h.as(v.Data.ID).do("GET", "/api/v1/debug/runtime", nil, 403, nil)
}
