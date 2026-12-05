// @feature:settings
package integration

import "testing"

// IP location is an admin setting: an operator cannot turn it on (and so
// cannot make the server download anything); the admin's change is audited
// and Settings report the databases' state.
func TestGeoSettingAdminOnly(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	var op struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops}}, 201, &op)

	type settings struct {
		Data struct {
			ETag       string `json:"etag"`
			GeoEnabled bool   `json:"geo_enabled"`
			GeoCity    bool   `json:"geo_city"`
			Geo        struct {
				Enabled bool   `json:"enabled"`
				State   string `json:"state"`
				Files   []any  `json:"files"`
			} `json:"geo"`
		}
	}
	var s settings
	h.do("GET", "/api/v1/settings", nil, 200, &s)
	if s.Data.GeoEnabled || s.Data.Geo.State != "off" || s.Data.Geo.Files == nil {
		t.Fatalf("default: %+v", s.Data)
	}
	h.as(op.Data.ID).do("PATCH", "/api/v1/settings", map[string]any{"geo_enabled": true}, 403, nil, "If-Match", s.Data.ETag)
	h.do("GET", "/api/v1/settings", nil, 200, &s)
	if s.Data.GeoEnabled {
		t.Fatal("an operator turned IP location on")
	}

	var out settings
	h.do("PATCH", "/api/v1/settings", map[string]any{"geo_enabled": true, "geo_city": true}, 200, &out, "If-Match", s.Data.ETag)
	if !out.Data.GeoEnabled || !out.Data.GeoCity || !out.Data.Geo.Enabled || out.Data.Geo.State != "waiting" {
		t.Fatalf("after turning it on: %+v", out.Data)
	}
	if n := auditAny(h, "settings.update"); n == 0 {
		t.Fatal("the change was not audited")
	}
	if _, ok := h.app.Geo.Lookup("8.8.8.8"); ok {
		t.Fatal("a lookup answered before any database was downloaded")
	}
}
