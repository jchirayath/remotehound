// @feature:devices
package integration

import (
	"testing"
	"time"
)

// Hardware facts (client 9, protocol section 4): every reader of the device
// sees its product name; only an admin sees its serial number.
func TestHardwareFactsSerialAdminOnly(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "ada-laptop", "agent v2 os=linux ver=9 product=Dell_Inc._XPS_13_~9310~ serial=7Q2X9K3")
	var op, viewer struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops}}, 201, &op)
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "role": "viewer", "group_ids": []string{ops}}, 201, &viewer)

	type view struct {
		Data struct {
			Product *string `json:"product"`
			Serial  *string `json:"serial"`
		}
	}
	var admin view
	for i := 0; i < 100; i++ {
		h.do("GET", "/api/v1/devices/"+d.id, nil, 200, &admin)
		if admin.Data.Serial != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if admin.Data.Product == nil || *admin.Data.Product != "Dell Inc. XPS 13 (9310)" || admin.Data.Serial == nil || *admin.Data.Serial != "7Q2X9K3" {
		t.Fatalf("admin view: %+v", admin.Data)
	}
	for name, as := range map[string]*harness{"operator": h.as(op.Data.ID), "viewer": h.as(viewer.Data.ID)} {
		var v view
		as.do("GET", "/api/v1/devices/"+d.id, nil, 200, &v)
		if v.Data.Serial != nil {
			t.Errorf("%s sees the serial number", name)
		}
		if v.Data.Product == nil || *v.Data.Product != "Dell Inc. XPS 13 (9310)" {
			t.Errorf("%s: product %v", name, v.Data.Product)
		}
		var list struct{ Data []map[string]any }
		as.do("GET", "/api/v1/devices", nil, 200, &list)
		for _, row := range list.Data {
			if _, ok := row["serial"]; ok {
				t.Errorf("%s: the device list carries a serial", name)
			}
		}
	}
	var list struct{ Data []map[string]any }
	h.do("GET", "/api/v1/devices", nil, 200, &list)
	for _, row := range list.Data {
		if _, ok := row["serial"]; ok {
			t.Error("the device list carries a serial (single-device GET only)")
		}
	}
}
