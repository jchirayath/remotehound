// @feature:devices
package device

import (
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

func rep(id int, kind, host string, port int) model.Service {
	return model.Service{Kind: kind, RemotePort: id, TargetHost: host, TargetPort: port}
}

// CLIENT_PROTOCOL §14.3: a new entry waits; an unchanged one keeps its ID,
// state and settings; a changed one is a new, waiting service; a missing one
// is removed; a refused one stays refused while it is reported.
func TestReconcileExtra(t *testing.T) {
	now := time.Now().UTC()
	d := &model.Device{}
	ch := reconcileExtra(d, []model.Service{rep(10000, "rdp", "192.168.1.20", 3389), rep(10001, "ssh", "localhost", 2222)}, now)
	if len(d.ExtraServices) != 2 || len(ch) != 2 || ch[0].Step != "reported" {
		t.Fatalf("new: %+v %+v", d.ExtraServices, ch)
	}
	for _, s := range d.ExtraServices {
		if s.State != model.ServiceWaiting || s.ID == "" || s.Name == "" || s.ReportedAt == nil {
			t.Fatalf("new entry: %+v", s)
		}
	}
	if d.ExtraServices[0].Name != "RDP on 192.168.1.20:3389" || d.ExtraServices[1].Name != "SSH on port 2222" {
		t.Fatalf("names: %q %q", d.ExtraServices[0].Name, d.ExtraServices[1].Name)
	}
	rdpID, sshID := d.ExtraServices[0].ID, d.ExtraServices[1].ID
	d.ExtraServices[0].State, d.ExtraServices[0].Username, d.ExtraServices[0].InternalPort = model.ServiceApproved, "ada", 21001
	d.ExtraServices[1].State = model.ServiceRefused

	// The same report again: nothing changes.
	if ch := reconcileExtra(d, []model.Service{rep(10000, "rdp", "192.168.1.20", 3389), rep(10001, "ssh", "localhost", 2222)}, now); len(ch) != 0 {
		t.Fatalf("unchanged report made changes: %+v", ch)
	}
	if s := d.ExtraService(rdpID); s == nil || s.State != model.ServiceApproved || s.Username != "ada" || s.InternalPort != 21001 {
		t.Fatalf("approved entry lost its settings: %+v", s)
	}
	if s := d.ExtraService(sshID); s == nil || s.State != model.ServiceRefused {
		t.Fatalf("refused entry: %+v", s)
	}

	// The RDP target changes: a new waiting service with a new ID, nothing of
	// the old one kept; the SSH entry disappears.
	ch = reconcileExtra(d, []model.Service{rep(10000, "rdp", "192.168.1.21", 3389)}, now)
	if len(d.ExtraServices) != 1 || len(ch) != 2 {
		t.Fatalf("changed: %+v %+v", d.ExtraServices, ch)
	}
	s := d.ExtraServices[0]
	if s.ID == rdpID || s.State != model.ServiceWaiting || s.Username != "" || s.InternalPort != 0 || s.TargetHost != "192.168.1.21" {
		t.Fatalf("changed entry: %+v", s)
	}
	steps := map[string]bool{}
	for _, c := range ch {
		steps[c.Step] = true
	}
	if !steps["changed"] || !steps["removed"] {
		t.Fatalf("steps: %+v", ch)
	}

	// An empty report removes everything.
	if ch := reconcileExtra(d, []model.Service{}, now); len(d.ExtraServices) != 0 || len(ch) != 1 {
		t.Fatalf("empty: %+v %+v", d.ExtraServices, ch)
	}
}

// A kind change on the same identity and target is a change too.
// A first SSH/RDP/VNC service set to a port in 10000–10999 before ADR-0020
// keeps it: a report for the same identity is ignored, never added.
func TestReconcileExtraSkipsPrimaryPort(t *testing.T) {
	d := &model.Device{Services: []model.Service{{Kind: model.ServiceVNC, RemotePort: 10000}}}
	ch := reconcileExtra(d, []model.Service{
		{Kind: "rdp", RemotePort: 10000, TargetHost: "192.168.1.5", TargetPort: 3389},
		{Kind: "ssh", RemotePort: 10001, TargetHost: "localhost", TargetPort: 2222},
	}, time.Now())
	if len(d.ExtraServices) != 1 || d.ExtraServices[0].RemotePort != 10001 || len(ch) != 1 {
		t.Fatalf("extras %+v changes %+v", d.ExtraServices, ch)
	}
}

func TestReconcileExtraKindChange(t *testing.T) {
	now := time.Now().UTC()
	d := &model.Device{}
	reconcileExtra(d, []model.Service{rep(10000, "rdp", "localhost", 3390)}, now)
	id := d.ExtraServices[0].ID
	d.ExtraServices[0].State = model.ServiceApproved
	reconcileExtra(d, []model.Service{rep(10000, "vnc", "localhost", 3390)}, now)
	if d.ExtraServices[0].ID == id || d.ExtraServices[0].State != model.ServiceWaiting || d.ExtraServices[0].Kind != "vnc" {
		t.Fatalf("%+v", d.ExtraServices[0])
	}
}

// ADR-0020 §5: the device's consent to public links changes in place (same
// ID, state and settings) and is kept only on web kinds.
func TestReconcileExtraPublicConsent(t *testing.T) {
	now := time.Now().UTC()
	d := &model.Device{}
	web := rep(10000, "http", "localhost", 8123)
	web.Public = true
	reconcileExtra(d, []model.Service{web}, now)
	ex := d.ExtraServices[0]
	if !ex.Public || ex.WebHost == "" {
		t.Fatalf("new web service: %+v", ex)
	}
	d.ExtraServices[0].State = model.ServiceApproved
	web.Public = false
	ch := reconcileExtra(d, []model.Service{web}, now)
	got := d.ExtraServices[0]
	if len(ch) != 1 || ch[0].Step != "public_withdrawn" || got.ID != ex.ID || got.State != model.ServiceApproved || got.Public || got.WebHost != ex.WebHost {
		t.Fatalf("withdrawn: %+v %+v", ch, got)
	}
	web.Public = true
	if ch := reconcileExtra(d, []model.Service{web}, now); len(ch) != 1 || ch[0].Step != "public_allowed" || d.ExtraServices[0].ID != ex.ID {
		t.Fatalf("allowed again: %+v", ch)
	}
	if ch := reconcileExtra(d, []model.Service{web}, now); len(ch) != 0 {
		t.Fatalf("an unchanged report changed something: %+v", ch)
	}
}

// A consent withdrawn, a service removed or changed ends its links in the
// store; other devices' links and other services' links stay.
func TestEndWithdrawnLinks(t *testing.T) {
	now := time.Now().UTC()
	d := &model.Device{Meta: model.Meta{ID: "dev_1"}, ExtraServices: []model.Service{
		{ID: "svc_a", Kind: "http", Public: true}, {ID: "svc_b", Kind: "http", Public: false}}}
	st := &model.State{PublicLinks: map[string]*model.PublicLink{
		"pub_a":     {ID: "pub_a", DeviceID: "dev_1", ServiceID: "svc_a"},
		"pub_b":     {ID: "pub_b", DeviceID: "dev_1", ServiceID: "svc_b"},
		"pub_gone":  {ID: "pub_gone", DeviceID: "dev_1", ServiceID: "svc_gone"},
		"pub_other": {ID: "pub_other", DeviceID: "dev_2", ServiceID: "svc_x"},
	}}
	ended := endWithdrawnLocked(st, d, now)
	if len(ended) != 2 || !st.PublicLinks["pub_a"].EndedAt.IsZero() || !st.PublicLinks["pub_other"].EndedAt.IsZero() ||
		st.PublicLinks["pub_b"].EndReason != "consent_withdrawn" || st.PublicLinks["pub_gone"].EndedAt.IsZero() {
		t.Fatalf("%+v", ended)
	}
	if again := endWithdrawnLocked(st, d, now); len(again) != 0 {
		t.Fatalf("ended twice: %+v", again)
	}
}
