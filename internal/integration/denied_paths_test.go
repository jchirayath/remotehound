package integration

// Denied paths for mutations that had only their success path tested:
// device lifecycle, closing a knock opening, the admin-only self-check and
// debug endpoints, unlinking a sign-in method, removing an SSH key and
// resuming a schedule.
//
// @kind:integration
// @feature:devices @feature:firewall @feature:debug @feature:integration @feature:users @feature:tasks

import (
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

// deviceSnapshot is what a refused request must leave as it was.
type deviceSnapshot struct {
	Name, GroupID, Status string
	Version               int
}

func snapshot(t *testing.T, h *harness, id string) deviceSnapshot {
	t.Helper()
	d := deviceOf(t, h, id)
	return deviceSnapshot{d.Name, d.GroupID, d.Status, d.Version}
}

func deviceETag(h *harness, id string) string {
	h.t.Helper()
	return h.do("GET", "/api/v1/devices/"+id, nil, 200, nil).Get("ETag")
}

// Another group's operator gets 404 for every lifecycle action; a viewer in
// the device's group, who can see it, gets 403; the device is unchanged
// afterwards.
func TestDeviceLifecycleDeniedPaths(t *testing.T) {
	h := start(t)
	lab, other := newGroup(t, h, "Lab"), newGroup(t, h, "Other")
	id := enrollOffline(t, h, lab, "lab-box", "lab-box", "ssh")
	etag := deviceETag(h, id)
	before := snapshot(t, h, id)
	path := "/api/v1/devices/" + id

	type req struct {
		method, path string
		body         any
	}
	reqs := map[string]req{
		"patch":     {"PATCH", path, map[string]any{"name": "renamed"}},
		"delete":    {"DELETE", path, nil},
		"disable":   {"POST", path + "/disable", nil},
		"enable":    {"POST", path + "/enable", nil},
		"probe":     {"POST", path + "/probe", nil},
		"reconnect": {"POST", path + "/reconnect", nil},
	}
	outsider := person(h, "out@example.com", "operator", other)
	for name, r := range reqs {
		if st, b := outsider.call(r.method, r.path, r.body, "If-Match", etag); st != 404 {
			t.Errorf("other group's operator, %s: %d %v", name, st, b)
		}
	}
	// A viewer may read the device but not change it: every action answers
	// 403 AUTH_FORBIDDEN (they can see it; only other groups get 404).
	viewer := person(h, "view@example.com", "viewer", lab)
	viewer.do("GET", path, nil, 200, nil)
	for name, r := range reqs {
		if st, b := viewer.call(r.method, r.path, r.body, "If-Match", etag); st != 403 || code(b) != "AUTH_FORBIDDEN" {
			t.Errorf("viewer, %s: %d, want 403 AUTH_FORBIDDEN: %v", name, st, b)
		}
	}
	// An operator in the group may see it but not delete it (admin-only): 403.
	member := person(h, "op@example.com", "operator", lab)
	if st, b := member.call("DELETE", path, nil); st != 403 || code(b) != "AUTH_FORBIDDEN" {
		t.Errorf("operator in the group, delete: %d %v", st, b)
	}
	if after := snapshot(t, h, id); after != before {
		t.Fatalf("a refused request changed the device: %+v -> %+v", before, after)
	}
	if h.app.Devices.Device(id) == nil {
		t.Fatal("a refused delete removed the device")
	}

	// Moving: into a group you are not in is 403, into a group that does
	// not exist is 400; neither moves it.
	if st, b := member.call("PATCH", path, map[string]any{"group_id": other}, "If-Match", etag); st != 403 {
		t.Errorf("move into another group: %d %v", st, b)
	}
	if st, b := member.call("PATCH", path, map[string]any{"group_id": "grp_doesnotexist00"}, "If-Match", etag); st != 400 || code(b) != "GROUP_NOT_FOUND" {
		t.Errorf("move into an unknown group: %d %v", st, b)
	}
	if st, b := h.call("PATCH", path, map[string]any{"group_id": "grp_doesnotexist00"}, "If-Match", etag); st != 400 || code(b) != "GROUP_NOT_FOUND" {
		t.Errorf("admin, move into an unknown group: %d %v", st, b)
	}
	if after := snapshot(t, h, id); after != before {
		t.Fatalf("a refused move changed the device: %+v -> %+v", before, after)
	}
	// The member's own change still works (the refusals are not a lockout).
	member.do("PATCH", path, map[string]any{"name": "renamed"}, 200, nil, "If-Match", etag)
}

// Closing a knock opening is admin-only; an unknown ID is 404.
func TestCloseOpeningDeniedPaths(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	now := time.Now().UTC()
	const oid = "kno_testopening0001"
	if err := h.app.Store.Update(func(st *model.State) error {
		st.KnockOpenings[oid] = &model.KnockOpening{ID: oid, CredID: "knk_test", Addr: "198.51.100.7", Profiles: []string{"tunnel"},
			OpenedAt: now, ExpiresAt: now.Add(time.Hour)}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"operator", "viewer"} {
		u := person(h, role+"@example.com", role, grp)
		if st, b := u.call("DELETE", "/api/v1/firewall/openings/"+oid, nil); st != 403 {
			t.Errorf("%s: %d %v", role, st, b)
		}
	}
	h.do("DELETE", "/api/v1/firewall/openings/kno_doesnotexist0001", nil, 404, nil)
	var open bool
	h.app.Store.View(func(st *model.State) { _, open = st.KnockOpenings[oid] })
	if !open {
		t.Fatal("a refused request closed the opening")
	}
	wantAudit(t, h, "firewall.knock_close", "knock_opening:"+oid, 0)
}

// The debug endpoints are admin-only. The Guacamole self-check is refused to
// viewers; operators hold integration.test, so it runs for them.
func TestDebugAndSelfCheckDeniedPaths(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	op := person(h, "op@example.com", "operator", grp)
	viewer := person(h, "view@example.com", "viewer", grp)
	for _, u := range []*harness{op, viewer} {
		u.do("GET", "/api/v1/debug/bundle", nil, 403, nil)
		u.do("GET", "/api/v1/debug/tunnels", nil, 403, nil)
	}
	viewer.do("POST", "/api/v1/integration/test", nil, 403, nil)
	op.do("POST", "/api/v1/integration/test", nil, 200, nil)
	h.do("GET", "/api/v1/debug/tunnels", nil, 200, nil)
	wantAudit(t, h, "integration.test", "integration", 1) // the operator's; the viewer's refusal adds nothing
}

// Unlinking a sign-in method: one that is not linked is 404; the last one
// is 409 and stays.
func TestUnlinkIdentityRefusals(t *testing.T) {
	h := start(t)
	uid := storeUser(t, h, "usr_linkedtest01", "ada@example.com", "operator")
	link := func(provs ...string) {
		t.Helper()
		if err := h.app.Store.Update(func(st *model.State) error {
			st.Users[uid].Identities = nil
			for _, p := range provs {
				st.Users[uid].Identities = append(st.Users[uid].Identities, model.UserIdentity{Provider: p, Subject: p + "-sub", Email: "ada@example.com"})
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	providers := func() []string {
		var out []string
		h.app.Store.View(func(st *model.State) {
			for _, i := range st.Users[uid].Identities {
				out = append(out, i.Provider)
			}
		})
		return out
	}
	link("google")
	ada := h.as(uid)
	if st, b := ada.call("DELETE", "/api/v1/me/identities/github", nil); st != 404 {
		t.Errorf("unlinked provider: %d %v", st, b)
	}
	// The only sign-in method: 409 LAST_IDENTITY (not LAST_ADMIN: ada is no
	// admin, and the reason is her own sign-in, not the admin count).
	if st, b := ada.call("DELETE", "/api/v1/me/identities/google", nil); st != 409 || code(b) != "LAST_IDENTITY" {
		t.Errorf("last sign-in method: %d %v", st, b)
	}
	// An admin's last method is the same refusal, with the same code.
	adminID := storeUser(t, h, "usr_linkedadmin1", "root@example.com", "admin")
	if err := h.app.Store.Update(func(st *model.State) error {
		st.Users[adminID].Identities = []model.UserIdentity{{Provider: "google", Subject: "root-sub", Email: "root@example.com"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if st, b := h.as(adminID).call("DELETE", "/api/v1/me/identities/google", nil); st != 409 || code(b) != "LAST_IDENTITY" {
		t.Errorf("admin's last sign-in method: %d %v", st, b)
	}
	if p := providers(); len(p) != 1 || p[0] != "google" {
		t.Fatalf("identities after refusals: %v", p)
	}
	// With two, one goes and the other stays; then it is the last again.
	link("google", "entra")
	ada.do("DELETE", "/api/v1/me/identities/google", nil, 200, nil)
	if p := providers(); len(p) != 1 || p[0] != "entra" {
		t.Fatalf("identities after unlinking one: %v", p)
	}
	if st, b := ada.call("DELETE", "/api/v1/me/identities/entra", nil); st != 409 || code(b) != "LAST_IDENTITY" {
		t.Errorf("last sign-in method after an unlink: %d %v", st, b)
	}
	wantAudit(t, h, "auth.identity_unlink", "user:"+uid, 1)
}

// Removing an SSH key only ever finds your own: another person's key ID is
// 404 and their key stays.
func TestDeleteSSHKeyOfAnotherUserIsNotFound(t *testing.T) {
	h := start(t)
	ada := storeUser(t, h, "usr_sshkeyada001", "ada@example.com", "operator")
	bob := storeUser(t, h, "usr_sshkeybob001", "bob@example.com", "operator")
	now := time.Now().UTC()
	if err := h.app.Store.Update(func(st *model.State) error {
		st.Users[ada].SSHKeys = []model.UserSSHKey{{ID: "ssk_adakey000000001", Name: "Ada laptop", Fingerprint: "SHA256:ada", AddedAt: now}}
		st.Users[bob].SSHKeys = []model.UserSSHKey{{ID: "ssk_bobkey000000001", Name: "Bob laptop", Fingerprint: "SHA256:bob", AddedAt: now}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	keys := func(uid string) int {
		n := 0
		h.app.Store.View(func(st *model.State) { n = len(st.Users[uid].SSHKeys) })
		return n
	}
	a := h.as(ada)
	if st, b := a.call("DELETE", "/api/v1/me/ssh-keys/ssk_bobkey000000001", nil); st != 404 {
		t.Errorf("another user's key: %d %v", st, b)
	}
	if st, b := h.call("DELETE", "/api/v1/me/ssh-keys/ssk_bobkey000000001", nil); st != 404 { // an admin's /me is their own too
		t.Errorf("admin, another user's key: %d %v", st, b)
	}
	if keys(bob) != 1 || keys(ada) != 1 {
		t.Fatalf("keys after refusals: ada %d, bob %d", keys(ada), keys(bob))
	}
	wantAudit(t, h, "user.ssh_key_delete", "user:"+ada, 0)
	a.do("DELETE", "/api/v1/me/ssh-keys/ssk_adakey000000001", nil, 200, nil)
	if keys(ada) != 0 || keys(bob) != 1 {
		t.Fatalf("keys after removing her own: ada %d, bob %d", keys(ada), keys(bob))
	}
}

// Resuming another group's schedule is 404, with or without the setting
// that lets operators run tasks; it stays paused.
func TestResumeOtherGroupsScheduleIsNotFound(t *testing.T) {
	h := start(t)
	ops, lab := newGroup(t, h, "Ops"), newGroup(t, h, "Lab")
	box := enrollTaskDevice(t, h, lab, "lab-box", "agent v2 os=linux tasks=catalog")
	daily := powerSet(box.id)
	daily["when"] = map[string]any{"kind": "daily", "time_of_day": "03:30"}
	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", daily, 201, &sch)
	h.do("POST", "/api/v1/tasks/schedules/"+sch.Data.ID+"/pause", nil, 200, nil)
	op := person(h, "op@example.com", "operator", ops)
	resume := "/api/v1/tasks/schedules/" + sch.Data.ID + "/resume"
	op.do("POST", resume, nil, 404, nil)

	var settings struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &settings)
	h.do("PATCH", "/api/v1/settings", map[string]any{"tasks_operators_run": true}, 200, nil, "If-Match", settings.Data.ETag)
	op.do("POST", resume, nil, 404, nil)
	op.do("POST", "/api/v1/tasks/schedules/tsk_doesnotexist0001/resume", nil, 404, nil)

	h.do("GET", "/api/v1/tasks/schedules/"+sch.Data.ID, nil, 200, &sch)
	if sch.Data.State != "paused" {
		t.Fatalf("a refused resume changed the state: %q", sch.Data.State)
	}
	if n := auditCount(h, "task.resume", "task:"+sch.Data.ID); n != 0 {
		t.Fatalf("refused resumes recorded %d task.resume", n)
	}
}
