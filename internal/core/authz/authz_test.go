package authz

// @feature:users

import (
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/model"
)

func TestDenyByDefault(t *testing.T) {
	if Can(nil, DeviceRead, Any) || Can(&Actor{}, DeviceRead, Any) {
		t.Fatal("anonymous allowed")
	}
	if Can(&Actor{UserID: "u", Role: "superuser"}, DeviceRead, Any) {
		t.Fatal("unknown role allowed")
	}
}

func TestRoleGrants(t *testing.T) {
	viewer := &Actor{UserID: "v", Role: model.RoleViewer, GroupIDs: []string{"grp_a"}}
	op := &Actor{UserID: "o", Role: model.RoleOperator, GroupIDs: []string{"grp_a"}}
	admin := &Actor{UserID: "a", Role: model.RoleAdmin}
	inA := Resource{GroupID: "grp_a"}
	if Can(viewer, DeviceConnect, inA) {
		t.Error("viewer can connect")
	}
	if !Can(op, DeviceConnect, inA) {
		t.Error("operator cannot connect in own group")
	}
	if Can(op, SettingsWrite, Any) || Can(op, UserWrite, Any) || Can(op, DeviceDelete, inA) {
		t.Error("operator has admin powers")
	}
	if !Can(admin, SettingsWrite, Any) || !Can(admin, DeviceConnect, Resource{GroupID: "grp_z"}) {
		t.Error("admin restricted")
	}
}

// TEST-2: the denied path for another group's device (IDOR).
func TestGroupScopingDeniesOtherGroups(t *testing.T) {
	op := &Actor{UserID: "o", Role: model.RoleOperator, GroupIDs: []string{"grp_a"}}
	if Can(op, DeviceConnect, Resource{GroupID: "grp_b"}) || Can(op, DeviceRead, Resource{GroupID: ""}) {
		t.Fatal("operator reached a device outside their groups")
	}
	if SeesGroup(op, "grp_b") || !SeesGroup(op, "grp_a") {
		t.Fatal("list scoping wrong")
	}
}

func TestPermissionsListMatchesGrants(t *testing.T) {
	p := Permissions(&Actor{UserID: "v", Role: model.RoleViewer})
	for _, x := range p {
		if x == DeviceConnect || x == SettingsWrite {
			t.Fatalf("viewer permissions include %s", x)
		}
	}
	if len(Permissions(nil)) != 0 {
		t.Fatal("anonymous has permissions")
	}
}

// @feature:sessions — joining is ownership + share only; admins see and end, never join.
func TestSessionRules(t *testing.T) {
	now := time.Now()
	owner := &Actor{UserID: "usr_owner", Role: model.RoleOperator, GroupIDs: []string{"grp_a"}}
	guest := &Actor{UserID: "usr_guest", Role: model.RoleViewer}
	other := &Actor{UserID: "usr_other", Role: model.RoleOperator}
	admin := &Actor{UserID: "usr_admin", Role: model.RoleAdmin}
	s := &model.Session{UserID: "usr_owner"}
	if !CanJoinSession(owner, s, "grp_a", now) || CanJoinSession(guest, s, "grp_a", now) || CanJoinSession(admin, s, "grp_a", now) || CanJoinSession(other, s, "grp_a", now) {
		t.Fatal("join rules wrong before sharing")
	}
	s.Shares = []model.Share{{UserID: "usr_guest", Mode: model.ShareView, ExpiresAt: now.Add(time.Hour)}}
	if !CanJoinSession(guest, s, "grp_a", now) || CanJoinSession(admin, s, "grp_a", now) {
		t.Fatal("join rules wrong after sharing")
	}
	if CanJoinSession(guest, s, "grp_a", now.Add(2*time.Hour)) {
		t.Fatal("expired share still joins")
	}
	demoted := &Actor{UserID: "usr_owner", Role: model.RoleViewer, GroupIDs: []string{"grp_a"}}
	if CanJoinSession(demoted, s, "grp_a", now) || CanJoinSession(owner, s, "grp_b", now) || CanJoinSession(owner, s, "", now) {
		t.Fatal("owner rejoins without device.connect on the device")
	}
	if !CanSeeSession(admin, s, now) || CanSeeSession(other, s, now) {
		t.Fatal("visibility wrong")
	}
	if !CanEndSession(admin, s) || !CanEndSession(owner, s) || CanEndSession(guest, s) || CanEndSession(other, s) {
		t.Fatal("end rules wrong")
	}
	if CanShareSession(admin, s) || !CanShareSession(owner, s) {
		t.Fatal("only the owner shares")
	}
	s.EndedAt = now
	if CanJoinSession(owner, s, "grp_a", now) || CanShareSession(owner, s) {
		t.Fatal("ended session joinable/shareable")
	}

	// No one signed in, or no session: nothing is visible or endable, even
	// for an actor that is otherwise allowed.
	for name, a := range map[string]*Actor{"nil actor": nil, "no user ID": {Role: model.RoleAdmin}} {
		if CanSeeSession(a, s, now) || CanEndSession(a, s) || CanShareSession(a, s) {
			t.Errorf("%s: sees, ends or shares a session", name)
		}
	}
	if CanSeeSession(admin, nil, now) || CanEndSession(admin, nil) || CanShareSession(owner, nil) {
		t.Error("a missing session is visible, endable or shareable")
	}
}

// Certificate sign-in (ADR-0012): device.connect on the device's group, and
// unless the device allows operators, admins only; off means nobody.
func TestCanPasskeyLogin(t *testing.T) {
	admin := &Actor{UserID: "usr_admin", Role: model.RoleAdmin}
	op := &Actor{UserID: "usr_op", Role: model.RoleOperator, GroupIDs: []string{"grp_a"}}
	outsider := &Actor{UserID: "usr_out", Role: model.RoleOperator, GroupIDs: []string{"grp_b"}}
	viewer := &Actor{UserID: "usr_view", Role: model.RoleViewer, GroupIDs: []string{"grp_a"}}
	dev := func(who string) *model.Device { return &model.Device{GroupID: "grp_a", LoginWho: who} }
	for _, c := range []struct {
		name string
		a    *Actor
		who  string
		want bool
	}{
		{"admin, admins", admin, model.LoginWhoAdmins, true},
		{"admin, operators", admin, model.LoginWhoOperators, true},
		{"admin, off", admin, model.LoginWhoOff, false},
		{"admin, never set", admin, "", false},
		{"operator, operators", op, model.LoginWhoOperators, true},
		{"operator, admins", op, model.LoginWhoAdmins, false},
		{"operator, off", op, model.LoginWhoOff, false},
		{"other group's operator, operators", outsider, model.LoginWhoOperators, false},
		{"other group's operator, admins", outsider, model.LoginWhoAdmins, false},
		{"viewer, operators", viewer, model.LoginWhoOperators, false},
		{"viewer, admins", viewer, model.LoginWhoAdmins, false},
		{"anonymous, operators", nil, model.LoginWhoOperators, false},
		{"unknown setting", admin, "everyone", false},
	} {
		if got := CanPasskeyLogin(c.a, dev(c.who)); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// ActorOf copies the user's fields and its group list (a later change to
// the user does not reach the actor).
func TestActorOf(t *testing.T) {
	u := &model.User{Meta: model.Meta{ID: "usr_a"}, Email: "a@example.com", DisplayName: "Ada", Role: model.RoleOperator, GroupIDs: []string{"grp_a"}}
	a := ActorOf(u)
	if a.UserID != "usr_a" || a.Email != "a@example.com" || a.Name != "Ada" || a.Role != model.RoleOperator || len(a.GroupIDs) != 1 || a.GroupIDs[0] != "grp_a" {
		t.Fatalf("actor: %+v", a)
	}
	u.GroupIDs[0] = "grp_b"
	if a.GroupIDs[0] != "grp_a" {
		t.Fatal("actor shares the user's group list")
	}
	if g := ActorOf(&model.User{}).GroupIDs; g == nil || len(g) != 0 {
		t.Fatalf("no groups: %#v", g)
	}
}

// Check answers 404 (the caller's notFound) for what the actor cannot see,
// 403 AUTH_FORBIDDEN for what they can see but may not change, nil otherwise.
func TestCheckSeparatesHiddenFromForbidden(t *testing.T) {
	notFound := apierr.NotFound(apierr.CodeDeviceNotFound, "no")
	viewer := &Actor{UserID: "u1", Role: model.RoleViewer, GroupIDs: []string{"grp_a"}}
	operator := &Actor{UserID: "u2", Role: model.RoleOperator, GroupIDs: []string{"grp_a"}}
	admin := &Actor{UserID: "u3", Role: model.RoleAdmin}
	own, other := Resource{GroupID: "grp_a"}, Resource{GroupID: "grp_b"}
	cases := []struct {
		name   string
		a      *Actor
		action string
		r      Resource
		status int // 0 = allowed
	}{
		{"viewer, own group, update", viewer, DeviceUpdate, own, 403},
		{"viewer, other group, update", viewer, DeviceUpdate, other, 404},
		{"operator, own group, update", operator, DeviceUpdate, own, 0},
		{"operator, own group, delete", operator, DeviceDelete, own, 403},
		{"operator, other group, delete", operator, DeviceDelete, other, 404},
		{"admin, any group, delete", admin, DeviceDelete, other, 0},
		{"anonymous", nil, DeviceUpdate, own, 404},
	}
	for _, c := range cases {
		err := Check(c.a, DeviceRead, c.action, c.r, notFound)
		got := 0
		if err != nil {
			e := apierr.As(err)
			got = e.Status
			if got == 403 && e.Code != apierr.CodeForbidden {
				t.Errorf("%s: code %s", c.name, e.Code)
			}
		}
		if got != c.status {
			t.Errorf("%s: %d, want %d (%v)", c.name, got, c.status, err)
		}
	}
}
