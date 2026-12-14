// @kind:unit
// @feature:devices
package device

import (
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/tunnel"
)

// Each rule of ADR-0017 on its own: over HTTP several of them answer the same
// 409, so one could hide that another is gone.

func movePair() (from, to *model.Device) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	mk := func(id string, at time.Time) *model.Device {
		return &model.Device{Meta: model.Meta{ID: id, CreatedAt: at}, Name: id, GroupID: "grp_a", OS: "linux", Hostname: "box",
			Services: []model.Service{{Kind: model.ServiceSSH, RemotePort: 22}}}
	}
	return mk("dev_old", t0), mk("dev_new", t0.Add(time.Hour))
}

func TestOlderEntry(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(from, to *model.Device)
		want   bool
	}{
		"same host":                  {func(_, _ *model.Device) {}, true},
		"same host, .local and case": {func(f, _ *model.Device) { f.Hostname = "BOX.local" }, true},
		"another host":               {func(f, _ *model.Device) { f.Hostname = "other" }, false},
		"another OS":                 {func(f, _ *model.Device) { f.OS = "windows" }, false},
		"placeholder host":           {func(f, to *model.Device) { f.Hostname, to.Hostname = "localhost", "localhost" }, false},
		"renamed, same serial":       {func(f, to *model.Device) { f.Hostname, f.Serial, to.Serial = "other", "S1", "S1" }, true},
		"same serial on another product": {func(f, to *model.Device) {
			f.Hostname, f.Serial, to.Serial, f.Product, to.Product = "other", "S1", "S1", "A", "B"
		}, false},
		"no serial on either":  {func(f, _ *model.Device) { f.Hostname = "other" }, false},
		"another group":        {func(f, _ *model.Device) { f.GroupID = "grp_b" }, false},
		"enrolled later":       {func(f, to *model.Device) { f.CreatedAt = to.CreatedAt.Add(time.Minute) }, false},
		"itself":               {func(f, to *model.Device) { *f = *to }, false},
		"old one-time session": {func(f, _ *model.Device) { f.Transport = model.TransportAttended }, false},
		"new one-time session": {func(_, to *model.Device) { to.Transport = model.TransportAttended }, false},
	} {
		from, to := movePair()
		tc.change(from, to)
		if got := olderEntry(from, to); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func TestMoveLoginsBlocked(t *testing.T) {
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	s := &Service{Tunnel: &tunnel.Server{}, StartedAt: now.Add(-24 * time.Hour)} // nothing is connected
	for name, tc := range map[string]struct {
		change func(st *model.State, from, to *model.Device)
		want   string
	}{
		"free":                                  {func(*model.State, *model.Device, *model.Device) {}, ""},
		"last seen before the new one":          {func(_ *model.State, f, to *model.Device) { f.LastSeenAt = to.CreatedAt.Add(-time.Minute) }, ""},
		"handed over while installing":          {func(_ *model.State, f, to *model.Device) { f.LastSeenAt = to.CreatedAt.Add(MoveQuiet) }, ""},
		"in use after the new one was enrolled": {func(_ *model.State, f, to *model.Device) { f.LastSeenAt = to.CreatedAt.Add(MoveQuiet + time.Second) }, "dev_old was still connecting"},
		"dropped a moment ago": {func(_ *model.State, f, to *model.Device) {
			f.LastSeenAt, to.CreatedAt = now.Add(-MoveQuiet+time.Second), now.Add(-time.Minute)
		}, "Logins can move once dev_old"},
		"offline long enough": {func(_ *model.State, f, to *model.Device) {
			f.LastSeenAt, to.CreatedAt = now.Add(-MoveQuiet), now.Add(-time.Minute)
		}, ""},
		"old disabled": {func(_ *model.State, f, _ *model.Device) { f.Status = model.DeviceDisabled }, "dev_old is disabled"},
		"new disabled": {func(_ *model.State, _, to *model.Device) { to.Status = model.DeviceDisabled }, "dev_new is disabled"},
		"old at risk": {func(st *model.State, f, _ *model.Device) {
			st.DevicePosture[f.ID] = &model.DevicePosture{DeviceID: f.ID, State: model.PostureAtRisk}
		}, "dev_old is at risk"},
		"new at risk": {func(st *model.State, _, to *model.Device) {
			st.DevicePosture[to.ID] = &model.DevicePosture{DeviceID: to.ID, State: model.PostureAtRisk}
		}, "dev_new is at risk"},
	} {
		st := &model.State{DevicePosture: map[string]*model.DevicePosture{}}
		from, to := movePair()
		tc.change(st, from, to)
		if got := s.moveBlocked(st, from, to, now); (got == "") != (tc.want == "") || !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	// Presence unknown: nothing moves.
	from, to := movePair()
	if (&Service{}).moveBlocked(&model.State{}, from, to, now) == "" {
		t.Error("moves with no tunnel server to ask")
	}
	// Just after a server start (or with the start unknown) a live machine may
	// not be back yet; one that never connected has nothing to wait for.
	for _, started := range []time.Time{now.Add(-time.Minute), {}} {
		s.StartedAt = started
		from.LastSeenAt = from.CreatedAt
		if s.moveBlocked(&model.State{}, from, to, now) == "" {
			t.Errorf("moves with a server started at %v", started)
		}
		from.LastSeenAt = time.Time{}
		if why := s.moveBlocked(&model.State{}, from, to, now); why != "" {
			t.Errorf("a device that never connected: %s", why)
		}
	}
}

func TestMoveLoginsPicks(t *testing.T) {
	op := &authz.Actor{UserID: "usr_a", Role: model.RoleOperator, GroupIDs: []string{"grp_a"}}
	admin := &authz.Actor{UserID: "usr_a", Role: model.RoleAdmin}
	cred := func(st *model.State, user, dev string) {
		st.Credentials[model.CredentialKey(user, dev, model.ServiceSSH)] = &model.Credential{UserID: user, DeviceID: dev, Service: model.ServiceSSH, Username: user}
	}
	for name, tc := range map[string]struct {
		actor  *authz.Actor
		change func(st *model.State, from, to *model.Device)
		want   string // scope:stays …
	}{
		"own and shared":                                {admin, func(*model.State, *model.Device, *model.Device) {}, "personal: shared:"},
		"an operator gets no shared login":              {op, func(*model.State, *model.Device, *model.Device) {}, "personal:"},
		"own already saved":                             {admin, func(st *model.State, _, to *model.Device) { cred(st, "usr_a", to.ID) }, "personal:HAS_LOGIN shared:"},
		"someone else's on the new one does not matter": {admin, func(st *model.State, _, to *model.Device) { cred(st, "usr_b", to.ID) }, "personal: shared:"},
		"shared username already set":                   {admin, func(_ *model.State, _, to *model.Device) { to.Services[0].Username = "x" }, "personal: shared:HAS_LOGIN"},
		"shared password already set":                   {admin, func(_ *model.State, _, to *model.Device) { to.Services[0].CredentialSealed = "x" }, "personal: shared:HAS_LOGIN"},
		"service missing":                               {admin, func(_ *model.State, _, to *model.Device) { to.Services = nil }, "personal:NO_SERVICE shared:NO_SERVICE"},
	} {
		st := &model.State{Credentials: map[string]*model.Credential{}}
		from, to := movePair()
		from.Services[0].Username = "svc"
		cred(st, "usr_a", from.ID)
		cred(st, "usr_b", from.ID) // never listed for usr_a
		tc.change(st, from, to)
		var got []string
		for _, l := range movableLogins(st, tc.actor, from, to) {
			got = append(got, l.Scope+":"+l.Stays)
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: %v, want %s", name, got, tc.want)
		}
	}
}

func TestMoveLoginsSayWhoEnrolled(t *testing.T) {
	st := &model.State{
		Enrollments:       map[string]*model.Enrollment{"enr_1": {CreatedBy: "usr_a"}},
		ProvisioningCodes: map[string]*model.ProvisioningCode{"prv_1": {CreatedBy: "usr_a"}},
		Users:             map[string]*model.User{"usr_a": {Email: "ada@example.com"}},
	}
	ada, bob := &authz.Actor{UserID: "usr_a", Role: model.RoleOperator}, &authz.Actor{UserID: "usr_b", Role: model.RoleOperator}
	admin := &authz.Actor{UserID: "usr_c", Role: model.RoleAdmin}
	for _, tc := range []struct {
		what  string
		actor *authz.Actor
		d     model.Device
		you   bool
		name  string
	}{
		{"own code", ada, model.Device{EnrollmentID: "enr_1"}, true, ""},
		{"own provisioning code", ada, model.Device{ProvisioningCodeID: "prv_1"}, true, ""},
		{"someone else's", bob, model.Device{EnrollmentID: "enr_1"}, false, ""},
		{"someone else's, as admin", admin, model.Device{EnrollmentID: "enr_1"}, false, "ada@example.com"},
		{"a code deleted since", ada, model.Device{EnrollmentID: "enr_gone"}, false, ""},
	} {
		if you, name := enrolledBy(st, tc.actor, &tc.d); you != tc.you || name != tc.name {
			t.Errorf("%s: %v %q", tc.what, you, name)
		}
	}
}

// A login never moves to an RDP service that would hand the password to a
// machine the old one would have refused.
func TestMoveLoginsKeepsRDPSecurity(t *testing.T) {
	admin := &authz.Actor{UserID: "usr_a", Role: model.RoleAdmin}
	opt := func(sec string) map[string]string {
		if sec == "" {
			return nil
		}
		return map[string]string{"security": sec, "domain": "CORP"}
	}
	for name, tc := range map[string]struct {
		oldCert, oldSec, newCert, newSec string
		personal, shared                 string
	}{
		"both default":                       {"", "", "", "", "", ""},
		"NLA to nothing set":                 {"", "nla", "", "", MoveNLA, ""}, // the shared login brings nla along
		"NLA to another mode":                {"", "nla-ext", "", "tls", MoveNLA, MoveNLA},
		"NLA to NLA":                         {"", "nla", "", "NLA-ext", "", ""},
		"NLA to certificate checking":        {"", "nla", "verify", "", "", ""},
		"certificate checking to none":       {"verify", "", "ignore", "", MoveCertificate, MoveCertificate},
		"certificate checking to TLS verify": {"verify", "", "verify", "tls", MoveNLA, MoveNLA},
		"weaker to default":                  {"", "rdp", "", "", "", ""},
	} {
		st := &model.State{Credentials: map[string]*model.Credential{}}
		from, to := movePair()
		from.Services = []model.Service{{Kind: model.ServiceRDP, Username: "svc", CertMode: tc.oldCert, Options: opt(tc.oldSec)}}
		to.Services = []model.Service{{Kind: model.ServiceRDP, CertMode: tc.newCert, Options: opt(tc.newSec)}}
		st.Credentials["x"] = &model.Credential{UserID: "usr_a", DeviceID: from.ID, Service: model.ServiceRDP}
		got := movableLogins(st, admin, from, to)
		if len(got) != 2 || got[0].Stays != tc.personal || got[1].Stays != tc.shared {
			t.Errorf("%s: %+v, want %q and %q", name, got, tc.personal, tc.shared)
		}
	}
	// The domain comes along, a weak security mode does not.
	was, svc := &model.Service{Options: opt("rdp")}, &model.Service{}
	if o := movedOptions(was, svc); o["domain"] != "CORP" || o["security"] != "" || was.Options["security"] != "rdp" {
		t.Errorf("moved options %v, old ones %v", o, was.Options)
	}
}
