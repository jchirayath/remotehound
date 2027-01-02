// Package authz is CORE-5: identity on the context and the single
// authorization decision point.
//
// Contract: every handler that reads non-public data or mutates anything calls
// Can(actor, action, resource) — deny by default (SEC-6). Resource carries the
// owning group so operator/viewer access is scoped to their groups (SEC-7, no
// IDOR). Role names are compared ONLY in this package.
package authz

import (
	"context"
	"slices"
	"sort"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/model"
)

// Actions. The UI receives the permitted list from /api/v1/me (UX only).
const (
	DeviceRead    = "device.read"
	DeviceCreate  = "device.create"
	DeviceUpdate  = "device.update"
	DeviceDelete  = "device.delete"
	DeviceConnect = "device.connect"
	// DeviceCertificates: how a device's RDP certificate is checked and its
	// pinned fingerprint (admins only; operators edit services, not this).
	DeviceCertificates = "device.certificates"
	// DevicePasskeyLogin: who may sign in to a device with a passkey instead
	// of a password (ADR-0012). Admins only.
	DevicePasskeyLogin = "device.passkey_login"
	EnrollmentRead     = "enrollment.read"
	EnrollmentCreate   = "enrollment.create"
	EnrollmentDelete   = "enrollment.delete"
	GroupRead          = "group.read"
	GroupWrite         = "group.write"
	UserRead           = "user.read"
	UserWrite          = "user.write"
	SessionRead        = "session.read"     // own sessions and sessions shared with you
	SessionReadAll     = "session.read_all" // every session's metadata (never joining)
	SessionShare       = "session.share"    // share your own live session
	SessionTerminate   = "session.terminate"
	RecordingRead      = "recording.read"
	SettingsRead       = "settings.read"
	SettingsWrite      = "settings.write"
	IntegrationRead    = "integration.read"
	IntegrationTest    = "integration.test"
	AuditRead          = "audit.read"
	DebugRead          = "debug.read"
	DebugWrite         = "debug.write"
	LogsRead           = "logs.read"
	JobRun             = "job.run"
	ServicesRead       = "services.read"    // the Services screen: status, ports, problems, container logs
	ServicesControl    = "services.control" // start / stop / restart bundle containers (via rh-control)
	FirewallRead       = "firewall.read"    // allowlist entries of devices/groups you can see (ADR-0006)
	FirewallWrite      = "firewall.write"   // add / change / delete entries, push to the host firewall
	// Device tasks (ADR-0007).
	TasksRead          = "tasks.read"           // runs, schedules and output of devices in your groups
	TasksRun           = "tasks.run"            // run / schedule / cancel / retry tasks (operators: catalog tasks on their groups when Settings allow)
	TasksManageScripts = "tasks.manage_scripts" // write custom scripts
)

// ProvisioningManage: list, create and revoke provisioning codes, the
// reusable enrollment codes for build scripts (ADR-0011). Admins only.
const ProvisioningManage = "provisioning.manage"

// DeviceMoveSharedLogin: move a device's shared logins to the machine's new
// entry (ADR-0017). Admins only: an operator can enroll a machine of their own
// under any name, and would be sent a password they may use but never read.
const DeviceMoveSharedLogin = "device.move_shared_login"

// TerminalUse: add SSH keys, open a terminal window and reach approved
// services from one's own SSH client through the jump login (ADR-0020 §4).
// Admins only; giving it to operators is a new decision, not a setting.
const TerminalUse = "terminal.use"

// DevicePosture: clear a device's quarantine, mark it at risk, and connect to
// it anyway while it is at risk (ADR-0015). Admins only.
const DevicePosture = "device.posture"

// DeviceScan: read a device's security scan report and the output of its
// security.scan runs, which name people, addresses and files (ADR-0025).
// Admins only.
const DeviceScan = "device.scan"

// grants per role. Group scoping is applied on top for non-admins.
var grants = map[string][]string{
	model.RoleViewer: {
		DeviceRead, GroupRead, SessionRead, EnrollmentRead, IntegrationRead,
	},
	model.RoleOperator: {
		DeviceRead, DeviceUpdate, DeviceConnect, GroupRead, SessionRead, SessionShare, SessionTerminate,
		EnrollmentRead, EnrollmentCreate, EnrollmentDelete, IntegrationRead, IntegrationTest, FirewallRead,
		TasksRead,
	},
	model.RoleAdmin: {
		DeviceRead, DeviceCreate, DeviceUpdate, DeviceDelete, DeviceConnect, DeviceCertificates, DevicePasskeyLogin,
		EnrollmentRead, EnrollmentCreate, EnrollmentDelete, GroupRead, GroupWrite, UserRead, UserWrite,
		SessionRead, SessionReadAll, SessionShare, SessionTerminate, RecordingRead, SettingsRead, SettingsWrite, IntegrationRead,
		IntegrationTest, AuditRead, DebugRead, DebugWrite, LogsRead, JobRun, ServicesRead, ServicesControl,
		FirewallRead, FirewallWrite, TasksRead, TasksRun, TasksManageScripts,
		ProvisioningManage, DevicePosture, DeviceScan, DeviceMoveSharedLogin, TerminalUse,
	},
}

// groupScoped actions are limited to the actor's groups unless admin.
var groupScoped = map[string]bool{
	DeviceRead: true, DeviceUpdate: true, DeviceConnect: true, DeviceDelete: true, DeviceCertificates: true, DevicePasskeyLogin: true, DevicePosture: true, DeviceScan: true, DeviceMoveSharedLogin: true,
	EnrollmentCreate: true, EnrollmentRead: true, EnrollmentDelete: true,
	TasksRead: true, TasksRun: true,
}

// Actor is the authenticated principal.
type Actor struct {
	UserID   string
	Email    string
	Name     string
	Role     string
	GroupIDs []string
}

// ActorOf is the actor for user u (its group list copied).
func ActorOf(u *model.User) *Actor {
	return &Actor{UserID: u.ID, Email: u.Email, Name: u.DisplayName, Role: u.Role, GroupIDs: append([]string{}, u.GroupIDs...)}
}

// Session rules (not role grants): joining a session is decided ONLY by
// ownership and the owner's share — no role, including admin, can join
// someone else's session. Admins may see every session and end any of them.

// CanJoinSession: the owner while they may still connect to the session's
// device (deviceGroupID; "" when the device is gone), or a user with a live
// share. A demoted owner, or one removed from the device's group, cannot rejoin.
func CanJoinSession(a *Actor, s *model.Session, deviceGroupID string, now time.Time) bool {
	if a.Anonymous() || s == nil || !s.EndedAt.IsZero() {
		return false
	}
	if s.UserID == a.UserID {
		return Can(a, DeviceConnect, Resource{GroupID: deviceGroupID})
	}
	return s.ActiveShare(a.UserID, now) != nil
}

// CanPasskeyLogin: whether a may sign in to d with a certificate (ADR-0012):
// device.connect, and unless the device's setting allows operators, the
// admin-only device.passkey_login too.
func CanPasskeyLogin(a *Actor, d *model.Device) bool {
	r := Resource{GroupID: d.GroupID}
	if !Can(a, DeviceConnect, r) {
		return false
	}
	switch d.LoginWho {
	case model.LoginWhoOperators:
		return true
	case model.LoginWhoAdmins:
		return Can(a, DevicePasskeyLogin, r)
	}
	return false
}

// CanSeeSession: owner, grantee, or anyone with session.read_all.
func CanSeeSession(a *Actor, s *model.Session, now time.Time) bool {
	if a.Anonymous() || s == nil {
		return false
	}
	return s.UserID == a.UserID || s.ActiveShare(a.UserID, now) != nil || Can(a, SessionReadAll, Any)
}

// CanEndSession: the owner or an admin (incident response; audited).
func CanEndSession(a *Actor, s *model.Session) bool {
	if a.Anonymous() || s == nil {
		return false
	}
	return (s.UserID == a.UserID && Can(a, SessionTerminate, Any)) || a.IsAdmin()
}

// CanShareSession: only the owner, with the share permission.
func CanShareSession(a *Actor, s *model.Session) bool {
	return !a.Anonymous() && s != nil && s.UserID == a.UserID && Can(a, SessionShare, Any) && s.EndedAt.IsZero()
}

// Anonymous reports whether there is no authenticated user.
func (a *Actor) Anonymous() bool { return a == nil || a.UserID == "" }

// IsAdmin reports whether the actor has the admin role.
func (a *Actor) IsAdmin() bool { return a != nil && a.Role == model.RoleAdmin }

// Resource is what an action targets. GroupID "" means global (not group-owned).
type Resource struct {
	GroupID string
	Global  bool // e.g. listing: scoping is applied by filtering, not denial
}

// Any is the resource for global actions (settings, users, audit…).
var Any = Resource{Global: true}

// Can decides. Deny by default.
func Can(a *Actor, action string, r Resource) bool {
	if a.Anonymous() {
		return false
	}
	if !slices.Contains(grants[a.Role], action) {
		return false
	}
	if a.IsAdmin() || !groupScoped[action] || r.Global {
		return true
	}
	return r.GroupID != "" && slices.Contains(a.GroupIDs, r.GroupID)
}

// Check is THE 403-vs-404 decision for a group-scoped resource. A resource
// the actor cannot see (no read on r: another group's) is notFound, so its
// existence is never revealed; one they can see but may not do action on is
// a 403 AUTH_FORBIDDEN; nil when allowed. Handlers and services use it instead
// of answering 404 for both.
func Check(a *Actor, read, action string, r Resource, notFound error) error {
	if !Can(a, read, r) {
		return notFound
	}
	if !Can(a, action, r) {
		return apierr.Forbidden(apierr.ForbiddenDetail)
	}
	return nil
}

// SeesGroup reports whether a list should include items of groupID.
func SeesGroup(a *Actor, groupID string) bool {
	if a.IsAdmin() {
		return true
	}
	return groupID != "" && slices.Contains(a.GroupIDs, groupID)
}

// Permissions lists the actions the actor's role grants (for UI gating).
func Permissions(a *Actor) []string {
	if a.Anonymous() {
		return nil
	}
	out := append([]string{}, grants[a.Role]...)
	sort.Strings(out)
	return out
}

// ValidRole reports whether r is a known role.
func ValidRole(r string) bool { _, ok := grants[r]; return ok }

type ctxKey struct{}

// WithActor attaches the actor to ctx.
func WithActor(ctx context.Context, a *Actor) context.Context {
	return context.WithValue(ctx, ctxKey{}, a)
}

// ActorFrom returns the actor on ctx, or nil.
func ActorFrom(ctx context.Context) *Actor {
	a, _ := ctx.Value(ctxKey{}).(*Actor)
	return a
}
