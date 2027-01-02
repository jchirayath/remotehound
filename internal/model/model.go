// Package model holds the persisted domain types. They are plain data: no
// behavior beyond small derived helpers, so the store can clone them by JSON
// round-trip and handlers can map them to response DTOs explicitly (SEC-10:
// no mass assignment — request bodies never decode straight into these).
package model

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Roles, lowest to highest privilege. The authz package owns what each may do.
const (
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleAdmin    = "admin"
)

// Device statuses. "online" is NOT a status: it is live presence from the
// tunnel server and is computed at read time.
const (
	DeviceActive   = "active"
	DeviceDisabled = "disabled"
)

// Device transports: how the device's tunnel was set up (ADR-0005).
const (
	TransportScript   = "ssh-r"        // bootstrap script + watchdog; sends `agent v1`
	TransportManual   = "ssh-manual"   // typed ssh with a key the person made; sends `hello v1`
	TransportAttended = "ssh-attended" // typed ssh with no key: one session, never logs in again
)

// Enrollment code modes (ADR-0005). "" is read as persistent.
const (
	EnrollModePersistent = "persistent" // the scripts, or ssh with a key
	EnrollModeAttended   = "attended"   // ssh with no key only
)

// Service kinds a device can expose through its tunnel.
const (
	ServiceSSH = "ssh"
	ServiceRDP = "rdp"
	ServiceVNC = "vnc"
)

// DefaultRemotePort is the conventional port for each service kind.
var DefaultRemotePort = map[string]int{ServiceSSH: 22, ServiceRDP: 3389, ServiceVNC: 5900}

// Meta is embedded in every record: identity, timestamps and the optimistic
// concurrency version that becomes the ETag (API-9).
type Meta struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Version   int       `json:"version"`
}

// ETag is the strong validator for If-Match.
func (m Meta) ETag() string { return `"` + strconv.Itoa(m.Version) + `"` }

// Touch bumps the version and update time; call on every mutation.
func (m *Meta) Touch(now time.Time) {
	m.Version++
	m.UpdatedAt = now
}

// Service is one protocol a device forwards. RemotePort is the port on the
// device and doubles as the identity the client uses in `-R port:localhost:port`.
// InternalPort is server-assigned and stable across reconnects.
type Service struct {
	Kind             string            `json:"kind"`
	RemotePort       int               `json:"remote_port"`
	InternalPort     int               `json:"internal_port"`
	Username         string            `json:"username,omitempty"`
	CredentialSealed string            `json:"credential_sealed,omitempty"` // AES-GCM, see core/secrets
	Options          map[string]string `json:"options,omitempty"`
	// RDP only: certificate checking for this device ("" = the server's
	// Settings, RDPCertVerify, RDPCertIgnore) and the pinned SHA-256 of its
	// certificate (lowercase hex pairs joined by ':', "" = none). Set by
	// admins only (PUT .../services/rdp/certificate), never by the options.
	CertMode        string `json:"cert_mode,omitempty"`
	CertFingerprint string `json:"cert_fingerprint,omitempty"`

	// Extra services only (Device.ExtraServices, ADR-0020): root on the device
	// added them (CLIENT_PROTOCOL §14) and a person decides. RemotePort is
	// the identity (10000–10999); the target is the device's own claim, and
	// the device, not the server, forwards to it. ID is fresh for every new
	// entry and every change of target, so nothing tied to an old target
	// (saved logins) carries over to a new one.
	ID         string     `json:"id,omitempty"`
	Name       string     `json:"name,omitempty"`
	TargetHost string     `json:"target_host,omitempty"`
	TargetPort int        `json:"target_port,omitempty"`
	State      string     `json:"state,omitempty"`
	DecidedBy  string     `json:"decided_by,omitempty"` // user ID
	DecidedAt  *time.Time `json:"decided_at,omitempty"`
	ReportedAt *time.Time `json:"reported_at,omitempty"` // first reported by the device
	// WebHost is the DNS label of an http/https service's own origin under
	// RH_SERVICE_DOMAIN (ADR-0020 §2): random, fixed for the service's life,
	// never derived from anything the device sends.
	WebHost string `json:"web_host,omitempty"`
	// Public: root on the device allows public links to this http/https
	// service (`remotehound-services add … --public`, svc= ":public",
	// ADR-0020 §5). The device's own word, updated in place on every report;
	// withdrawing it ends the service's links.
	Public bool `json:"public,omitempty"`
	// https only (ADR-0021 5b): the certificate remembered the first time the
	// page was reached (SHA-256 as lowercase aa:bb:…, like CertFingerprint),
	// a different one it presented since (until an admin accepts it), and an
	// admin's choice to accept any certificate. A pin (CertFingerprint) wins
	// over all of them. A new target is a new entry, so it starts over.
	CertSeen      string     `json:"cert_seen,omitempty"`
	CertSeenAt    *time.Time `json:"cert_seen_at,omitempty"`
	CertChanged   string     `json:"cert_changed,omitempty"`
	CertChangedAt *time.Time `json:"cert_changed_at,omitempty"`
	CertAny       bool       `json:"cert_any,omitempty"`
}

// Key names the service in API paths, saved logins and their sealing AAD:
// the kind for the primary SSH/RDP/VNC services (what it always was), the ID
// for an extra one.
func (s *Service) Key() string {
	if s.ID != "" {
		return s.ID
	}
	return s.Kind
}

// Extra-service states (ADR-0020).
const (
	ServiceWaiting  = "waiting"
	ServiceApproved = "approved"
	ServiceRefused  = "refused"
)

// Web kinds (ADR-0020 §2): served by the web-page proxy on their own origin,
// never through Guacamole. Only added services have them.
const (
	KindHTTP  = "http"
	KindHTTPS = "https"
)

// WebKind reports whether kind is served by the web-page proxy.
func WebKind(kind string) bool { return kind == KindHTTP || kind == KindHTTPS }

// Extra-service limits (CLIENT_PROTOCOL §14).
const (
	ExtraIdentityMin   = 10000
	ExtraIdentityMax   = 10999
	MaxExtraServices   = 16
	ExtraServicePrefix = "svc"
)

// ExtraIdentity reports whether port is in the extra-service identity range.
func ExtraIdentity(port int) bool { return port >= ExtraIdentityMin && port <= ExtraIdentityMax }

// LocalTarget reports whether an extra service forwards to the device itself.
func (s *Service) LocalTarget() bool { return s.TargetHost == "" || s.TargetHost == "localhost" }

// RDP certificate checking (Settings.RDPCertMode and Service.CertMode).
const (
	RDPCertIgnore  = "ignore"  // accept any certificate (the default; what servers before the setting did)
	RDPCertVerify  = "verify"  // accept a CA-valid certificate or the pinned fingerprint only
	RDPCertInherit = "inherit" // a device follows the server setting (stored as "")
)

// Device is one enrolled machine.
type Device struct {
	Meta
	Name           string    `json:"name"`
	GroupID        string    `json:"group_id"`
	OS             string    `json:"os"`
	OSVersion      string    `json:"os_version"`
	Hostname       string    `json:"hostname"`
	Status         string    `json:"status"`
	Transport      string    `json:"transport"`
	PublicKey      string    `json:"public_key"`
	KeyFingerprint string    `json:"key_fingerprint"`
	Services       []Service `json:"services"`
	// ExtraServices (ADR-0020): what root on the device added beyond SSH, RDP
	// and VNC, waiting, approved or refused. A field of its own, not part of
	// Services: an older binary drops it on its next write (a rollback loses
	// these services) instead of treating a waiting one as declared.
	ExtraServices []Service `json:"extra_services,omitempty"`
	ClientVersion string    `json:"client_version"`
	// InstallScope is how the enrollment script installed the tunnel, as the
	// script reported it: "system" (sudo / Administrator; starts at boot) or
	// "user" (one user's login only). Empty for scripts older than this field.
	InstallScope string `json:"install_scope,omitempty"`
	// InstallUser is the account a "user" install runs as.
	InstallUser string `json:"install_user,omitempty"`
	// Model and ConsoleUser are Mac facts from the tunnel (hw.model, the
	// account signed in at the screen at the last connect). Empty elsewhere.
	Model       string `json:"model,omitempty"`
	ConsoleUser string `json:"console_user,omitempty"`
	// Product and Serial: the machine's product name and serial number as a
	// macOS or Linux watchdog last reported them (unproven). The serial is
	// shown to admins only.
	Product string `json:"product,omitempty"`
	Serial  string `json:"serial,omitempty"`
	// InstallFetchedAt: a typed (ssh-manual) device fetched its install script
	// over SSH (`<id>+install`); only then may it rekey.
	InstallFetchedAt *time.Time `json:"install_fetched_at,omitempty"`
	// InstallRekeyedAt: the install script bound its fresh root-owned key in
	// place of the typed one; only then may its watchdog log in.
	InstallRekeyedAt *time.Time `json:"install_rekeyed_at,omitempty"`
	// ReinstallUntil: someone opened a reinstall in place (ADR-0019); until
	// then this device's own key may fetch the install script.
	ReinstallUntil *time.Time `json:"reinstall_until,omitempty"`
	// ReinstallFetchedAt: the device fetched the script in the open window; its
	// next tunnel connection closes the window early.
	ReinstallFetchedAt *time.Time `json:"reinstall_fetched_at,omitempty"`
	// AgentProtocol is the agent line version the watchdog last logged in
	// with (1 or 2; 0 = typed hello or never connected). TaskLevel is the task
	// level that line reported (ADR-0007: set on the device by root; "" = off).
	// TaskCap is the console's own limit: it can only lower the level.
	AgentProtocol int    `json:"agent_protocol,omitempty"`
	TaskLevel     string `json:"task_level,omitempty"`
	TaskCap       string `json:"task_cap,omitempty"`
	// SSH sign-in with certificates (ADR-0012). LoginAccount is the account
	// root on the device turned it on for ("" = off); LoginCAPublic and
	// LoginCASealed are this device's own CA, set and cleared together with
	// it. LoginWho is who may use it. LoginReported is the account the last
	// tunnel login said accepts the CA: a certificate is used only when it
	// equals LoginAccount.
	LoginAccount   string     `json:"login_account,omitempty"`
	LoginWho       string     `json:"login_who,omitempty"`
	LoginCAPublic  string     `json:"login_ca_public,omitempty"`
	LoginCASealed  string     `json:"login_ca_sealed,omitempty"`
	LoginEnabledAt *time.Time `json:"login_enabled_at,omitempty"`
	LoginReported  string     `json:"login_reported,omitempty"`
	// UpdateKeys is what the last tunnel login said about signed client updates
	// (ADR-0013): "off" (root turned them off), "none" (no key on the device),
	// key IDs joined by commas, or "" (a client before v7, or tasks off).
	UpdateKeys string    `json:"update_keys,omitempty"`
	LastSeenAt time.Time `json:"last_seen_at"`
	LastIP     string    `json:"last_ip"`
	// SeenAddrs: the addresses this device enrolled and connected from, at
	// most MaxSeenAddrs (least recently seen dropped first). A tunnel login
	// from an address not in it raises device.new_address.
	SeenAddrs    []SeenAddr `json:"seen_addrs,omitempty"`
	Notes        string     `json:"notes"`
	Tags         []string   `json:"tags"`
	Debug        bool       `json:"debug"`
	EnrollmentID string     `json:"enrollment_id"`
	// Online/offline alerts: NotifyOnline / NotifyOffline are the device's
	// two switches (off by default; device.update). OnlineAlertedAt /
	// OfflineAlertedAt are when the last notice of each kind went out, kept so
	// the per-device cooldown and the "already told" check survive a restart
	// (internal/presence). They are bookkeeping: writing them does not Touch.
	NotifyOnline     bool       `json:"notify_online,omitempty"`
	NotifyOffline    bool       `json:"notify_offline,omitempty"`
	OnlineAlertedAt  *time.Time `json:"online_alerted_at,omitempty"`
	OfflineAlertedAt *time.Time `json:"offline_alerted_at,omitempty"`
	// ProvisioningCodeID / ProvisioningLabel: the provisioning code this device
	// enrolled with (ADR-0011), the label copied at enrollment so it still shows
	// after the code is revoked. Empty for every other enrollment.
	ProvisioningCodeID string `json:"provisioning_code_id,omitempty"`
	ProvisioningLabel  string `json:"provisioning_label,omitempty"`
}

// Who may sign in with a certificate on a device (Device.LoginWho, ADR-0012).
const (
	LoginWhoOff       = "off"       // nobody: how the API names a device without a CA
	LoginWhoAdmins    = "admins"    // the default once the device turns it on
	LoginWhoOperators = "operators" // everyone who may connect to the device
)

var loginAccountRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,31}$`)

// LoginAccountAllowed reports whether name can be a certificate sign-in
// account: a short account name that is not root (the device itself refuses
// every UID 0 account).
func LoginAccountAllowed(name string) bool {
	return loginAccountRe.MatchString(name) && !strings.EqualFold(name, "root")
}

// ExtraSupported reports whether the device may offer services added on
// the device (ADR-0020): a system-wide script install, where only root (or,
// on Windows, SYSTEM and Administrators; client 8, ADR-0021 5e) holds the
// device key and writes services.conf.
func (d *Device) ExtraSupported() bool {
	return d.Transport == TransportScript && d.InstallScope == "system" && (d.OS == "macos" || d.OS == "linux" || d.OS == "windows")
}

// LoginSupported reports whether this device can have certificate sign-in at
// all: a system-wide script install on macOS or Linux.
func (d *Device) LoginSupported() bool {
	return d.Transport == TransportScript && d.InstallScope == "system" && (d.OS == "macos" || d.OS == "linux")
}

// LoginReady reports whether a certificate would be accepted now: the device
// turned it on, and its last tunnel login named the same account.
func (d *Device) LoginReady() bool {
	return d.LoginSupported() && d.LoginAccount != "" && d.LoginCASealed != "" && d.LoginReported == d.LoginAccount
}

// ClearLogin turns certificate sign-in off: without the CA key, nothing can
// sign for the device any more.
func (d *Device) ClearLogin() {
	d.LoginAccount, d.LoginWho, d.LoginCAPublic, d.LoginCASealed, d.LoginReported, d.LoginEnabledAt = "", "", "", "", "", nil
}

// MaxSeenAddrs bounds Device.SeenAddrs.
const MaxSeenAddrs = 20

// SeenAddr is one address a device came from. IPv6 addresses are matched by
// their /64 (privacy addresses rotate inside it); Addr is the latest one.
type SeenAddr struct {
	Addr      string    `json:"addr"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Connects  int       `json:"connects"`        // tunnel logins from it
	Enroll    bool      `json:"enrol,omitempty"` // the device enrolled from it
}

// Service returns a pointer to the device's service of the given kind, or nil.
func (d *Device) Service(kind string) *Service {
	for i := range d.Services {
		if d.Services[i].Kind == kind {
			return &d.Services[i]
		}
	}
	return nil
}

// ServiceByKey finds a primary service by kind or an extra one by ID (any
// state), or nil.
func (d *Device) ServiceByKey(key string) *Service {
	if s := d.Service(key); s != nil {
		return s
	}
	return d.ExtraService(key)
}

// ExtraService finds an extra service by ID, or nil.
func (d *Device) ExtraService(id string) *Service {
	if id == "" {
		return nil
	}
	for i := range d.ExtraServices {
		if d.ExtraServices[i].ID == id {
			return &d.ExtraServices[i]
		}
	}
	return nil
}

// ExtraByIdentity finds an extra service by its identity port, or nil.
func (d *Device) ExtraByIdentity(port int) *Service {
	for i := range d.ExtraServices {
		if d.ExtraServices[i].RemotePort == port {
			return &d.ExtraServices[i]
		}
	}
	return nil
}

// ServiceByRemotePort finds the service a client forward request refers to.
func (d *Device) ServiceByRemotePort(port int) *Service {
	for i := range d.Services {
		if d.Services[i].RemotePort == port {
			return &d.Services[i]
		}
	}
	return nil
}

// Enrollment is a one-time code. Only an HMAC of the code is stored.
type Enrollment struct {
	Meta
	CodeHash  string    `json:"code_hash"`
	CodeHint  string    `json:"code_hint"`
	Name      string    `json:"name"`
	GroupID   string    `json:"group_id"`
	ExpiresAt time.Time `json:"expires_at"`
	UsedAt    time.Time `json:"used_at"`
	DeviceID  string    `json:"device_id"`
	CreatedBy string    `json:"created_by"`
	// ExpectedOS: macos | linux | windows, or "" for any. A machine reporting
	// another OS is refused, and the code stays usable on the right machine.
	ExpectedOS string `json:"expected_os,omitempty"`
	// Mode: EnrollModePersistent ("" too) or EnrollModeAttended.
	Mode string `json:"mode,omitempty"`
}

// Attended reports whether the code is for an attended (keyless) session.
func (e *Enrollment) Attended() bool { return e.Mode == EnrollModeAttended }

// State reports open | used | expired at time now.
func (e *Enrollment) State(now time.Time) string {
	switch {
	case !e.UsedAt.IsZero():
		return "used"
	case now.After(e.ExpiresAt):
		return "expired"
	default:
		return "open"
	}
}

// ProvisioningCode is a reusable enrollment code for build scripts (ADR-0011):
// up to MaxUses enrollments into one group, of one machine type, until
// ExpiresAt. Only an HMAC of the code is stored, as for Enrollment.
type ProvisioningCode struct {
	Meta
	Label     string    `json:"label"`
	CodeHash  string    `json:"code_hash"`
	CodeHint  string    `json:"code_hint"` // the last 4 characters, for the creator
	GroupID   string    `json:"group_id"`
	OS        string    `json:"os"` // macos | linux | windows (never "any")
	MaxUses   int       `json:"max_uses"`
	Uses      int       `json:"uses"`
	ExpiresAt time.Time `json:"expires_at"`
	// TaskCap becomes Device.TaskCap of every device it enrolls: off or
	// catalog, never custom (ADR-0011). The device still sets its own level.
	TaskCap string `json:"task_cap"`
	// Replace: a successful enrollment deletes older, offline, active devices
	// that are the same machine (group, OS, hostname) and were enrolled with
	// this provisioning code or one since revoked.
	Replace bool `json:"replace"`
	// KeepNewest (0 = off, else 1–100): after a successful enrollment, active
	// offline devices this code enrolled into its group and OS beyond the
	// newest KeepNewest (by enrollment time) are deleted — never an online one
	// or one active in the last few minutes (ADR-0011 addendum).
	KeepNewest   int        `json:"keep_newest,omitempty"`
	CreatedBy    string     `json:"created_by"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	LastDeviceID string     `json:"last_device_id,omitempty"`
	LastAddr     string     `json:"last_addr,omitempty"`
}

// Provisioning code states.
const (
	ProvisionOpen    = "open"
	ProvisionUsedUp  = "used_up"
	ProvisionExpired = "expired"
)

// State reports open | used_up | expired at time now.
func (p *ProvisioningCode) State(now time.Time) string {
	switch {
	case now.After(p.ExpiresAt):
		return ProvisionExpired
	case p.Uses >= p.MaxUses:
		return ProvisionUsedUp
	default:
		return ProvisionOpen
	}
}

// Group scopes devices for operators and viewers.
type Group struct {
	Meta
	Name        string `json:"name"`
	Description string `json:"description"`
	Color       string `json:"color"`
}

// UserIdentity links a user to one sign-in provider account.
type UserIdentity struct {
	Provider string    `json:"provider"`
	Subject  string    `json:"subject"`
	Email    string    `json:"email"`
	LinkedAt time.Time `json:"linked_at"`
}

// User is an operator. A user may sign in with several linked identities
// (e.g. Microsoft at work and Google at home); each is provider-scoped.
type User struct {
	Meta
	Subject     string         `json:"subject,omitempty"` // legacy (schema 1); migrated into Identities
	Identities  []UserIdentity `json:"identities"`
	Email       string         `json:"email"`
	DisplayName string         `json:"display_name"`
	Role        string         `json:"role"`
	GroupIDs    []string       `json:"group_ids"`
	Disabled    bool           `json:"disabled"`
	LastLoginAt time.Time      `json:"last_login_at"`
	Theme       string         `json:"theme"`
	// NotifyOff: notification categories this user opted out of (ADR-0008;
	// only admins receive notifications). Empty = all of them.
	NotifyOff []string `json:"notify_off,omitempty"`
	// SessionGen invalidates every issued session cookie when bumped
	// (disable, role change, "sign out everywhere").
	SessionGen int `json:"session_gen"`
	// Terminal access (ADR-0020 §4, admins only): the SSH public keys this
	// person signs in to `<user ID>+jump` with, and until when their terminal
	// window is open (zero: closed). Outside the window no key signs in.
	SSHKeys       []UserSSHKey `json:"ssh_keys,omitempty"`
	TerminalUntil time.Time    `json:"terminal_until,omitzero"`
	// TerminalOpenedAt: when the window was last opened. A key added after it
	// signs in only once the window is opened again (with its own passkey).
	TerminalOpenedAt time.Time `json:"terminal_opened_at,omitzero"`
	// SSHCerts: jump certificates issued to this person (ADR-0021 5c) that
	// may still sign in: a certificate signs in only while its serial is
	// here. Expired ones are dropped at the next issue; closing the window,
	// signing out, an access change and a passkey reset drop them all.
	SSHCerts []UserSSHCert `json:"ssh_certs,omitempty"`
}

// UserSSHCert is one jump certificate (ADR-0021 5c): its serial and the
// fingerprint of the person's own key it signs. The certificate and the key
// are not kept; the private key never reached the server.
type UserSSHCert struct {
	ID          string    `json:"id"`
	Serial      string    `json:"serial"` // decimal, as in the audit trail and sshd logs
	Fingerprint string    `json:"fingerprint"`
	IssuedAt    time.Time `json:"issued_at"`
	ValidBefore time.Time `json:"valid_before"`
	// Window: the TerminalOpenedAt of the window it was issued in. It works
	// only in that window, so opening a new one before it expires does not
	// bring it back.
	Window time.Time `json:"window"`
}

// SSHCertPrefix starts a jump certificate's ID ("crt_…").
const SSHCertPrefix = "crt"

// MaxSSHCerts is how many live jump certificates one person may hold.
const MaxSSHCerts = 10

// LiveSSHCert returns the person's live jump certificate with serial, or nil.
func (u *User) LiveSSHCert(serial string, now time.Time) *UserSSHCert {
	for i := range u.SSHCerts {
		if c := &u.SSHCerts[i]; c.Serial == serial && u.CertUsable(*c, now) {
			return c
		}
	}
	return nil
}

// CertUsable: c has not expired and belongs to the window open now.
func (u *User) CertUsable(c UserSSHCert, now time.Time) bool {
	return now.Before(c.ValidBefore) && c.Window.Equal(u.TerminalOpenedAt)
}

// JumpCA is the server's CA for terminal-access certificates (ADR-0021 5c),
// made when the first one is issued. The private key is sealed (AAD
// "jump-ca"), like a device's login CA.
type JumpCA struct {
	Public    string    `json:"public"` // ssh-ed25519 AAAA…
	Sealed    string    `json:"sealed"`
	CreatedAt time.Time `json:"created_at"`
}

// KeyUsable reports whether k may sign in during the current window: it was
// added before the window was opened.
func (u *User) KeyUsable(k UserSSHKey) bool { return !k.AddedAt.After(u.TerminalOpenedAt) }

// UserSSHKey is one of a person's SSH public keys for terminal access.
type UserSSHKey struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	PublicKey   string    `json:"public_key"`  // authorized_keys line, comment dropped
	Fingerprint string    `json:"fingerprint"` // SHA256:…
	AddedAt     time.Time `json:"added_at"`
}

// TerminalOpen reports whether the person's terminal window is open at now.
func (u *User) TerminalOpen(now time.Time) bool {
	return !u.TerminalUntil.IsZero() && now.Before(u.TerminalUntil)
}

// MaxSSHKeys is how many SSH keys one person may add (ADR-0020 §4).
const MaxSSHKeys = 5

// HasIdentity reports whether provider:subject is linked to the user.
func (u *User) HasIdentity(provider, subject string) bool {
	for _, i := range u.Identities {
		if i.Provider == provider && i.Subject == subject {
			return true
		}
	}
	return false
}

// Share modes for joining another user's live session.
const (
	ShareView    = "view"
	ShareControl = "control"
)

// Share is the owner's grant letting another user join a live session.
type Share struct {
	UserID    string    `json:"user_id"`
	Mode      string    `json:"mode"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Session is one remote-desktop/terminal connection, observed at the tunnel
// listener — so it is true even if a browser misreports. UserID is the OWNER:
// only the owner can share it; only the owner and live grantees can join it.
type Session struct {
	Meta
	DeviceID      string    `json:"device_id"`
	Service       string    `json:"service"`
	UserID        string    `json:"user_id"`
	GuacConnID    string    `json:"guac_conn_id"` // Guacamole connection id, the target of "join"
	Shares        []Share   `json:"shares"`
	StartedAt     time.Time `json:"started_at"`
	EndedAt       time.Time `json:"ended_at"`
	BytesIn       int64     `json:"bytes_in"`
	BytesOut      int64     `json:"bytes_out"`
	ClientAddress string    `json:"client_address"`
	Recording     string    `json:"recording"`
	// Via: how the person reached the service: "" (the console), "web" (a
	// web page, ADR-0020 §2) or "terminal" (their own SSH client through the
	// jump login, §4).
	Via string `json:"via,omitempty"`
}

// Session.Via values.
const (
	ViaWeb      = "web"
	ViaTerminal = "terminal"
)

// ShareTTLMax is the longest a share lasts (the API's ttl_minutes maximum):
// no share on a session that ended earlier than this ago is still live.
const ShareTTLMax = 8 * time.Hour

// ShareRevocation is a share removed from an ENDED session. Ended sessions are
// kept unchanged in the history (internal/core/store), so the removal is kept
// in the live state instead and applied whenever an ended session is read
// (State.DropRevoked). Until is when the share would have expired anyway: the
// record is dropped after it.
type ShareRevocation struct {
	SessionID string    `json:"session_id"`
	UserID    string    `json:"user_id"`
	Until     time.Time `json:"until"`
}

// RevokeShare records that userID's share on the ended session is removed
// (once), and drops records whose share has expired.
func (st *State) RevokeShare(sessionID, userID string, until, now time.Time) {
	kept := st.ShareRevocations[:0]
	found := false
	for _, r := range st.ShareRevocations {
		if !now.Before(r.Until) {
			continue
		}
		if r.SessionID == sessionID && r.UserID == userID {
			found = true
		}
		kept = append(kept, r)
	}
	st.ShareRevocations = kept
	if !found && now.Before(until) {
		st.ShareRevocations = append(st.ShareRevocations, ShareRevocation{SessionID: sessionID, UserID: userID, Until: until})
	}
}

// DropRevoked removes from ss (an ended session read from the history) the
// shares revs revoke. Call it on a copy.
func DropRevoked(ss *Session, revs []ShareRevocation) {
	if len(revs) == 0 || len(ss.Shares) == 0 {
		return
	}
	kept := ss.Shares[:0]
	for _, sh := range ss.Shares {
		if !slices.ContainsFunc(revs, func(r ShareRevocation) bool { return r.SessionID == ss.ID && r.UserID == sh.UserID }) {
			kept = append(kept, sh)
		}
	}
	ss.Shares = kept
}

// ActiveShare returns the user's unexpired grant on the session, if any.
func (s *Session) ActiveShare(userID string, now time.Time) *Share {
	for i := range s.Shares {
		if s.Shares[i].UserID == userID && now.Before(s.Shares[i].ExpiresAt) {
			return &s.Shares[i]
		}
	}
	return nil
}

// Credential is one user's own login for one device service, sealed with
// AAD = user/device/service so it can only ever be opened for that user.
type Credential struct {
	Meta
	UserID   string `json:"user_id"`
	DeviceID string `json:"device_id"`
	Service  string `json:"service"`
	Username string `json:"username"`
	Sealed   string `json:"sealed"` // password, or the key's passphrase when SealedKey is set ("" = none)
	// SealedKey is an SSH private key (ssh only), sealed with AAD
	// credentialAAD(...)+"/key" so it cannot be swapped with the password.
	SealedKey string `json:"sealed_key,omitempty"`
}

// CredentialKey is the map key for a user's credential.
func CredentialKey(userID, deviceID, service string) string {
	return userID + "|" + deviceID + "|" + service
}

// FirewallEntry is one allowlisted address or range on the host firewall
// (ADR-0006). Its owner is a device (DeviceID), a group (GroupID), or neither
// (a named entry, admins only). Profiles name the helper's protected ports.
type FirewallEntry struct {
	Meta
	CIDR      string     `json:"cidr"` // canonical: "203.0.113.7/32", "2001:db8::/48"
	Profiles  []string   `json:"profiles"`
	DeviceID  string     `json:"device_id,omitempty"`
	GroupID   string     `json:"group_id,omitempty"`
	Label     string     `json:"label"`
	Note      string     `json:"note,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedBy string     `json:"created_by"`
}

// Expired reports whether the entry has passed its expiry.
func (e *FirewallEntry) Expired(now time.Time) bool {
	return e.ExpiresAt != nil && !now.Before(*e.ExpiresAt)
}

// KnockCredential lets a device (or a person/app, for a named credential)
// open its own address on the host firewall by knocking (ADR-0006). The
// secret is sealed (AAD = "knock/" + ID) and shown only once, at creation.
type KnockCredential struct {
	Meta
	DeviceID    string     `json:"device_id,omitempty"`
	Label       string     `json:"label"`
	Sealed      string     `json:"sealed"` // AES-GCM of the hex secret
	Profiles    []string   `json:"profiles"`
	OpenSeconds int        `json:"open_seconds"`
	CreatedBy   string     `json:"created_by"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	LastAddr    string     `json:"last_addr,omitempty"`
	// KnownAddrs: addresses it knocked from, oldest first, at most
	// MaxSeenAddrs. Only a knock from a new address is emailed.
	KnownAddrs []string `json:"known_addrs,omitempty"`
	// Auto: made at enrollment for the device's own watchdog (ADR-0006
	// auto-knock); replaced on the next enrollment, never shown as a command.
	Auto bool `json:"auto,omitempty"`
}

// KnockOpening is one address a successful knock opened, until ExpiresAt.
type KnockOpening struct {
	ID        string    `json:"id"`
	CredID    string    `json:"cred_id"`
	Addr      string    `json:"addr"`
	Profiles  []string  `json:"profiles"`
	OpenedAt  time.Time `json:"opened_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Ban reasons (FirewallBan.Reason).
const (
	BanTunnelAuth = "tunnel_auth"   // repeated failed tunnel logins (wrong key / unknown device / bad code)
	BanWrongCodes = "wrong_codes"   // repeated wrong enrollment codes
	BanKnockTCP   = "knock_and_tcp" // knock junk/throttling plus TCP-verified failures from the same address
)

// FirewallBan is one address banned on every protected port by the
// automatic bans (ADR-0006), until ExpiresAt. One record per address: a
// repeat offender's record is reused (Offenses counts the bans), and an
// expired record is kept for BanMemory so the next ban escalates.
type FirewallBan struct {
	ID        string    `json:"id"`
	Addr      string    `json:"addr"`
	Reason    string    `json:"reason"`
	Counts    string    `json:"counts"` // what tripped it, e.g. "12 failed tunnel logins in 10 min"
	Offenses  int       `json:"offences"`
	CreatedAt time.Time `json:"created_at"` // this ban
	ExpiresAt time.Time `json:"expires_at"`
}

// Active reports whether the ban applies at now.
func (b *FirewallBan) Active(now time.Time) bool { return now.Before(b.ExpiresAt) }

// Notification channel kinds and webhook formats (ADR-0008).
const (
	ChannelNtfy    = "ntfy"
	ChannelWebhook = "webhook"
	FormatSlack    = "slack"   // {"text": ...}
	FormatTeams    = "teams"   // MessageCard {"@type","summary","title","text"}
	FormatDiscord  = "discord" // {"content": ...}
)

// NotifyChannel is a push or chat channel admins added in Settings: ntfy (a
// topic URL and optional access token) or an incoming webhook (Slack, Teams,
// Discord). The URL and token are credentials: sealed (AAD
// "notify/<id>/url", "notify/<id>/token") and never returned by the API.
type NotifyChannel struct {
	Meta
	Kind        string     `json:"kind"`
	Format      string     `json:"format,omitempty"` // webhook only
	Label       string     `json:"label"`
	URLHost     string     `json:"url_host"` // for display: the host only
	URLSealed   string     `json:"url_sealed"`
	TokenSealed string     `json:"token_sealed,omitempty"`
	Categories  []string   `json:"categories,omitempty"` // empty = all
	CreatedBy   string     `json:"created_by"`
	LastTestAt  *time.Time `json:"last_test_at,omitempty"`
	LastTestOK  bool       `json:"last_test_ok,omitempty"`
}

// Task levels (ADR-0007), lowest first. The device sets its own; the server
// only stores it, caps it lower, and never sends above it.
const (
	TaskLevelOff     = "off"
	TaskLevelCatalog = "catalog"
	TaskLevelCustom  = "custom"
)

// TaskLevelRank orders levels ("" and unknown values rank as off).
func TaskLevelRank(l string) int {
	switch l {
	case TaskLevelCatalog:
		return 1
	case TaskLevelCustom:
		return 2
	}
	return 0
}

// Task run statuses. Pending, sent and running are open; the rest are final.
const (
	RunPending     = "pending"      // waiting for the device (online, eligible, under the concurrency cap)
	RunSent        = "sent"         // the `task <run-id>` line went out
	RunRunning     = "running"      // the device fetched it
	RunDone        = "done"         // exit 0
	RunFailed      = "failed"       // non-zero exit
	RunTimedOut    = "timed_out"    // the runner's watchdog killed it
	RunRefused     = "refused"      // the device refused (level, parameters, hash, OS)
	RunInterrupted = "interrupted"  // crash or reboot mid-run; not re-run
	RunExpired     = "expired"      // the deadline passed before it ran
	RunSkipped     = "skipped"      // a pre-check said no (reason in output)
	RunMissed      = "missed"       // the device did not come online within the window
	RunCanceled    = "cancelled"    // canceled before the device fetched it
	RunNotEligible = "not_eligible" // the device cannot run it (reason)
)

// RunFinal reports whether a run status is final.
func RunFinal(status string) bool {
	return status != RunPending && status != RunSent && status != RunRunning
}

// TaskTarget is what a schedule runs on, resolved at every occurrence:
// exactly one of DeviceIDs, SetID, GroupID or Tag.
type TaskTarget struct {
	DeviceIDs []string `json:"device_ids,omitempty"`
	SetID     string   `json:"set_id,omitempty"`
	GroupID   string   `json:"group_id,omitempty"`
	Tag       string   `json:"tag,omitempty"`
	// All: every device (only the health collection schedule, ADR-0010; the
	// API refuses it). Devices that cannot run the task get no run at all.
	All bool `json:"all,omitempty"`
}

// TaskWhen is a schedule's timing: once (At, nil = now), or daily / weekly at
// TimeOfDay ("15:04") in Timezone, within WindowMinutes.
type TaskWhen struct {
	Kind          string     `json:"kind"` // once | daily | weekly | every (server schedules only)
	At            *time.Time `json:"at,omitempty"`
	TimeOfDay     string     `json:"time_of_day,omitempty"`
	Weekday       int        `json:"weekday"`
	Timezone      string     `json:"timezone,omitempty"`
	WindowMinutes int        `json:"window_minutes"`
	EveryHours    int        `json:"every_hours,omitempty"` // Kind "every"
}

// TaskSchedule is a task definition (catalog task + parameters, or a custom
// script version) with its timing and target.
type TaskSchedule struct {
	Meta
	Name           string            `json:"name"`
	Task           string            `json:"task"`
	Params         map[string]string `json:"params"`
	ScriptID       string            `json:"script_id,omitempty"`
	ScriptVersion  int               `json:"script_version,omitempty"`
	Target         TaskTarget        `json:"target"`
	When           TaskWhen          `json:"when"`
	Concurrency    int               `json:"concurrency"`
	StopFailurePct int               `json:"stop_failure_pct"`
	Paused         bool              `json:"paused"`
	PausedReason   string            `json:"paused_reason,omitempty"`
	Finished       bool              `json:"finished"`
	NextRunAt      *time.Time        `json:"next_run_at,omitempty"`
	LastRunAt      *time.Time        `json:"last_run_at,omitempty"`
	// SealedSecret is the user.add password until its occurrence (AAD
	// "task/<id>"); each run then gets its own copy and this one is wiped.
	SealedSecret string `json:"sealed_secret,omitempty"`
	// ScopeGroups limits what the target resolves to: the creator's groups
	// when an operator made it (Settings tasks_operators_run); nil = admin.
	ScopeGroups []string `json:"scope_groups,omitempty"`
	CreatedBy   string   `json:"created_by"`
	// System names a schedule the server maintains itself ("health": the
	// daily system.inventory of ADR-0010). It is allowed while its Setting is
	// on, whoever created it, and cannot be paused or stopped from Tasks.
	System string `json:"system,omitempty"`
	// Rollout is the ClientRollout a SystemClientUpdate schedule belongs to.
	Rollout string `json:"rollout_id,omitempty"`
}

// SystemHealth is TaskSchedule.System of the health collection schedule.
const SystemHealth = "health"

// SystemPosture is TaskSchedule.System of the posture check schedule (ADR-0015).
const SystemPosture = "posture"

// SystemClientUpdate is TaskSchedule.System of a wave of an automatic client
// update rollout (ADR-0023): client.update on the devices of one wave, allowed
// only while the rollout (TaskSchedule.Rollout) runs and sends signed versions.
const SystemClientUpdate = "client_update"

// TaskEffective is the level the server may send to d: the lower of the
// level the device reported and the console's cap, and off for devices that
// have no runner (typed, attended, user-scope, agent v1) — ADR-0007. A
// Windows runner has no level custom (CLIENT_PROTOCOL §12.9), so a Windows
// device is capped at catalog whatever it reports.
func (d *Device) TaskEffective() string {
	if d.Status != DeviceActive || d.Transport != TransportScript || d.InstallScope != "system" || d.AgentProtocol < 2 {
		return TaskLevelOff
	}
	lvl := d.TaskLevel
	if TaskLevelRank(lvl) == 0 {
		return TaskLevelOff
	}
	if d.OS == "windows" && TaskLevelRank(lvl) > TaskLevelRank(TaskLevelCatalog) {
		lvl = TaskLevelCatalog
	}
	if d.TaskCap != "" && TaskLevelRank(d.TaskCap) < TaskLevelRank(lvl) {
		lvl = d.TaskCap
	}
	if TaskLevelRank(lvl) == 0 {
		return TaskLevelOff
	}
	return lvl
}

// TaskRun is one occurrence of a schedule on one device.
type TaskRun struct {
	Meta
	ScheduleID    string            `json:"schedule_id"`
	DeviceID      string            `json:"device_id"`
	GroupID       string            `json:"group_id"` // the device's group when the run was made (scoping if it is deleted)
	Task          string            `json:"task"`
	Params        map[string]string `json:"params"`
	ScriptID      string            `json:"script_id,omitempty"`
	ScriptVersion int               `json:"script_version,omitempty"`
	Status        string            `json:"status"`
	Reason        string            `json:"reason,omitempty"`
	Occurrence    time.Time         `json:"occurrence"`
	Deadline      time.Time         `json:"deadline"`
	SentAt        *time.Time        `json:"sent_at,omitempty"`
	FetchedAt     *time.Time        `json:"fetched_at,omitempty"`
	FinishedAt    *time.Time        `json:"finished_at,omitempty"`
	ExitCode      *int              `json:"exit_code,omitempty"`
	HasOutput     bool              `json:"has_output,omitempty"`
	Truncated     bool              `json:"output_truncated,omitempty"`
	RetryOf       string            `json:"retry_of,omitempty"`
	// SealedSecret: the user.add password (AAD = run ID), wiped once fetched.
	SealedSecret string `json:"sealed_secret,omitempty"`
}

// TaskScriptVersion is one immutable version of a custom script.
type TaskScriptVersion struct {
	Version    int       `json:"version"`
	Body       string    `json:"body"`
	SHA256     string    `json:"sha256"`
	Idempotent bool      `json:"idempotent"`
	CreatedAt  time.Time `json:"created_at"`
	CreatedBy  string    `json:"created_by"`
}

// TaskScript is an admin-written sh script (custom level only), versioned.
type TaskScript struct {
	Meta
	Name        string              `json:"name"`
	Description string              `json:"description"`
	Versions    []TaskScriptVersion `json:"versions"`
	CreatedBy   string              `json:"created_by"`
}

// TaskSet is a saved, named list of devices to target.
type TaskSet struct {
	Meta
	Name      string   `json:"name"`
	DeviceIDs []string `json:"device_ids"`
	CreatedBy string   `json:"created_by"`
}

// InventoryHistoryMax is how many inventories a device keeps (the latest included).
const InventoryHistoryMax = 10

// Inventory is one system.inventory result (CLIENT_PROTOCOL §12.7), as the
// server validated it: every fact is optional (nil / "" = the device could not
// tell), strings are allow-listed and short, numbers range-checked.
type Inventory struct {
	CollectedAt         time.Time  `json:"collected_at"`
	RunID               string     `json:"run_id"`
	OSName              string     `json:"os_name,omitempty"`
	OSVersion           string     `json:"os_version,omitempty"`
	OSBuild             string     `json:"os_build,omitempty"`
	UpdatesPending      *int       `json:"updates_pending,omitempty"`
	UpdatesSecurity     *int       `json:"updates_security,omitempty"`
	UpdatesMajor        *int       `json:"updates_major,omitempty"` // macOS: upgrades to a newer major version on offer (client v17)
	DiskTotalKB         *int64     `json:"disk_total_kb,omitempty"`
	DiskFreeKB          *int64     `json:"disk_free_kb,omitempty"`
	UptimeSeconds       *int64     `json:"uptime_seconds,omitempty"`
	BootAt              *time.Time `json:"boot_at,omitempty"`
	BatteryPresent      *bool      `json:"battery_present,omitempty"`
	BatteryPercent      *int       `json:"battery_percent,omitempty"`
	BatteryCycles       *int       `json:"battery_cycles,omitempty"`
	BatteryCondition    string     `json:"battery_condition,omitempty"`
	SleepACMinutes      *int       `json:"sleep_ac_minutes,omitempty"`
	SleepBatteryMinutes *int       `json:"sleep_battery_minutes,omitempty"`
	Encryption          string     `json:"encryption,omitempty"`     // on | off
	Firewall            string     `json:"firewall,omitempty"`       // on | off
	RemoteLogin         string     `json:"remote_login,omitempty"`   // on | off (macOS)
	ScreenSharing       string     `json:"screen_sharing,omitempty"` // on | off (macOS)
	// ProbeErrors names the probes that failed or timed out (e.g. "updates").
	ProbeErrors []string `json:"probe_errors,omitempty"`
	// Dropped names facts the server refused (out of range, bad characters).
	Dropped []string `json:"dropped,omitempty"`
}

// DeviceHealth is a device's inventory and its notification bookkeeping.
type DeviceHealth struct {
	DeviceID string      `json:"device_id"`
	Latest   *Inventory  `json:"latest,omitempty"`
	History  []Inventory `json:"history,omitempty"` // newest first, at most InventoryHistoryMax (Latest included)
	// SecuritySince: when security updates were first seen pending without a
	// clean inventory since (the "older than N days" rule).
	SecuritySince *time.Time `json:"security_since,omitempty"`
	// Critical: rules critical at the last evaluation (to tell "newly
	// critical"); Notified: rule -> when it last went to the notifier.
	Critical []string             `json:"critical,omitempty"`
	Notified map[string]time.Time `json:"notified,omitempty"`
	// Muted: rule -> a finding someone chose to stop seeing on this device. It
	// stays hidden while it is no worse than Level (health.Evaluate).
	Muted map[string]HealthMute `json:"muted,omitempty"`
}

// HealthMute is one muted health finding: the level it had, by whom, when.
type HealthMute struct {
	Level string    `json:"level"`
	By    string    `json:"by"`
	At    time.Time `json:"at"`
	Until time.Time `json:"until"` // the finding shows again after this
}

// PostureHistoryMax is how many posture reports a device keeps (the latest included).
const PostureHistoryMax = 10

// Posture states (ADR-0015). "" is clear.
const (
	PostureClear  = ""
	PostureAtRisk = "at_risk"
)

// PostureThreat is one detection the machine's own protection reported
// (CLIENT_PROTOCOL §12.13): a signature name, never a path.
type PostureThreat struct {
	Source   string     `json:"source"` // defender | xprotect | clamav
	Name     string     `json:"name"`
	State    string     `json:"state"` // active | failed | allowed | remediated | unknown
	Executed *bool      `json:"executed,omitempty"`
	Count    int        `json:"count,omitempty"`
	LastAt   *time.Time `json:"last_at,omitempty"`
}

// PostureReport is one security.posture result as the server validated it:
// every fact optional ("" / nil = the device could not tell).
type PostureReport struct {
	CollectedAt        time.Time       `json:"collected_at"`
	RunID              string          `json:"run_id"`
	WindowDays         *int            `json:"window_days,omitempty"`
	AVProduct          string          `json:"av_product,omitempty"`
	AVState            string          `json:"av_state,omitempty"` // on | off | passive | absent
	AVRealtime         string          `json:"av_realtime,omitempty"`
	AVTamper           string          `json:"av_tamper,omitempty"`
	AVSigVersion       string          `json:"av_sig_version,omitempty"`
	AVSigAgeHours      *int            `json:"av_sig_age_hours,omitempty"`
	QuickScanAgeHours  *int            `json:"quick_scan_age_hours,omitempty"`
	FullScanAgeHours   *int            `json:"full_scan_age_hours,omitempty"`
	Firewall           string          `json:"firewall,omitempty"` // on | partial | off
	Gatekeeper         string          `json:"gatekeeper,omitempty"`
	SIP                string          `json:"sip,omitempty"`
	Encryption         string          `json:"encryption,omitempty"`
	MacEnforce         string          `json:"mac_enforce,omitempty"` // enforcing | permissive | off (SELinux / AppArmor)
	XProtectVersion    string          `json:"xprotect_version,omitempty"`
	XPRLastRunHours    *int            `json:"xpr_last_run_hours,omitempty"`
	Clamd              string          `json:"clamd,omitempty"`
	LDPreload          string          `json:"ld_preload,omitempty"`
	RKHunterAgeHours   *int            `json:"rkhunter_age_hours,omitempty"`
	RKHunterWarnings   *int            `json:"rkhunter_warnings,omitempty"`
	ChkrootkitAgeHours *int            `json:"chkrootkit_age_hours,omitempty"`
	ChkrootkitInfected *int            `json:"chkrootkit_infected,omitempty"`
	ThreatsTotal       *int            `json:"threats_total,omitempty"`
	Threats            []PostureThreat `json:"threats,omitempty"`
	ProbeErrors        []string        `json:"probe_errors,omitempty"`
	Dropped            []string        `json:"dropped,omitempty"`
}

// PostureFinding is a reason a device is at risk: a detection (Threat set,
// Key identifies it for acknowledgment) or an admin's manual mark / a
// re-enrollment of a quarantined machine (Reason, no Threat).
type PostureFinding struct {
	Key    string         `json:"key"`
	Reason string         `json:"reason"` // threat | manual | reenrolled | more
	Threat *PostureThreat `json:"threat,omitempty"`
	Note   string         `json:"note,omitempty"`
	// More: the keys of the detections beyond the listed ones, which one
	// entry with reason "more" stands for. Clear acknowledges them too.
	More []string `json:"more,omitempty"`
}

// DevicePosture is a device's posture reports and quarantine state.
type DevicePosture struct {
	DeviceID string          `json:"device_id"`
	Latest   *PostureReport  `json:"latest,omitempty"`
	History  []PostureReport `json:"history,omitempty"` // newest first, at most PostureHistoryMax
	State    string          `json:"state,omitempty"`   // "" (clear) | at_risk
	Since    *time.Time      `json:"since,omitempty"`
	// Findings: what put the device at risk (and anything found since).
	Findings []PostureFinding `json:"findings,omitempty"`
	// Acked: finding keys an admin's Clear acknowledged; the same detection in
	// a later report does not quarantine again (at most 200, newest kept).
	Acked []string `json:"acked,omitempty"`
	// AckedAt: when each acknowledged detection that carries no time of its
	// own was acknowledged; those acknowledgments expire (posture.AckUntimedFor).
	AckedAt   map[string]time.Time `json:"acked_at,omitempty"`
	ClearedAt *time.Time           `json:"cleared_at,omitempty"`
	ClearedBy string               `json:"cleared_by,omitempty"`
}

// ScanHistoryMax is how many security.scan reports a device keeps (ADR-0025).
const ScanHistoryMax = 5

// ScanFinding is one finding of a security scan as the server validated it
// (CLIENT_PROTOCOL §12.15). Subject may name a person, an address or a file,
// so it is shown to admins only and never logged or audited.
type ScanFinding struct {
	ID       string     `json:"id"`
	Subject  string     `json:"subject"`
	Severity string     `json:"severity,omitempty"` // tool checks only; the others' is the server's table
	Count    int        `json:"count,omitempty"`
	LastAt   *time.Time `json:"last_at,omitempty"`
	New      bool       `json:"new,omitempty"` // not known before this report
}

// ScanOpen is a finding with the last report that had it.
type ScanOpen struct {
	ScanFinding
	SeenAt time.Time `json:"seen_at"`
	Level  int       `json:"level"`
}

// ScanRefusal is a report refused as a whole. Reason is the server's word,
// never text from the device.
type ScanRefusal struct {
	RunID     string    `json:"run_id"`
	At        time.Time `json:"at"`
	Level     int       `json:"level"`
	RunStatus string    `json:"run_status,omitempty"`
	Reason    string    `json:"reason"` // no_report | bad_head | two_heads | after_end | wrong_level
}

// ScanCover is how much of one area a scan looked at.
type ScanCover struct {
	Area   string `json:"area"`
	Status string `json:"status"` // ok | partial | unavailable | skipped
	Reason string `json:"reason,omitempty"`
}

// ScanTool is an approved tool a scan used.
type ScanTool struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

// ScanReport is one security.scan result.
type ScanReport struct {
	RunID       string        `json:"run_id"`
	CollectedAt time.Time     `json:"collected_at"`
	StartedAt   *time.Time    `json:"started_at,omitempty"`
	Level       int           `json:"level"`
	RunStatus   string        `json:"run_status,omitempty"` // failed | timed_out | interrupted; "" when the run finished
	WindowDays  int           `json:"window_days,omitempty"`
	Baseline    string        `json:"baseline,omitempty"` // new | known
	Tools       []ScanTool    `json:"tools,omitempty"`
	Coverage    []ScanCover   `json:"coverage"`
	Findings    []ScanFinding `json:"findings,omitempty"` // worst first
	LynisIndex  *int          `json:"lynis_index,omitempty"`
	Files       *int64        `json:"files,omitempty"`
	Capped      bool          `json:"capped,omitempty"`
	Ended       bool          `json:"ended,omitempty"` // its end line arrived
	Sent        int           `json:"-"`               // f lines that came, before the same finding twice became one; only while it is read
	Dropped     []string      `json:"dropped,omitempty"`
}

// DeviceScan is a device's security scan reports, newest first, at most
// ScanHistoryMax, and what follows from all of them: Open are findings of
// earlier reports that no later one looked for again, Resolved those the
// latest one showed to be gone. Refused is set while the last report that
// came was refused.
type DeviceScan struct {
	DeviceID string       `json:"device_id"`
	Reports  []ScanReport `json:"reports"`
	Open     []ScanOpen   `json:"open,omitempty"`
	Resolved []ScanOpen   `json:"resolved,omitempty"`
	Refused  *ScanRefusal `json:"refused,omitempty"`
	// MalwareClearedAt: when an admin last cleared the device's posture. A
	// malware finding seen before it is not carried over after it.
	MalwareClearedAt *time.Time `json:"malware_cleared_at,omitempty"`
}

// Settings is the runtime, UI-managed configuration singleton (ARCHITECTURE §8).
type Settings struct {
	Meta
	PublicURL              string            `json:"public_url"`
	SSHPublicHost          string            `json:"ssh_public_host"`
	SSHPublicPort          int               `json:"ssh_public_port"`
	EnrollmentTTLMinutes   int               `json:"enrollment_ttl_minutes"`
	ConnectTokenTTLSeconds int               `json:"connect_token_ttl_seconds"`
	RecordingEnabled       bool              `json:"recording_enabled"`
	RecordingRetentionDays int               `json:"recording_retention_days"`
	LogLevel               string            `json:"log_level"`
	SessionIdleMinutes     int               `json:"session_idle_minutes"`
	SessionAbsoluteHours   int               `json:"session_absolute_hours"`
	RolesClaim             string            `json:"roles_claim"`
	RolesMap               map[string]string `json:"roles_map"`
	DefaultGroupID         string            `json:"default_group_id"`
	VNCEnabled             bool              `json:"vnc_enabled"`
	ClientLogsEnabled      bool              `json:"client_logs_enabled"`
	// TerminalAccess (ADR-0020 §4): admins may add SSH keys, open a terminal
	// window and sign in as `<user ID>+jump` to reach approved services from
	// their own terminal. Off by default.
	TerminalAccess bool `json:"terminal_access"`
	// PublicLinks (ADR-0020 §5): people with device.update may share an
	// approved web service the device allows sharing, with anyone who has
	// the link, for 1 hour to 7 days. Off by default; turning it off ends
	// every link.
	PublicLinks          bool `json:"public_links"`
	AuditRetentionDays   int  `json:"audit_retention_days"`
	SessionRetentionDays int  `json:"session_retention_days"`
	// ConnectionRetentionDays: how long device connection history is kept (ADR-0016).
	ConnectionRetentionDays int `json:"connection_retention_days"`
	// StepUpPolicy (ADR-0009): when dangerous actions need a fresh passkey
	// assertion. "" (installs from before the feature) reads as "off".
	StepUpPolicy string `json:"step_up_policy"`
	// RDPCertMode: how Guacamole checks RDP certificates unless a device
	// overrides it: RDPCertIgnore or RDPCertVerify. "" (servers from before
	// the setting) reads as ignore, so an upgrade changes nothing.
	RDPCertMode string `json:"rdp_certs"`

	// Host firewall automation (ADR-0006). Off by default.
	// FirewallAutoAllowEnrollment: a device that enrolls gets an allowlist entry
	// for the address it enrolled from, on FirewallAutoAllowProfile, expiring
	// after FirewallAutoAllowDays.
	FirewallAutoAllowEnrollment bool   `json:"firewall_auto_allow_enrolment"`
	FirewallAutoAllowDays       int    `json:"firewall_auto_allow_days"`
	FirewallAutoAllowProfile    string `json:"firewall_auto_allow_profile"`
	// Automatic bans (fail2ban-like). Thresholds count per source address
	// in 10 minutes. FirewallBanAllowlisted: also ban addresses that are on
	// the allowlist or opened by a knock (off: they are never banned).
	// FirewallBanIgnoreKnocks: knock signals never contribute.
	FirewallAutoBan           bool `json:"firewall_auto_ban"`
	FirewallBanTunnelFailures int  `json:"firewall_ban_tunnel_failures"`
	FirewallBanWrongCodes     int  `json:"firewall_ban_wrong_codes"`
	FirewallBanMinutes        int  `json:"firewall_ban_minutes"`
	FirewallBanRepeatMinutes  int  `json:"firewall_ban_repeat_minutes"`
	FirewallBanAllowlisted    bool `json:"firewall_ban_allowlisted"`
	FirewallBanIgnoreKnocks   bool `json:"firewall_ban_ignore_knocks"`

	// TaskOutputRetentionDays: how long finished task runs and their output
	// are kept (ADR-0007). TasksOperatorsRun lets operators run catalog tasks
	// on their own groups' devices.
	TaskOutputRetentionDays int  `json:"task_output_retention_days"`
	TasksOperatorsRun       bool `json:"tasks_operators_run"`
	// Device health (ADR-0010). HealthCollect keeps a daily system.inventory
	// schedule on every eligible device (off by default). The thresholds feed
	// the health rules (a state written before them gets the defaults on load).
	HealthCollect            bool `json:"health_collect"`
	HealthOfflineWarnDays    int  `json:"health_offline_warn_days"`
	HealthOfflineCritDays    int  `json:"health_offline_crit_days"`
	HealthDiskWarnPct        int  `json:"health_disk_warn_pct"`
	HealthDiskCritPct        int  `json:"health_disk_crit_pct"`
	HealthUpdatesWarn        int  `json:"health_updates_warn"`
	HealthSecurityCritDays   int  `json:"health_security_crit_days"`
	HealthInventoryStaleDays int  `json:"health_inventory_stale_days"`
	// Device posture (ADR-0015). PostureCollect keeps a security.posture
	// schedule every PostureIntervalHours (1, 6 or 24) on every eligible
	// device (off by default). PostureIgnore: exact threat names that never
	// quarantine (shown as information instead).
	PostureCollect       bool     `json:"posture_collect"`
	PostureIntervalHours int      `json:"posture_interval_hours"`
	PostureIgnore        []string `json:"posture_ignore"`
	// Security scan (ADR-0025). SecurityScanLevel: the level of a scan started
	// without one (1, 2 or 3). SecurityScanTools: the approved tools a scan may
	// use; nil (never set) means all, an empty list none (secscan.Allowed).
	SecurityScanLevel int      `json:"security_scan_level"`
	SecurityScanTools []string `json:"security_scan_tools"`
	// Device online/offline alerts (internal/presence): "came online" only
	// after the device was offline at least AlertOnlineAfterMinutes; "went
	// offline" only once it stayed offline AlertOfflineAfterMinutes (also the
	// quiet period after a server start, while tunnels reconnect).
	AlertOnlineAfterMinutes  int `json:"alert_online_after_minutes"`
	AlertOfflineAfterMinutes int `json:"alert_offline_after_minutes"`
	// IP location (internal/geo): GeoEnabled downloads DB-IP's free Lite
	// databases monthly (the admin accepts their CC BY 4.0 license by turning
	// it on) and adds an approximate location to addresses in notifications;
	// GeoCity takes the city edition instead of the country one. Off by default.
	GeoEnabled bool `json:"geo_enabled"`
	GeoCity    bool `json:"geo_city"`
	// Country blocking (ADR-0014, internal/geoblock). GeoMode: off | monitor
	// (count what would be blocked) | enforce. GeoCountries: ISO 3166-1
	// alpha-2 codes, sorted, empty by default. GeoWeb applies the rule to the
	// console, API and enrollment as well as the tunnel. GeoKnockBypass lets a
	// correct knock from a blocked country open its address. "" GeoMode means
	// the fields predate this release (FillDefaults sets all three).
	GeoMode        string   `json:"geo_mode"`
	GeoCountries   []string `json:"geo_countries"`
	GeoWeb         bool     `json:"geo_web"`
	GeoKnockBypass bool     `json:"geo_knock_bypass"`
	// Per-address request limits on the public routes (enrollment script,
	// redeem) and on sign-in, per minute (ADR-0014; were fixed at 30 and 20).
	RateLimitPublicPerMinute int `json:"rate_limit_public_per_minute"`
	RateLimitLoginPerMinute  int `json:"rate_limit_login_per_minute"`
	// Kernel rules in rh-firewall (ADR-0014). GeoProfiles: the helper
	// profiles the country sets and the per-source limits apply to (empty =
	// the profile holding only the tunnel port). RateLimitMode: off | monitor
	// | enforce for the kernel limits (the web limits above always apply):
	// new tunnel connections per source per minute, open connections per
	// source, knock datagrams per source per second. "" RateLimitMode means
	// the fields predate this release (FillDefaults sets them).
	GeoProfiles                   []string `json:"geo_profiles"`
	RateLimitMode                 string   `json:"rate_limit_mode"`
	RateLimitTunnelNewPerMinute   int      `json:"rate_limit_tunnel_new_per_minute"`
	RateLimitTunnelConnsPerSource int      `json:"rate_limit_tunnel_conns_per_source"`
	RateLimitKnockPerSecond       int      `json:"rate_limit_knock_per_second"`

	// Signed client updates (ADR-0013, internal/clientupdate). "" reads as the
	// default (ClientKinds, ClientSigner). ClientUpdateKeys are the admin's own
	// public keys; SignedClients describes the uploaded versions, whose content
	// is in the blob store. None of it can change which keys an enrolled device
	// trusts. Both slices are replaced, never changed in place.
	ClientUpdatesOffer  bool              `json:"client_updates_offer"`
	ClientUpdatesKinds  string            `json:"client_updates_kinds"`
	ClientUpdatesSigner string            `json:"client_updates_signer"`
	ClientUpdateKeys    []ClientUpdateKey `json:"client_update_keys,omitempty"`
	SignedClients       []SignedClient    `json:"signed_clients,omitempty"`

	// Automatic client updates (ADR-0023, internal/rollout). Off by default.
	// While on (and the offer above is on), the server starts client.update
	// itself: the canary devices first, then, once they stayed healthy for
	// ClientUpdatesSoakHours, the rest ClientUpdatesBatch at a time. Only
	// signed versions, only at task level catalog. 0 reads as the default.
	ClientUpdatesAuto      bool     `json:"client_updates_auto"`
	ClientUpdatesCanaries  []string `json:"client_updates_canaries"`
	ClientUpdatesSoakHours int      `json:"client_updates_soak_hours"`
	ClientUpdatesBatch     int      `json:"client_updates_batch"`
}

// Bounds of the automatic client update settings (ADR-0023).
const (
	ClientSoakDefault = 24
	ClientSoakMax     = 168
	ClientBatchMax    = 50
	ClientBatchDef    = 3
	ClientCanariesMax = 10
)

// ClientSoak is ClientUpdatesSoakHours with its default.
func (s *Settings) ClientSoak() int {
	if s.ClientUpdatesSoakHours <= 0 {
		return ClientSoakDefault
	}
	return min(s.ClientUpdatesSoakHours, ClientSoakMax)
}

// ClientBatch is ClientUpdatesBatch with its default.
func (s *Settings) ClientBatch() int {
	if s.ClientUpdatesBatch <= 0 {
		return ClientBatchDef
	}
	return min(s.ClientUpdatesBatch, ClientBatchMax)
}

// Which signed client versions are offered, and whose.
const (
	ClientKindsReleases = "releases" // releases only
	ClientKindsUrgent   = "urgent"   // releases and urgent fixes (the default)
	ClientKindsAll      = "all"      // every signed version
	ClientSignerProject = "project"  // the project's releases (the default)
	ClientSignerOwn     = "own"      // signed with the admin's own key
)

// ClientKinds is ClientUpdatesKinds with its default.
func (s *Settings) ClientKinds() string {
	if s.ClientUpdatesKinds == "" {
		return ClientKindsUrgent
	}
	return s.ClientUpdatesKinds
}

// ClientSigner is ClientUpdatesSigner with its default.
func (s *Settings) ClientSigner() string {
	if s.ClientUpdatesSigner == "" {
		return ClientSignerProject
	}
	return s.ClientUpdatesSigner
}

// ClientUpdateKey is a public key that signs client versions.
type ClientUpdateKey struct {
	ID          string    `json:"id"`                   // as devices report it: 12 hex digits
	PublicKey   string    `json:"public_key,omitempty"` // "ssh-rsa AAAA…", no comment
	Fingerprint string    `json:"fingerprint"`
	AddedAt     time.Time `json:"added_at,omitzero"`
	AddedBy     string    `json:"added_by,omitempty"`
}

// SignedClient is a signed client version the server can send. One file holds
// the macOS and Linux client and, from ADR-0024, may hold the Windows client
// too: Windows describes that part. clientupdate.Offer gives a Windows device
// the Windows part as a SignedClient of its own, with OS "windows".
type SignedClient struct {
	ID             string    `json:"id"`
	Version        int       `json:"version"`
	Kind           string    `json:"kind"`
	Size           int       `json:"size"`
	KeyID          string    `json:"key_id"`    // the key that signed it
	TrustIDs       []string  `json:"trust_ids"` // the keys devices trust after it
	ManifestSHA256 string    `json:"manifest_sha256"`
	UploadedAt     time.Time `json:"uploaded_at,omitzero"`
	UploadedBy     string    `json:"uploaded_by,omitempty"`
	// OS is "windows" when this describes the Windows part of the file, "" for
	// the macOS and Linux part.
	OS      string               `json:"os,omitempty"`
	Windows *SignedClientWindows `json:"windows,omitempty"`
}

// SignedClientWindows is the Windows client in a signed file (ADR-0024). It
// names the same keys devices trust after it as the file's first manifest.
type SignedClientWindows struct {
	Version        int    `json:"version"`
	Kind           string `json:"kind"`
	Size           int    `json:"size"`
	KeyID          string `json:"key_id"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

// ForWindows is the Windows part of c as a version of its own, nil if c has none.
func (c *SignedClient) ForWindows() *SignedClient {
	if c.Windows == nil {
		return nil
	}
	w := *c
	w.OS, w.Windows = "windows", nil
	w.Version, w.Kind, w.Size, w.KeyID, w.ManifestSHA256 = c.Windows.Version, c.Windows.Kind, c.Windows.Size, c.Windows.KeyID, c.Windows.ManifestSHA256
	w.TrustIDs = slices.Clone(c.TrustIDs)
	return &w
}

// HealthDefaults fills the health thresholds that are 0 (an older state).
func (s *Settings) HealthDefaults() {
	def := func(p *int, v int) {
		if *p <= 0 {
			*p = v
		}
	}
	def(&s.HealthOfflineWarnDays, 7)
	def(&s.HealthOfflineCritDays, 30)
	def(&s.HealthDiskWarnPct, 10)
	def(&s.HealthDiskCritPct, 5)
	def(&s.HealthUpdatesWarn, 20)
	def(&s.HealthSecurityCritDays, 14)
	def(&s.HealthInventoryStaleDays, 3)
	def(&s.PostureIntervalHours, 6)
	def(&s.SecurityScanLevel, 1)
	if s.PostureIgnore == nil {
		s.PostureIgnore = []string{}
	}
}

// Step-up policies (ADR-0009).
const (
	StepUpOff      = "off"      // never asked
	StepUpAdmins   = "admins"   // admins with a passkey are asked; admins without one are reminded
	StepUpRequired = "required" // everyone doing a dangerous action needs a passkey and is asked
)

// RDPCerts returns the effective server-wide RDP certificate mode ("" reads as ignore).
func (s Settings) RDPCerts() string {
	if s.RDPCertMode == RDPCertVerify {
		return RDPCertVerify
	}
	return RDPCertIgnore
}

// RDPCertsFor is the mode a service uses: its own override, else the server's.
func (s Settings) RDPCertsFor(svc *Service) string {
	if svc != nil && (svc.CertMode == RDPCertVerify || svc.CertMode == RDPCertIgnore) {
		return svc.CertMode
	}
	return s.RDPCerts()
}

// StepUp returns the effective policy ("" reads as off).
func (s Settings) StepUp() string {
	switch s.StepUpPolicy {
	case StepUpAdmins, StepUpRequired:
		return s.StepUpPolicy
	}
	return StepUpOff
}

// FillDefaults sets settings added after a state file was created (zero in
// it) to their defaults. Reports whether anything changed.
func (s *Settings) FillDefaults() bool {
	changed := false
	if s.FirewallAutoAllowDays == 0 {
		s.FirewallAutoAllowDays, changed = 30, true
	}
	if s.FirewallAutoAllowProfile == "" {
		s.FirewallAutoAllowProfile, changed = "tunnel", true
	}
	for _, f := range []struct {
		p *int
		v int
	}{{&s.FirewallBanTunnelFailures, 10}, {&s.FirewallBanWrongCodes, 10}, {&s.FirewallBanMinutes, 60}, {&s.FirewallBanRepeatMinutes, 1440},
		{&s.ConnectionRetentionDays, 90}, {&s.AlertOnlineAfterMinutes, 5}, {&s.AlertOfflineAfterMinutes, 10},
		{&s.RateLimitPublicPerMinute, 30}, {&s.RateLimitLoginPerMinute, 20},
		{&s.RateLimitTunnelNewPerMinute, 120}, {&s.RateLimitTunnelConnsPerSource, 64}, {&s.RateLimitKnockPerSecond, 10},
		{&s.ClientUpdatesSoakHours, ClientSoakDefault}, {&s.ClientUpdatesBatch, ClientBatchDef}} {
		if *f.p == 0 {
			*f.p, changed = f.v, true
		}
	}
	if s.GeoMode == "" {
		s.GeoMode, s.GeoWeb, s.GeoKnockBypass, changed = GeoOff, true, true, true
	}
	if s.GeoCountries == nil {
		s.GeoCountries, changed = []string{}, true
	}
	if s.GeoProfiles == nil {
		s.GeoProfiles, changed = []string{}, true
	}
	if s.ClientUpdatesCanaries == nil {
		s.ClientUpdatesCanaries, changed = []string{}, true
	}
	if s.RateLimitMode == "" {
		s.RateLimitMode, changed = GeoOff, true
	}
	return changed
}

// Country blocking modes (Settings.GeoMode).
const (
	GeoOff     = "off"
	GeoMonitor = "monitor"
	GeoEnforce = "enforce"
)

// DefaultSettings are applied on first boot; every value is editable in the UI.
func DefaultSettings(publicURL, sshHost string, sshPort int) Settings {
	st := Settings{
		Meta:                    Meta{ID: "settings", Version: 1},
		PublicURL:               publicURL,
		SSHPublicHost:           sshHost,
		SSHPublicPort:           sshPort,
		EnrollmentTTLMinutes:    15,
		ConnectTokenTTLSeconds:  60,
		RecordingEnabled:        false,
		RecordingRetentionDays:  30,
		LogLevel:                "INFO",
		SessionIdleMinutes:      30,
		SessionAbsoluteHours:    12,
		RolesClaim:              "groups",
		RolesMap:                map[string]string{},
		VNCEnabled:              true,
		ClientLogsEnabled:       true,
		AuditRetentionDays:      365,
		SessionRetentionDays:    90,
		TaskOutputRetentionDays: 90,
		StepUpPolicy:            StepUpAdmins, // new installs; existing ones stay off until an admin opts in
	}
	st.FillDefaults()
	st.HealthDefaults()
	return st
}

// Passkey is one WebAuthn credential a user registered (ADR-0009). Only the
// public key is stored; attestation is never verified, so AAGUID is the
// authenticator's own claim and for display only.
type Passkey struct {
	Meta
	UserID       string     `json:"user_id"`
	CredentialID string     `json:"credential_id"` // base64url, no padding
	PublicKey    string     `json:"public_key"`    // base64url COSE_Key
	Alg          int64      `json:"alg"`
	SignCount    uint32     `json:"sign_count"`
	Transports   []string   `json:"transports,omitempty"`
	Name         string     `json:"name"`
	AAGUID       string     `json:"aaguid"` // 8-4-4-4-12 hex
	RPID         string     `json:"rp_id"`  // the RP ID it was registered for
	BackedUp     bool       `json:"backed_up,omitempty"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
}

// State is the whole persisted document (see core/store).
type State struct {
	SchemaVersion int                    `json:"schema_version"`
	Devices       map[string]*Device     `json:"devices"`
	Enrollments   map[string]*Enrollment `json:"enrollments"`
	Groups        map[string]*Group      `json:"groups"`
	Users         map[string]*User       `json:"users"`
	Sessions      map[string]*Session    `json:"sessions"`
	Credentials   map[string]*Credential `json:"credentials"`
	// FirewallEntries: the host firewall allowlist (ADR-0006). Added without a
	// schema bump: older binaries start fine, but their next write drops this
	// field, so a rollback past this version loses the allowlist (RUNBOOK).
	FirewallEntries map[string]*FirewallEntry   `json:"firewall_entries"`
	KnockCreds      map[string]*KnockCredential `json:"knock_credentials"`
	// JumpCA signs terminal-access certificates (ADR-0021 5c); nil until the
	// first is issued.
	JumpCA        *JumpCA                  `json:"jump_ca,omitempty"`
	KnockOpenings map[string]*KnockOpening `json:"knock_openings"`
	// Passkeys (ADR-0009), keyed by Passkey.ID. Added without a schema bump,
	// like FirewallEntries (an older binary's next write drops them).
	Passkeys map[string]*Passkey `json:"passkeys"`
	// StepUpRecoveries: SHA-256 (hex) of each RH_STEPUP_RECOVERY value already
	// used, so one value turns step-up off for one start only.
	StepUpRecoveries []string                  `json:"step_up_recoveries,omitempty"`
	FirewallBans     map[string]*FirewallBan   `json:"firewall_bans"`
	NotifyChannels   map[string]*NotifyChannel `json:"notify_channels"`
	// Device tasks (ADR-0007), added like the firewall maps (no schema bump).
	TaskSchedules map[string]*TaskSchedule `json:"task_schedules"`
	TaskRuns      map[string]*TaskRun      `json:"task_runs"`
	TaskScripts   map[string]*TaskScript   `json:"task_scripts"`
	TaskSets      map[string]*TaskSet      `json:"task_sets"`
	// DeviceHealth: per device, the latest system.inventory and its history
	// (ADR-0010), keyed by device ID; added like the task maps (no schema bump).
	DeviceHealth map[string]*DeviceHealth `json:"device_health"`
	// DevicePosture: per device, posture reports and quarantine (ADR-0015).
	DevicePosture map[string]*DevicePosture `json:"device_posture"`
	// DeviceScans: per device, its last security scan reports (ADR-0025).
	DeviceScans map[string]*DeviceScan `json:"device_scans"`
	// ProvisioningCodes (ADR-0011), keyed by ID; added like the task maps.
	ProvisioningCodes map[string]*ProvisioningCode `json:"provisioning_codes"`
	// SignIns: the sign-in ledger (ADR-0018). Nil until the first start of a
	// version that keeps it (or after an older binary dropped it).
	SignIns *SignInLedger `json:"sign_ins,omitempty"`
	// LastStart: version and configuration fingerprint of the previous start
	// (ADR-0018), compared at each start.
	LastStart *StartRecord `json:"last_start,omitempty"`
	// HistoryHead: the MAC of the newest line of history.jsonl when this
	// state was written (internal/core/store, history.go), so cutting the
	// newest records off the history shows. Set by the store on every write;
	// an older version drops it, and an empty head checks the chain only.
	HistoryHead string `json:"history_head,omitempty"`
	// HistoryStart: the previous MAC history.jsonl's first line must carry
	// ("" until retention dropped a line), so removing the oldest records
	// shows. HistoryStartNext: the start a prune is about to make, written
	// before its rename and cleared after it. HistoryStartKnown tells "never
	// pruned" (known, empty start) from "never recorded" (a state written
	// before the start was, or by an older version, which drops these): an
	// unknown start is taken from the first line once, when it checks out.
	HistoryStart      string `json:"history_start,omitempty"`
	HistoryStartNext  string `json:"history_start_next,omitempty"`
	HistoryStartKnown bool   `json:"history_start_known,omitempty"`
	// ShareRevocations: shares removed from ended sessions (ShareRevocation).
	ShareRevocations []ShareRevocation `json:"share_revocations,omitempty"`
	Settings         Settings          `json:"settings"`
	// PublicLinks (ADR-0020 §5), keyed by PublicLink.ID; added like the task
	// maps (no schema bump). Ended links are kept for the audit trail until
	// PublicLinkKeep has passed.
	PublicLinks map[string]*PublicLink `json:"public_links"`
	// ClientRollouts: automatic client update rollouts (ADR-0023), at most
	// RolloutsKept, oldest first; added without a schema bump (an older
	// binary drops them, and it does not start updates by itself).
	ClientRollouts []*ClientRollout `json:"client_rollouts,omitempty"`
}

// Phases of a ClientRollout.
const (
	RolloutCanary  = "canary"  // the canary devices get the version
	RolloutSoak    = "soak"    // the canaries run it for the soak time
	RolloutBatches = "batches" // the rest, a batch at a time
	RolloutDone    = "done"    // every device that takes it has it
	RolloutEnded   = "ended"   // a newer version replaced it, or it is no longer offered
)

// States of a device in a rollout (RolloutDevice.Status).
const (
	RolloutUpdating = "updating" // its run is waiting or on the device
	RolloutUpdated  = "done"
	RolloutFailed   = "failed"
	RolloutSkipped  = "skipped" // its run was canceled by someone, or the device skipped it
)

// RolloutsKept bounds State.ClientRollouts (finished ones are dropped first).
const RolloutsKept = 10

// ClientRollout is one signed client version going out by itself (ADR-0023),
// keyed by the version's manifest: one per OS line and version.
type ClientRollout struct {
	ID             string    `json:"id"` // rol_ + the first 16 hex digits of the manifest's SHA-256
	Version        int       `json:"version"`
	Kind           string    `json:"kind"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	SignedClientID string    `json:"signed_client_id"`
	KeyID          string    `json:"key_id"`
	OS             []string  `json:"os"` // the systems of the devices it was started for (its line)
	Phase          string    `json:"phase"`
	StartedAt      time.Time `json:"started_at"`
	// SoakFrom: when the last canary finished; the soak ends the soak hours
	// of Settings later (so a changed setting applies to a running soak).
	SoakFrom     *time.Time      `json:"soak_from,omitempty"`
	Batch        int             `json:"batch"` // batches started
	Paused       bool            `json:"paused"`
	PausedReason string          `json:"paused_reason,omitempty"`
	PausedAt     *time.Time      `json:"paused_at,omitempty"`
	PausedBy     string          `json:"paused_by,omitempty"` // "system" or the admin's email
	DoneAt       *time.Time      `json:"done_at,omitempty"`
	EndedAt      *time.Time      `json:"ended_at,omitempty"`
	EndReason    string          `json:"end_reason,omitempty"`
	Devices      []RolloutDevice `json:"devices"`
}

// RolloutDevice is a device the rollout started an update on.
type RolloutDevice struct {
	DeviceID   string     `json:"device_id"`
	Canary     bool       `json:"canary,omitempty"`
	Batch      int        `json:"batch,omitempty"` // 0: a canary
	ScheduleID string     `json:"schedule_id,omitempty"`
	Status     string     `json:"status"`
	Reason     string     `json:"reason,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// Running reports whether the rollout may start updates now.
func (r *ClientRollout) Running() bool { return r.Phase != RolloutEnded && !r.Paused }

// Rollout finds a rollout by ID (nil: none).
func (st *State) Rollout(id string) *ClientRollout {
	for _, r := range st.ClientRollouts {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// PublicLink shares one approved web service with anyone who has its
// address, until it expires or is revoked (ADR-0020 §5).
type PublicLink struct {
	ID        string `json:"id"` // pub_…
	DeviceID  string `json:"device_id"`
	ServiceID string `json:"service_id"`
	Host      string `json:"host"` // its own DNS label under RH_SERVICE_DOMAIN (12 characters, random)
	// KeyHash: SHA-256 (hex) of the link's key. The key itself is shown once,
	// to the person who made the link, and never stored.
	KeyHash   string    `json:"key_hash"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	EndedAt   time.Time `json:"ended_at,omitzero"`
	EndedBy   string    `json:"ended_by,omitempty"` // user ID when revoked
	EndReason string    `json:"end_reason,omitempty"`
	BytesIn   int64     `json:"bytes_in,omitempty"`
	BytesOut  int64     `json:"bytes_out,omitempty"`
}

// Public link limits (ADR-0020 §5).
const (
	PublicLinkPrefix     = "pub"
	PublicLinkMaxHours   = 168
	PublicLinkDefHours   = 24
	PublicLinksPerSvc    = 5
	PublicLinksPerServer = 50
	PublicLinkKeep       = 30 * 24 * time.Hour
)

// Live reports whether the link has not ended or expired at now (the
// service, device and setting are checked separately).
func (l *PublicLink) Live(now time.Time) bool { return l.EndedAt.IsZero() && now.Before(l.ExpiresAt) }

// SignInLedger records the session cookies RemoteHound issued (ADR-0018), so a
// correctly signed cookie it never issued (RH_SECRET_KEY misused) is refused.
// Cookies issued before Since cannot be checked and are accepted until they
// expire. Keyed by a hash of the session ID: the ID itself is never stored.
type SignInLedger struct {
	Since   time.Time         `json:"since"`
	Entries map[string]SignIn `json:"entries"`
	// Evicted: per user, the issue time of the newest session dropped to keep
	// that user within their cap. Their sessions issued up to then are ended,
	// not forged.
	Evicted map[string]time.Time `json:"evicted,omitempty"`
	// RestoredAt: the start that found the state restored, recovered or edited
	// (ADR-0018). Sessions issued before it that the ledger lacks were lost
	// with the restore: refused, not signaled as forged.
	RestoredAt time.Time `json:"restored_at,omitempty"`
}

// SignIn is one issued session.
type SignIn struct {
	UserID   string    `json:"user_id"`
	IssuedAt time.Time `json:"issued_at"`
}

// StartRecord is what a start looked like (ADR-0018): the version and, per
// environment key, a keyed fingerprint of its value (never the value).
type StartRecord struct {
	At      time.Time         `json:"at"`
	Version string            `json:"version"`
	Config  map[string]string `json:"config"`
}

// CurrentSchemaVersion is bumped with a migration in core/store.
const CurrentSchemaVersion = 2

// NewState returns an empty state with initialized maps.
func NewState() *State {
	return &State{
		SchemaVersion:   CurrentSchemaVersion,
		Devices:         map[string]*Device{},
		Enrollments:     map[string]*Enrollment{},
		Groups:          map[string]*Group{},
		Users:           map[string]*User{},
		Sessions:        map[string]*Session{},
		Credentials:     map[string]*Credential{},
		FirewallEntries: map[string]*FirewallEntry{},
		KnockCreds:      map[string]*KnockCredential{},
		KnockOpenings:   map[string]*KnockOpening{},
		Passkeys:        map[string]*Passkey{},
		FirewallBans:    map[string]*FirewallBan{},
		NotifyChannels:  map[string]*NotifyChannel{},
		TaskSchedules:   map[string]*TaskSchedule{},
		TaskRuns:        map[string]*TaskRun{},
		TaskScripts:     map[string]*TaskScript{},
		TaskSets:        map[string]*TaskSet{},
		DeviceHealth:    map[string]*DeviceHealth{},
		DevicePosture:   map[string]*DevicePosture{},
		DeviceScans:     map[string]*DeviceScan{},

		ProvisioningCodes: map[string]*ProvisioningCode{},
	}
}
