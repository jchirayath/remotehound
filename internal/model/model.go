// Package model holds the persisted domain types. They are plain data: no
// behaviour beyond small derived helpers, so the store can clone them by JSON
// round-trip and handlers can map them to response DTOs explicitly (SEC-10:
// no mass assignment — request bodies never decode straight into these).
package model

import (
	"strconv"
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

// Enrolment code modes (ADR-0005). "" is read as persistent.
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
}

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
	ClientVersion  string    `json:"client_version"`
	// InstallScope is how the enrolment script installed the tunnel, as the
	// script reported it: "system" (sudo / Administrator; starts at boot) or
	// "user" (one user's login only). Empty for scripts older than this field.
	InstallScope string `json:"install_scope,omitempty"`
	// InstallUser is the account a "user" install runs as.
	InstallUser string `json:"install_user,omitempty"`
	// Model and ConsoleUser are Mac facts from the tunnel (hw.model, the
	// account signed in at the screen at the last connect). Empty elsewhere.
	Model       string `json:"model,omitempty"`
	ConsoleUser string `json:"console_user,omitempty"`
	// InstallFetchedAt: a typed (ssh-manual) device fetched its install script
	// over SSH (`<id>+install`); only then may it rekey.
	InstallFetchedAt *time.Time `json:"install_fetched_at,omitempty"`
	// InstallRekeyedAt: the install script bound its fresh root-owned key in
	// place of the typed one; only then may its watchdog log in.
	InstallRekeyedAt *time.Time `json:"install_rekeyed_at,omitempty"`
	LastSeenAt       time.Time  `json:"last_seen_at"`
	LastIP           string     `json:"last_ip"`
	// SeenAddrs: the addresses this device enrolled and connected from, at
	// most MaxSeenAddrs (least recently seen dropped first). A tunnel login
	// from an address not in it raises device.new_address.
	SeenAddrs    []SeenAddr `json:"seen_addrs,omitempty"`
	Notes        string     `json:"notes"`
	Tags         []string   `json:"tags"`
	Debug        bool       `json:"debug"`
	EnrollmentID string     `json:"enrollment_id"`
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
	Enrol     bool      `json:"enrol,omitempty"` // the device enrolled from it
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
}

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
	// Auto: made at enrolment for the device's own watchdog (ADR-0006
	// auto-knock); replaced on the next enrolment, never shown as a command.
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
	BanWrongCodes = "wrong_codes"   // repeated wrong enrolment codes
	BanKnockTCP   = "knock_and_tcp" // knock junk/throttling plus TCP-verified failures from the same address
)

// FirewallBan is one address banned on every protected port by the
// automatic bans (ADR-0006), until ExpiresAt. One record per address: a
// repeat offender's record is reused (Offences counts the bans), and an
// expired record is kept for BanMemory so the next ban escalates.
type FirewallBan struct {
	ID        string    `json:"id"`
	Addr      string    `json:"addr"`
	Reason    string    `json:"reason"`
	Counts    string    `json:"counts"` // what tripped it, e.g. "12 failed tunnel logins in 10 min"
	Offences  int       `json:"offences"`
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
	AuditRetentionDays     int               `json:"audit_retention_days"`
	SessionRetentionDays   int               `json:"session_retention_days"`
	// StepUpPolicy (ADR-0009): when dangerous actions need a fresh passkey
	// assertion. "" (installs from before the feature) reads as "off".
	StepUpPolicy string `json:"step_up_policy"`

	// Host firewall automation (ADR-0006). Off by default.
	// FirewallAutoAllowEnrolment: a device that enrols gets an allowlist entry
	// for the address it enrolled from, on FirewallAutoAllowProfile, expiring
	// after FirewallAutoAllowDays.
	FirewallAutoAllowEnrolment bool   `json:"firewall_auto_allow_enrolment"`
	FirewallAutoAllowDays      int    `json:"firewall_auto_allow_days"`
	FirewallAutoAllowProfile   string `json:"firewall_auto_allow_profile"`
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
}

// Step-up policies (ADR-0009).
const (
	StepUpOff      = "off"      // never asked
	StepUpAdmins   = "admins"   // admins with a passkey are asked; admins without one are reminded
	StepUpRequired = "required" // everyone doing a dangerous action needs a passkey and is asked
)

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
	}{{&s.FirewallBanTunnelFailures, 10}, {&s.FirewallBanWrongCodes, 10}, {&s.FirewallBanMinutes, 60}, {&s.FirewallBanRepeatMinutes, 1440}} {
		if *f.p == 0 {
			*f.p, changed = f.v, true
		}
	}
	return changed
}

// DefaultSettings are applied on first boot; every value is editable in the UI.
func DefaultSettings(publicURL, sshHost string, sshPort int) Settings {
	st := Settings{
		Meta:                   Meta{ID: "settings", Version: 1},
		PublicURL:              publicURL,
		SSHPublicHost:          sshHost,
		SSHPublicPort:          sshPort,
		EnrollmentTTLMinutes:   15,
		ConnectTokenTTLSeconds: 60,
		RecordingEnabled:       false,
		RecordingRetentionDays: 30,
		LogLevel:               "INFO",
		SessionIdleMinutes:     30,
		SessionAbsoluteHours:   12,
		RolesClaim:             "groups",
		RolesMap:               map[string]string{},
		VNCEnabled:             true,
		ClientLogsEnabled:      true,
		AuditRetentionDays:     365,
		SessionRetentionDays:   90,
		StepUpPolicy:           StepUpAdmins, // new installs; existing ones stay off until an admin opts in
	}
	st.FillDefaults()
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
	KnockOpenings   map[string]*KnockOpening    `json:"knock_openings"`
	// Passkeys (ADR-0009), keyed by Passkey.ID. Added without a schema bump,
	// like FirewallEntries (an older binary's next write drops them).
	Passkeys map[string]*Passkey `json:"passkeys"`
	// StepUpRecoveries: SHA-256 (hex) of each RH_STEPUP_RECOVERY value already
	// used, so one value turns step-up off for one start only.
	StepUpRecoveries []string                  `json:"step_up_recoveries,omitempty"`
	FirewallBans     map[string]*FirewallBan   `json:"firewall_bans"`
	NotifyChannels   map[string]*NotifyChannel `json:"notify_channels"`
	Settings         Settings                  `json:"settings"`
}

// CurrentSchemaVersion is bumped with a migration in core/store.
const CurrentSchemaVersion = 2

// NewState returns an empty state with initialised maps.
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
	}
}
