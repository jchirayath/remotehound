// Package stepup is passkey (WebAuthn) step-up confirmation for dangerous
// actions (ADR-0009): users register passkeys on their Profile, and the
// actions in Actions need a fresh, user-verified assertion — less than
// Window old, bound to the user, their session and the browser that made it —
// when the Settings policy says so.
//
// Contract:
//   - Challenges are 32 random bytes, single-use (taken on the first finish
//     attempt, right or wrong), live ChallengeTTL, and are bound to the user,
//     the session ID and their purpose (register | stepup).
//   - A verified assertion yields a grant: a random token for an HttpOnly,
//     SameSite=Strict cookie, stored here only as its SHA-256, valid for
//     Window, and honored only for the same user and session.
//   - The RP ID is the public URL's host; the origin must equal the public
//     URL's origin exactly (internal/webauthn does the checks).
//   - State: passkeys persist in the store; challenges and grants live in
//     memory (a restart only means confirming again).
//   - Audit: passkey.register, passkey.delete, stepup.ok, stepup.failed and
//     stepup.recovery here; stepup.required at the HTTP layer.
package stepup

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/webauthn"
)

// Timing and size limits.
const (
	Window             = 5 * time.Minute // how long one confirmation covers dangerous actions
	ChallengeTTL       = 2 * time.Minute
	SettledAfter       = 24 * time.Hour // how old a passkey must be to open SSH sessions (ActPasskeyLogin)
	RecoveryLength     = time.Hour      // RH_STEPUP_RECOVERY lasts at most this long after start
	MaxPasskeysPerUser = 10
	maxChallenges      = 10000 // outstanding, all users
	maxPerUser         = 8     // outstanding per user; the oldest is dropped
	maxGrants          = 10000
	maxGrantsPerUser   = 16 // one per session is kept; this caps a user with many sessions
	timeoutMs          = 120000
)

// Dangerous actions (ADR-0009). Each handler that performs one calls the
// HTTP layer's stepUp(action) after its authorization check.
const (
	ActFirewallEntryCreate = "firewall.entry_create"
	ActFirewallEntryChange = "firewall.entry_change" // address, ports or expiry
	ActFirewallEntryDelete = "firewall.entry_delete" // also deleting a group that owns entries
	ActKnockCreate         = "firewall.knock_create"
	ActKnockDelete         = "firewall.knock_delete"
	ActOpeningClose        = "firewall.opening_close"
	ActDeviceDelete        = "device.delete"
	ActDeviceDisable       = "device.disable"
	ActDeviceEnable        = "device.enable"              // re-enabling a disabled device lets its key back in
	ActUserRole            = "user.role"                  // changing a role, or creating an admin
	ActUserDelete          = "user.delete"                //
	ActUserPasskeysReset   = "user.passkeys_reset"        // an admin removing someone's passkeys
	ActRecordingDownload   = "recording.download"         //
	ActSettingsSecurity    = "settings.security"          // public URL, sign-in roles, session lifetimes, recording, retention, RDP certificates, signed client updates, this policy
	ActPasskeyRegister     = "passkey.register"           // adding a passkey when you already have one
	ActPasskeyDelete       = "passkey.delete"             //
	ActPolicyRequired      = "settings.stepup_required"   // always confirmed, whatever the current policy
	ActTaskRun             = "task.run"                   // schedule, run now, retry or resume a device task that can change the device (read-only catalog tasks are exempt)
	ActTaskScript          = "task.script"                // add a custom script or a new version of one
	ActChannelCreate       = "notify.channel_create"      // a push/chat channel receives security notifications
	ActEnrollmentCreate    = "enrollment.create"          // a one-time code that lets a new machine join
	ActDeviceService       = "device.service"             // add or change a device's service: port, shared login or options
	ActLoginsMove          = "device.logins_move"         // move saved logins to a machine's new entry after it was enrolled again (ADR-0017)
	ActRDPCertificate      = "device.rdp_certificate"     // change a device's RDP certificate checking or pinned fingerprint
	ActServiceCertificate  = "device.service_certificate" // pin, unpin, accept any or accept a changed certificate of a device's https web page
)

// SSH sign-in with certificates (ADR-0012). Connecting is confirmed whatever
// the policy says, and RH_STEPUP_RECOVERY does not skip it: the passkey is
// what replaces the machine's password.
const (
	ActPasskeyLogin       = "session.passkey_login"
	ActPasskeyLoginPolicy = "device.login_policy"
)

// Provisioning codes (ADR-0011): a reusable secret that enrolls machines
// unattended, and revoking one stops every build script that uses it.
const (
	ActProvisioningCreate = "provisioning.create"
	ActProvisioningRevoke = "provisioning.revoke"
)

// ActClientUpdates: change the admin's own keys for signed client updates,
// add or remove a signed version (ADR-0013), or pause or resume an automatic
// rollout (ADR-0023).
const ActClientUpdates = "settings.client_updates"

// Device posture (ADR-0015). Clearing a quarantine and connecting to a device
// at risk are always confirmed, whatever the policy; marking a device at risk
// follows the policy.
const (
	ActPostureClear    = "device.posture_clear"
	ActPostureOverride = "device.posture_override"
	ActPostureMark     = "device.posture_mark"
)

// ActServiceApproveNetwork: approve a service a device added whose target is
// another machine on its network (ADR-0020). Always confirmed, whatever the
// policy: it opens a path to a machine that is not enrolled.
const ActServiceApproveNetwork = "device.service_approve_network"

// Terminal access (ADR-0020 §4). Both always confirmed, whatever the policy;
// opening the window needs a passkey at least a day old, like a shell.
const (
	ActSSHKeyAdd    = "user.ssh_key_add"
	ActTerminalOpen = "user.terminal_open"
	// ActSSHCertIssue (ADR-0021 5c): a certificate for a key made in the
	// browser, as sensitive as adding a key.
	ActSSHCertIssue = "user.ssh_cert_issue"
)

// ActPublicLinkCreate (ADR-0020 §5): share a device's web page with anyone
// who has the link. Always confirmed, with a passkey at least a day old, and
// one confirmation per link.
const ActPublicLinkCreate = "device.public_link_create"

// Action describes one dangerous action for /api/v1/me and the docs.
type Action struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Actions is THE list of actions that need step-up.
var Actions = []Action{
	{ActFirewallEntryCreate, "Add a firewall allowlist entry"},
	{ActFirewallEntryChange, "Change a firewall allowlist entry's address, ports or expiry"},
	{ActFirewallEntryDelete, "Delete a firewall allowlist entry (or a group that has some)"},
	{ActKnockCreate, "Create a knock command"},
	{ActKnockDelete, "Delete a knock command"},
	{ActOpeningClose, "Close a knock opening"},
	{ActDeviceDelete, "Delete a device"},
	{ActDeviceDisable, "Disable a device"},
	{ActDeviceEnable, "Enable a disabled device again"},
	{ActUserRole, "Change a user's role, or add an admin"},
	{ActUserDelete, "Delete a user"},
	{ActUserPasskeysReset, "Remove another user's passkeys"},
	{ActRecordingDownload, "Download a session recording"},
	{ActSettingsSecurity, "Change the public URL, sign-in roles, session lifetimes, recording, recording or audit retention, RDP certificate checking, signed client updates, the step-up policy, or turn terminal access on"},
	{ActPasskeyRegister, "Add a passkey when you already have one"},
	{ActPasskeyDelete, "Remove a passkey"},
	{ActTaskRun, "Run, schedule, retry or resume a device task (read-only tasks excepted)"},
	{ActTaskScript, "Add or change a custom script"},
	{ActChannelCreate, "Add a notification channel"},
	{ActEnrollmentCreate, "Create an enrollment code"},
	{ActDeviceService, "Add or change a device's service (port, shared login or options)"},
	{ActLoginsMove, "Move saved logins to a machine that was enrolled again"},
	{ActRDPCertificate, "Change a device's RDP certificate checking or pinned fingerprint"},
	{ActServiceCertificate, "Change how a device's https web page certificate is checked"},
	{ActProvisioningCreate, "Create a provisioning code (reusable enrollment for build scripts)"},
	{ActProvisioningRevoke, "Revoke a provisioning code"},
	{ActClientUpdates, "Change the keys for signed client updates, add or remove a signed version, or pause or resume an automatic client update rollout"},
	{ActPasskeyLogin, "Sign in to a machine over SSH with your passkey instead of its password (always confirmed)"},
	{ActPasskeyLoginPolicy, "Change who may sign in to a device with a passkey"},
	{ActPostureClear, "Clear a device that is at risk (always confirmed)"},
	{ActPostureOverride, "Connect to a device that is at risk (always confirmed)"},
	{ActPostureMark, "Mark a device at risk"},
	{ActServiceApproveNetwork, "Approve a service that reaches another machine on a device's network (always confirmed)"},
	{ActSSHKeyAdd, "Add an SSH key for terminal access (always confirmed)"},
	{ActTerminalOpen, "Open terminal access from your own SSH client (always confirmed)"},
	{ActSSHCertIssue, "Get an SSH certificate for terminal access (always confirmed)"},
	{ActPublicLinkCreate, "Share a device's web page with a public link (always confirmed)"},
}

// Known reports whether id is a step-up action.
func Known(id string) bool {
	return id == ActPolicyRequired || slices.ContainsFunc(Actions, func(a Action) bool { return a.ID == id })
}

// Need is what the policy asks of one user for a dangerous action.
type Need string

const (
	NeedNone      Need = "none"      // go ahead
	NeedNudge     Need = "nudge"     // go ahead, but suggest registering a passkey (policy admins, no passkey)
	NeedAssertion Need = "assertion" // confirm with a passkey
	NeedBlocked   Need = "blocked"   // policy required and no passkey: register one first
)

var transports = []string{"usb", "nfc", "ble", "internal", "hybrid", "smart-card"}

type challenge struct {
	value   []byte
	userID  string
	sid     string
	purpose string // "register" | "stepup"
	action  string
	expires time.Time
	seq     uint64 // creation order (the per-user cap drops the oldest)
}

type grant struct {
	userID  string
	sid     string
	expires time.Time
	settled bool   // made with a settled passkey (see settled)
	action  string // the action the challenge was made for
}

// Service implements the contract above.
type Service struct {
	Store store.Store
	Audit *audit.Log
	Now   func() time.Time

	mu         sync.Mutex
	challenges map[string]*challenge
	seq        uint64
	grants     map[string]*grant
	// revoked counts RevokeUser calls per user, so a confirmation that was
	// being checked while its user's grants were revoked makes none. One
	// number per user ever revoked; never deleted (users are few).
	revoked       map[string]uint64
	recoveryUntil time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// ---- relying party and policy ---------------------------------------------------

// RP derives the relying party from the public_url setting.
func (s *Service) RP() (webauthn.RelyingParty, error) {
	var pu string
	s.Store.View(func(st *model.State) { pu = st.Settings.PublicURL })
	return RPFor(pu)
}

// RPFor derives the relying party for a public URL.
func RPFor(publicURL string) (webauthn.RelyingParty, error) {
	u, err := url.Parse(publicURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return webauthn.RelyingParty{}, errors.New("public_url is not a usable origin")
	}
	host := strings.ToLower(u.Host)
	// Browsers omit a default port from the origin they report.
	if (u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") {
		host = strings.ToLower(u.Hostname())
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	}
	return webauthn.RelyingParty{ID: strings.ToLower(u.Hostname()), Origin: u.Scheme + "://" + host}, nil
}

// Policy returns the effective policy.
func (s *Service) Policy() string {
	var p string
	s.Store.View(func(st *model.State) { p = st.Settings.StepUp() })
	return p
}

// Recovering reports whether RH_STEPUP_RECOVERY has turned step-up off.
func (s *Service) Recovering() (bool, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now().Before(s.recoveryUntil), s.recoveryUntil
}

// usable counts the user's passkeys registered for the current RP ID (a
// passkey made for another host can never answer a challenge here).
func usable(st *model.State, userID, rpID string) int {
	n := 0
	for _, p := range st.Passkeys {
		if p.UserID == userID && p.RPID == rpID {
			n++
		}
	}
	return n
}

// NeedFor decides what userID (with role) must do for a dangerous action.
func (s *Service) NeedFor(userID, role string) Need {
	if rec, _ := s.Recovering(); rec {
		return NeedNone
	}
	rp, rpErr := s.RP()
	var policy string
	n := 0
	s.Store.View(func(st *model.State) {
		policy = st.Settings.StepUp()
		n = usable(st, userID, rp.ID)
	})
	switch policy {
	case model.StepUpAdmins:
		if role != model.RoleAdmin {
			return NeedNone
		}
		if n == 0 {
			return NeedNudge
		}
	case model.StepUpRequired:
		if n == 0 {
			return NeedBlocked
		}
	default:
		return NeedNone
	}
	if rpErr != nil {
		return NeedBlocked // fail closed: no origin to check against
	}
	return NeedAssertion
}

// HasPasskey reports whether the user has a passkey usable here.
func (s *Service) HasPasskey(userID string) bool {
	rp, _ := s.RP()
	n := 0
	s.Store.View(func(st *model.State) { n = usable(st, userID, rp.ID) })
	return n > 0
}

// settled: a passkey that has existed for SettledAfter. Adding a passkey is
// not always confirmed (the first one, policy "off", operators under
// "admins", recovery), so a stolen session can often add its own. Such a key
// must not open SSH sessions (ADR-0012) before someone can notice it: its
// owner and the admins are mailed when it is added.
func (s *Service) settled(p *model.Passkey) bool {
	return !p.CreatedAt.IsZero() && !s.now().Before(p.CreatedAt.Add(SettledAfter))
}

// needsSettled reports whether only a settled passkey can confirm action.
func needsSettled(action string) bool {
	// Waving a device at risk through (ADR-0015) is as sensitive as an SSH
	// shell: a passkey a stolen session just added must not do it.
	// So is opening a path to a machine on a device's network (ADR-0020).
	return action == ActPasskeyLogin || action == ActPostureClear || action == ActPostureOverride || action == ActServiceApproveNetwork ||
		action == ActTerminalOpen || action == ActSSHKeyAdd || action == ActPublicLinkCreate || action == ActSSHCertIssue
}

// needsOwnConfirmation: actions a confirmation made for another action does
// not cover, even within its 5 minutes, and that use it up. Adding an SSH key
// and opening terminal access give a key a way in that outlives the browser
// session, so a stolen session with a fresh grant must still face the passkey
// for each, once per use.
func needsOwnConfirmation(action string) bool {
	return action == ActTerminalOpen || action == ActSSHKeyAdd || action == ActPublicLinkCreate || action == ActSSHCertIssue
}

// CanConfirm reports whether the user has a passkey that can confirm action.
func (s *Service) CanConfirm(userID, action string) bool {
	rp, err := s.RP()
	ok := false
	s.Store.View(func(st *model.State) {
		for _, p := range st.Passkeys {
			if p.UserID == userID && p.RPID == rp.ID && (!needsSettled(action) || s.settled(p)) {
				ok = true
			}
		}
	})
	return ok && err == nil
}

// Count returns how many passkeys the user has (any RP ID).
func (s *Service) Count(userID string) int {
	n := 0
	s.Store.View(func(st *model.State) {
		for _, p := range st.Passkeys {
			if p.UserID == userID {
				n++
			}
		}
	})
	return n
}

// ---- challenges ---------------------------------------------------------------------

func (s *Service) newChallenge(c *challenge) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.challenges == nil {
		s.challenges = map[string]*challenge{}
	}
	now := s.now()
	var mine []string
	for id, x := range s.challenges {
		if !now.Before(x.expires) {
			delete(s.challenges, id)
		} else if x.userID == c.userID {
			mine = append(mine, id)
		}
	}
	if len(mine) >= maxPerUser {
		sort.Slice(mine, func(i, j int) bool { return s.challenges[mine[i]].seq < s.challenges[mine[j]].seq })
		for _, id := range mine[:len(mine)-maxPerUser+1] {
			delete(s.challenges, id)
		}
	}
	if len(s.challenges) >= maxChallenges {
		return "", apierr.New(http.StatusServiceUnavailable, apierr.CodeUnavailable, "Too many passkey requests are waiting. Try again in a minute.")
	}
	raw, _ := hex.DecodeString(ids.Hex(32))
	c.value = raw
	c.expires = now.Add(ChallengeTTL)
	s.seq++
	c.seq = s.seq
	id := ids.New("chl")
	s.challenges[id] = c
	return id, nil
}

// take removes and returns the challenge if it is live and bound to
// userID/sid/purpose. It is removed whatever the outcome (single use).
func (s *Service) take(id, userID, sid, purpose string) (*challenge, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.challenges[id]
	if !ok {
		return nil, false
	}
	delete(s.challenges, id)
	if !s.now().Before(c.expires) || c.userID != userID || c.purpose != purpose ||
		subtle.ConstantTimeCompare([]byte(c.sid), []byte(sid)) != 1 {
		return c, false
	}
	return c, true
}

// ---- JSON shapes sent to navigator.credentials -------------------------------------

type credDescriptor struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	Transports []string `json:"transports,omitempty"`
}

// CreationOptions is the begin-registration answer.
type CreationOptions struct {
	ChallengeID string `json:"challenge_id"`
	PublicKey   struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"rp"`
		User struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			DisplayName string `json:"displayName"`
		} `json:"user"`
		PubKeyCredParams []struct {
			Type string `json:"type"`
			Alg  int64  `json:"alg"`
		} `json:"pubKeyCredParams"`
		Timeout                int              `json:"timeout"`
		Attestation            string           `json:"attestation"`
		ExcludeCredentials     []credDescriptor `json:"excludeCredentials"`
		AuthenticatorSelection struct {
			ResidentKey      string `json:"residentKey"`
			UserVerification string `json:"userVerification"`
		} `json:"authenticatorSelection"`
	} `json:"public_key"`
}

// RequestOptions is a step-up challenge (the "stepup" member of a
// STEPUP_REQUIRED problem).
type RequestOptions struct {
	ChallengeID string `json:"challenge_id"`
	Action      string `json:"action"`
	ExpiresAt   string `json:"expires_at"`
	PublicKey   struct {
		Challenge        string           `json:"challenge"`
		RPID             string           `json:"rpId"`
		AllowCredentials []credDescriptor `json:"allowCredentials"`
		UserVerification string           `json:"userVerification"`
		Timeout          int              `json:"timeout"`
	} `json:"public_key"`
}

var b64 = base64.RawURLEncoding

// ---- registration -------------------------------------------------------------------

// BeginRegistration returns creation options for userID in session sid.
func (s *Service) BeginRegistration(userID, sid string) (*CreationOptions, error) {
	rp, err := s.RP()
	if err != nil {
		return nil, apierr.Conflict(apierr.CodeStepUpFailed, "Passkeys need a valid public URL in Settings.")
	}
	var u model.User
	var exclude []credDescriptor
	found := false
	s.Store.View(func(st *model.State) {
		if x, ok := st.Users[userID]; ok {
			u, found = *x, true
		}
		for _, p := range st.Passkeys {
			if p.UserID == userID {
				exclude = append(exclude, credDescriptor{Type: "public-key", ID: p.CredentialID, Transports: p.Transports})
			}
		}
	})
	if !found {
		return nil, apierr.NotFound(apierr.CodeUserNotFound, "Your account no longer exists.")
	}
	if len(exclude) >= MaxPasskeysPerUser {
		return nil, apierr.Conflict(apierr.CodePasskeyLimit, "You have the maximum of 10 passkeys. Delete one first.")
	}
	id, err := s.newChallenge(&challenge{userID: userID, sid: sid, purpose: "register"})
	if err != nil {
		return nil, err
	}
	o := &CreationOptions{ChallengeID: id}
	s.mu.Lock()
	o.PublicKey.Challenge = b64.EncodeToString(s.challenges[id].value)
	s.mu.Unlock()
	o.PublicKey.RP.ID, o.PublicKey.RP.Name = rp.ID, "RemoteHound"
	o.PublicKey.User.ID = b64.EncodeToString([]byte(userID))
	o.PublicKey.User.Name = u.Email
	o.PublicKey.User.DisplayName = u.DisplayName
	if o.PublicKey.User.DisplayName == "" {
		o.PublicKey.User.DisplayName = u.Email
	}
	for _, alg := range webauthn.SupportedAlgs {
		o.PublicKey.PubKeyCredParams = append(o.PublicKey.PubKeyCredParams, struct {
			Type string `json:"type"`
			Alg  int64  `json:"alg"`
		}{"public-key", alg})
	}
	o.PublicKey.Timeout = timeoutMs
	o.PublicKey.Attestation = "none"
	o.PublicKey.ExcludeCredentials = exclude
	if o.PublicKey.ExcludeCredentials == nil {
		o.PublicKey.ExcludeCredentials = []credDescriptor{}
	}
	o.PublicKey.AuthenticatorSelection.ResidentKey = "preferred"
	o.PublicKey.AuthenticatorSelection.UserVerification = "required"
	return o, nil
}

// Registration is a finished navigator.credentials.create() response.
type Registration struct {
	ChallengeID       string
	Name              string
	ClientDataJSON    []byte
	AttestationObject []byte
	Transports        []string
}
