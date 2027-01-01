package notify

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/logx"
)

// Categories a recipient can opt out of (Profile → Notifications).
const (
	CatDevices  = "devices"  // a new device joined or was created, or connected from a new address
	CatFirewall = "firewall" // allowlist entries, knock commands, addresses opened by knock
	CatSecurity = "security" // the 15-minute security digest
	CatTasks    = "tasks"    // device task runs that failed (ADR-0007)
	CatHealth   = "health"   // devices that newly turned critical on a health rule (ADR-0010)
	// CatDeviceStatus: a device whose alert switches are on came online or
	// went offline (internal/presence decides; one email each).
	CatDeviceStatus = "device_status"
	// CatPosture: a device was quarantined because its own protection
	// reported a threat, or an admin marked it (ADR-0015).
	CatPosture = "posture"
	// CatIntegrity: signs that the server's secrets or files are misused
	// (ADR-0018). Not in Categories, so nobody can opt out of it on their
	// Profile and a channel can only get it by taking every category.
	CatIntegrity = "integrity"
	// CatAccounts: a person's role changed by the identity provider at
	// sign-in (one email each), and the daily digest of sign-ins refused
	// behind a sign-in proxy.
	CatAccounts = "accounts"
)

// Categories lists them in display order.
var Categories = []string{CatDevices, CatDeviceStatus, CatFirewall, CatSecurity, CatAccounts, CatTasks, CatHealth, CatPosture}

// Job names.
const (
	SendJob   = "notify-send"
	DigestJob = "notify-digest"
)

const (
	maxQueue          = 500       // instant emails waiting (beyond: counted into the digest)
	instantPerHour    = 20        // instant emails per hour, all kinds without a budget of their own (beyond: digest)
	statusPerHour     = 10        // device online/offline emails per hour, a budget of their own (beyond: digest)
	posturePerHour    = 10        // "device at risk" emails per hour, a budget of their own (beyond: digest)
	integrityPerHour  = 10        // integrity signals per hour, a budget of their own (beyond: digest)
	taskFailQuiet     = time.Hour // one email per task schedule per hour; more failures go into the digest
	taskFailKind      = "Device task runs that failed (see Tasks → History)"
	DigestInterval    = 15 * time.Minute
	topSourcesPerKind = 5
	maxHealthLines    = 200 // health digest lines kept per window (beyond: counted)
)

// Counters is cumulative traffic the firewall sees but does not audit
// (junk knocks cost an attacker nothing, so they are counted, not recorded).
type Counters struct {
	KnockJunk       int64            // datagrams with a bad payload or an unknown credential
	KnockMisses     int64            // wrong ports for a known credential
	KnockThrottled  int64            // datagrams ignored from throttled sources
	BlockedPackets  map[string]int64 // per protected-port profile (helper counter)
	TopKnockSources map[string]int64 // since the last read: source → bad datagrams
	TopKnockMisses  map[string]int64 // since the last read: "addr (whose knock)" → wrong-port datagrams
}

// Notifier turns audit events into emails. Safe for concurrent use.
type Notifier struct {
	Mailer     Mailer                         // nil: notifications off
	Recipients func(category string) []string // admin addresses not opted out of category
	PublicURL  func() string
	Describe   func(resource string) string // "device:dev_x" → "Ada laptop (macOS, group Ops)"
	Counters   func() Counters              // nil when the firewall is off
	// LivePublicLinks counts the public links live now (ADR-0020 §5), named
	// in every security digest while there are any; nil = none.
	LivePublicLinks func() int
	// Locate describes where an address is ("Berlin, Germany · AS3320
	// Deutsche Telekom AG"), or "" (IP location off or unknown).
	Locate func(addr string) string
	// UserEmail is a user's address ("" when unknown), looked up at send
	// time for mails to the person an event is about (message.ownerID).
	UserEmail func(userID string) string
	Now       func() time.Time
	// HTTP posts to push/chat channels (NewChannelHTTP: SSRF guard on, URL
	// never logged); Secrets opens their sealed credentials.
	HTTP    Doer
	Secrets Sealer

	nChannels atomic.Int32 // len(channels), readable without the lock

	mu        sync.Mutex
	channels  []Channel
	chStats   map[string]ChannelStat
	queue     []instant
	sentTimes []time.Time
	// catTimes: the budgets of the categories in ownBudget, separate from sentTimes.
	catTimes   map[string][]time.Time
	keyTimes   map[string][]time.Time // the same per account ("owner:…") or device ("login:…"), see takeKeyLocked
	loginTimes []time.Time            // the same for "passkey sign-in turned on", which devices trigger
	taskSeen   map[string]time.Time
	dg         digest
	prev       Counters
	stats      Stats
	// health: newly critical device rules waiting for the next digest (ADR-0010).
	health     []healthLine
	healthMore int
	// daily: what goes into the once-a-day accounts digest.
	daily dailyDigest
}

// dailyDigest counts events mailed once a day (category accounts): sign-ins
// refused behind a sign-in proxy, which every request of a person without
// access repeats, so they are worth a daily look but never an instant mail.
type dailyDigest struct {
	since   time.Time
	counts  map[string]int
	sources map[string]map[string]int
}

// DailyInterval: how often the accounts digest goes out (from the Digest job).
const DailyInterval = 24 * time.Hour

const proxyRefusedKind = "Sign-ins refused behind the sign-in proxy"

type instant struct {
	resource, category string
	msg                message  // {{DEVICE}} and {{URL}} are filled at send time
	attempts           int      // sends tried so far
	retry              *targets // after a partial failure: only the targets that failed
}

// targets names the channels (by ID) and addresses one delivery failed for.
type targets struct{ channels, addrs []string }

func (t *targets) empty() bool { return t == nil || len(t.channels)+len(t.addrs) == 0 }

// maxSendAttempts bounds how often a queued email is tried (job notify-send,
// every 10 s): a short SMTP or channel outage delays it, a lasting one drops it.
const maxSendAttempts = 3

// urlRef is a console link resolved at send time (OnAudit may run under the
// audit lock, possibly inside a store transaction: it must not read the store).
func urlRef(path string) string { return "{{URL}}" + path }

// render fills the placeholders (send time: no locks held).
func (n *Notifier) render(it instant) message {
	base := ""
	if n.PublicURL != nil {
		base = strings.TrimRight(n.PublicURL(), "/")
	}
	if it.msg.ownerID != "" && it.msg.owner == "" && n.UserEmail != nil {
		it.msg.owner = n.UserEmail(it.msg.ownerID)
	}
	owner := it.msg.owner
	if owner == "" {
		owner = "a user who no longer exists"
	}
	r := strings.NewReplacer("{{DEVICE}}", n.describe(it.resource), "{{URL}}", base, "{{OWNER}}", owner)
	return it.msg.fill(func(s string) string {
		return resRefRE.ReplaceAllStringFunc(r.Replace(s), func(m string) string {
			res := resRefRE.FindStringSubmatch(m)[1]
			if d := n.describe(res); d != res {
				return d
			}
			_, id, _ := strings.Cut(res, ":")
			return id + " (no longer exists)"
		})
	})
}

// Stats is the notifier's own health, for the Settings screen.
type Stats struct {
	Configured bool      `json:"configured"`
	Sent       int64     `json:"sent"`
	Failed     int64     `json:"failed"`
	Folded     int64     `json:"folded_into_digest"` // instant events mailed as a count instead
	LastSentAt time.Time `json:"last_sent_at"`
	LastError  string    `json:"last_error,omitempty"`
	Queued     int       `json:"queued"`
}

type digest struct {
	since    time.Time
	counts   map[string]int            // kind → events
	sources  map[string]map[string]int // kind → source → events
	folded   int                       // instant events beyond the hourly cap
	foldedBy map[string]int            // by category
}

func (n *Notifier) now() time.Time {
	if n.Now != nil {
		return n.Now()
	}
	return time.Now()
}

// Configured reports whether anything can be delivered (email or a channel).
func (n *Notifier) Configured() bool {
	return n != nil && (n.Mailer != nil || n.nChannels.Load() > 0)
}

// EmailConfigured reports whether email (SMTP) is set up.
func (n *Notifier) EmailConfigured() bool { return n != nil && n.Mailer != nil }

// SetChannels replaces the opened push/chat channels (at start and after an
// admin changes them).
func (n *Notifier) SetChannels(cs []Channel) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.channels = append([]Channel(nil), cs...)
	n.nChannels.Store(int32(len(cs)))
}

// ChannelStats returns a channel's delivery health.
func (n *Notifier) ChannelStats(id string) ChannelStat {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.chStats[id]
}

func (n *Notifier) http() Doer {
	if n.HTTP != nil {
		return n.HTTP
	}
	return NewChannelHTTP()
}

// sendChannel delivers one message to one channel and records the outcome.
func (n *Notifier) sendChannel(ctx context.Context, c Channel, subject, body string) error {
	err := c.send(ctx, n.http(), subject, body)
	n.mu.Lock()
	if n.chStats == nil {
		n.chStats = map[string]ChannelStat{}
	}
	st := n.chStats[c.ID]
	st.LastAt = n.now()
	if err != nil {
		st.Failed++
		st.LastError = err.Error()
		n.stats.Failed++
		n.stats.LastError = c.Label + ": " + err.Error()
	} else {
		st.Sent++
		st.LastError = ""
		n.stats.Sent++
		n.stats.LastSentAt = n.now()
	}
	n.chStats[c.ID] = st
	n.mu.Unlock()
	if err != nil {
		logx.L().WarnContext(ctx, "Notification not delivered to a channel", logx.Event("notify.failed"), slog.String("app.channel", c.ID),
			slog.String("app.channel_kind", c.Kind), logx.Err(err))
	} else {
		logx.L().InfoContext(ctx, "Notification delivered to a channel", logx.Event("notify.sent"), slog.String("app.channel", c.ID), slog.String("app.channel_kind", c.Kind))
	}
	return err
}

// TestChannel sends a test message to one channel (Settings → Test).
func (n *Notifier) TestChannel(ctx context.Context, c Channel) error {
	m := message{kind: kindNotice, title: "Test message", lead: "This is a test from RemoteHound. If you can read it, notifications can reach this channel.",
		action: "Open settings", url: n.link("/settings")}
	return n.sendChannel(ctx, c, m.subject(), m.text())
}

// Security digest kinds: audit event (+ outcome) → a line in the digest.
var securityKinds = map[string]string{
	"firewall.knock_refused|denied":   "Refused knocks (replayed, or wrong ports after a good start) for a real knock command",
	"enrollment.redeem|failure":       "Wrong or unusable enrollment codes",
	"auth.login|failure":              "Failed sign-ins",
	"auth.login|denied":               "Refused sign-ins",
	"authz.denied|denied":             "Requests refused for lack of permission",
	"session.guacamole_denied|denied": "Desktop session links used by the wrong person",
	"auth.csrf|denied":                "Requests refused by the CSRF check",
	// Passkey step-up (ADR-0009): a stolen session adding its own passkey,
	// someone failing to confirm, or break-glass recovery should not go unseen.
	"stepup.failed|failure":   "Failed passkey confirmations",
	"stepup.required|denied":  "Dangerous actions refused for lack of a passkey",
	"passkey.delete|success":  "Passkeys removed",
	"stepup.recovery|success": "Step-up turned off by RH_STEPUP_RECOVERY",
	"firewall.ban|success":    "Addresses banned automatically on the protected ports",
	// ADR-0015: a quarantine lifted (the instant email went out when it began).
	"device.posture_clear|success": "Devices cleared after being at risk",
	// ADR-0020 §5: public links that ended (the instant email went out when
	// each was made; the digest also says how many are live).
	"service.public_revoke|success": "Public links revoked",
	"service.public_end|success":    "Public links that ended (expired, sharing withdrawn, device or service changed)",
}

// OnAudit receives every audit record (audit.Log.Subscribe). It never blocks
// and never sends: it only queues or counts.
func (n *Notifier) OnAudit(e audit.Event) {
	if !n.Configured() {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.initLocked()
	if strings.HasPrefix(e.Event, "integrity.") {
		n.integrityLocked(e)
		return
	}
	if e.Event == "auth.login" && e.Outcome == audit.Denied && isProxyProvider(e.Attrs["provider"]) {
		// Behind a sign-in proxy every request of someone without access is
		// refused again (audited once per address an hour): a daily count.
		src, _ := e.Attrs["email"].(string)
		n.dailyCountLocked(proxyRefusedKind, src)
		return
	}
	if e.Event == "session.web_denied" && e.Outcome == audit.Denied && e.Attrs["reason"] == "wrong_browser" {
		n.wrongBrowserLocked(e)
		return
	}
	if kind, ok := securityKinds[e.Event+"|"+e.Outcome]; ok {
		src := e.ClientAddress
		if ip, ok := e.Attrs["client_ip"].(string); ok && ip != "" {
			src = ip
		}
		if a, ok := e.Attrs["addr"].(string); ok && a != "" {
			src = a
		}
		n.countLocked(kind, src)
		return
	}
	if e.Event == "task.run_result" && e.Outcome == audit.Failure {
		n.taskFailedLocked(e)
		return
	}
	if e.Event == "device.health_critical" && e.Outcome == audit.Success {
		// One line in the next health digest (the health service already
		// keeps it to once per device and rule a day).
		if len(n.health) < maxHealthLines {
			n.health = append(n.health, healthLine{resource: e.Resource, title: fmt.Sprint(e.Attrs["title"]), reason: fmt.Sprint(e.Attrs["reason"])})
		} else {
			n.healthMore++
		}
		return
	}
	if e.Outcome != audit.Success {
		return
	}
	devURL := urlRef("/devices/" + strings.TrimPrefix(e.Resource, "device:"))
	switch e.Event {
	case "enrollment.redeem":
		lead, note := "A device was enrolled and can now be reached through RemoteHound.", "If you did not expect this device, disable it now."
		if label, ok := e.Attrs["provisioning_label"].(string); ok {
			// ADR-0011: unattended, so nobody watched it join; a leaked code shows here.
			lead = fmt.Sprintf("A device was enrolled with provisioning code %q and can now be reached through RemoteHound.", label)
			note = "If you did not expect this device, disable it now and revoke the provisioning code under Enroll."
		}
		n.queueLocked(e.Resource, CatDevices, message{kind: kindDevice, title: "New device joined: {{DEVICE}}",
			lead: lead,
			facts: facts([]fact{{"Device", "{{DEVICE}}"}}, factOf("Method", e.Attrs["method"]), factOf("From", e.Attrs["client_ip"]),
				factOf("Provisioning code", e.Attrs["provisioning_label"]), factOf("Enrollments left", e.Attrs["uses_left"]),
				factOf("Replaced (deleted)", listText(e.Attrs["replaced_names"])),
				factOf("Removed from the pool (deleted)", poolText(e.Attrs["trimmed_names"], e.Attrs["keep_newest"]))),
			note: note, action: "Review the device", url: devURL})
	case "device.posture_at_risk":
		// ADR-0015: instant, under the posture budget (beyond it, into the digest).
		// Marking a device that is already at risk sends nothing more.
		if already, _ := e.Attrs["already"].(bool); already {
			return
		}
		by := "Its own malware protection reported a threat."
		switch {
		case e.Attrs["matched_device_name"] != nil:
			by = fmt.Sprintf("It is the same machine as %v, which is at risk, enrolled again.", e.Attrs["matched_device_name"])
		case e.UserEmail != "":
			by = "An admin marked it at risk."
		}
		n.queueLocked(e.Resource, CatPosture, message{kind: kindPosture, title: "Device at risk: {{DEVICE}}",
			lead:   by + " New sessions to it are refused until an admin clears it.",
			facts:  facts([]fact{{"Device", "{{DEVICE}}"}}, factOf("Findings", listText(e.Attrs["findings"])), factOf("Marked by", e.UserEmail)),
			note:   "Open sessions were not ended: the device page lists them, with End. Tasks still run, so you can check and fix the machine. A clean report does not lift this; only Clear does.",
			action: "Review the device", url: devURL})
	case "client_update.rollout_pause":
		// ADR-0023: an automatic client update failed or was rolled back, so
		// the rollout stopped by itself. An admin's own pause sends nothing.
		if by, _ := e.Attrs["by"].(string); by != "system" {
			return
		}
		res, devFact := e.Resource, []fact(nil)
		if dev, _ := e.Attrs["device_id"].(string); dev != "" {
			res, devFact = "device:"+dev, []fact{{"Device", "{{DEVICE}}"}}
		}
		n.queueLocked(res, CatTasks, message{kind: kindRollout, title: fmt.Sprintf("Automatic client updates paused at client v%v", e.Attrs["client_version"]),
			lead:   "An automatic client update did not succeed, so no further devices get this version until an admin resumes the rollout.",
			facts:  facts(factOf("Client version", e.Attrs["client_version"]), factOf("Why", e.Attrs["reason"]), devFact, factOf("Run", e.Attrs["run_id"])),
			note:   "Devices that already have the new version keep it. Find out why on the device first: Resume tries the devices that failed again.",
			action: "Open Settings, Client updates", url: urlRef("/settings")})
	case "device.create":
		n.queueLocked(e.Resource, CatDevices, message{kind: kindDevice, title: "Device created: {{DEVICE}}",
			lead:  "A device was created by hand.",
			facts: facts([]fact{{"Device", "{{DEVICE}}"}}, factOf("By", e.UserEmail)), action: "Open the device", url: devURL})
	case "device.new_address":
		// Raised once per device and address (the device's history), never for
		// the first login after enrollment; folded into the digest over the cap.
		// A device drives these: a stolen key reconnecting from address after
		// address gets perSourceHour of the shared budget, not all of it.
		if !n.takeKeyLocked("address:"+e.Resource, perSourceHour, n.now()) {
			n.foldLocked(CatDevices)
			return
		}
		ip, _ := e.Attrs["client_ip"].(string)
		prevIP, _ := e.Attrs["previous_ip"].(string)
		loc, prevLoc := n.where(ip), n.where(prevIP)
		n.queueLocked(e.Resource, CatDevices, message{kind: kindAddress, title: fmt.Sprintf("Device connected from a new address: {{DEVICE}} from %v", e.Attrs["client_ip"]),
			lead:   "A device's tunnel connected from an address it has not used before.",
			facts:  facts([]fact{{"Device", "{{DEVICE}}"}}, factOf("New address", e.Attrs["client_ip"]), factOf("Location", loc), factOf("Previous address", withPlace(prevIP, prevLoc))),
			note:   "This is normal when a laptop travels or a home connection gets a new address. If it is not expected, disable the device.",
			action: "Review the device", url: devURL, geo: loc != "" || prevLoc != ""})
	case "passkey.register":
		// To its owner too, whatever they opted out of: a stolen session can
		// often add a passkey, and after 24 hours it opens SSH sessions
		// (ADR-0012). The owner is the one who knows it is not theirs.
		n.queueLocked(e.Resource, CatSecurity, message{kind: kindPasskey, title: "Passkey added for " + e.UserEmail, owner: e.UserEmail,
			lead:   "A passkey was added to this account. It can confirm dangerous actions now, and in 24 hours it can sign in to machines that allow it.",
			facts:  facts(factOf("Account", e.UserEmail), factOf("Passkey", e.Attrs["name"]), factOf("From", e.ClientAddress)),
			note:   "If the account's owner did not add it, delete it on their Profile (or an admin removes it under Users), then select Sign out, which ends every session of the account.",
			action: "Open your Profile", url: urlRef("/profile")})
	case "stepup.ok":
		// A passkey's signature counter at or below the stored one (counters
		// that are always 0 never get here): possibly a copied authenticator.
		if regressed, _ := e.Attrs["sign_count_regressed"].(bool); !regressed {
			return
		}
		n.queueLocked(e.Resource, CatSecurity, message{kind: kindCloned, title: "Passkey may be copied: " + e.UserEmail, owner: e.UserEmail,
			lead: "A passkey confirmed an action with a signature counter lower than, or equal to, the one it sent before. A real passkey only counts up, so this can mean the passkey was copied and another copy is in use.",
			facts: facts(factOf("Account", e.UserEmail), factOf("Passkey", e.Attrs["passkey"]), factOf("Counter now", e.Attrs["sign_count"]),
				factOf("Counter before", e.Attrs["stored_sign_count"]), factOf("Action", e.Attrs["action"]), factOf("From", e.ClientAddress)),
			note:   "Some passkey managers reset their counter after a restore. If the account's owner cannot explain it, delete the passkey on their Profile (or an admin removes it under Users) and select Sign out, which ends every session of the account.",
			action: "Open your Profile", url: urlRef("/profile")})
	case "user.role_mapped":
		// The identity provider's groups gave a person another role at sign-in
		// (roles_map). One email each, under the shared budget.
		n.queueLocked(e.Resource, CatAccounts, message{kind: kindAccount, title: fmt.Sprintf("Role changed at sign-in: %s is now %v", e.UserEmail, e.Attrs["to"]),
			lead:   "A person's role changed when they signed in, because their groups at the identity provider map to another role (Settings → Sign-in roles).",
			facts:  facts(factOf("Account", e.UserEmail), factOf("Was", e.Attrs["from"]), factOf("Now", e.Attrs["to"]), factOf("Signed in with", e.Attrs["provider"]), factOf("From", e.ClientAddress)),
			note:   "Their open sessions were ended so the new role applies at once. If this is not expected, check the person's groups at the identity provider and the role mapping in Settings.",
			action: "Open Users", url: urlRef("/users")})
	case "user.ssh_cert_issue":
		// ADR-0021 5c: to the owner too, like an added key: a certificate
		// reaches every service the account may connect to until the window ends.
		n.queueLocked(e.Resource, CatSecurity, message{kind: kindTerminal, title: "SSH certificate issued: " + e.UserEmail, owner: e.UserEmail,
			lead:   "An SSH certificate for terminal access was issued to this account. Until it expires, it reaches every service the account may connect to, from any SSH client that has it.",
			facts:  facts(factOf("Account", e.UserEmail), factOf("Serial", e.Attrs["serial"]), factOf("Key", e.Attrs["fingerprint"]), factOf("Valid until", utcTime(e.Attrs["valid_before"])), factOf("From", e.ClientAddress)),
			note:   "If the account's owner did not do this, an admin revokes every certificate at once by changing the account's role, disabling it, resetting its passkeys or turning terminal access off in Settings. The owner can also select Close on their Profile.",
			action: "Open your Profile", url: urlRef("/profile")})
	case "user.ssh_key_add", "user.terminal_open":
		// ADR-0020 §4: to the owner too, whatever they opted out of. A stolen
		// session with a fresh confirmation could add its own key and open a
		// window that outlives the session; the owner knows it was not them.
		title, lead := "SSH key added for terminal access: "+e.UserEmail,
			"An SSH key was added to this account for terminal access. While the account's terminal window is open, that key reaches every service the account may connect to."
		fs := facts(factOf("Account", e.UserEmail), factOf("Key", e.Attrs["name"]), factOf("Fingerprint", e.Attrs["fingerprint"]), factOf("From", e.ClientAddress))
		if e.Event == "user.terminal_open" {
			title, lead = "Terminal access opened: "+e.UserEmail,
				"This account opened terminal access: its SSH keys can reach devices' services from any SSH client until the window ends."
			fs = facts(factOf("Account", e.UserEmail), factOf("Open until", utcTime(e.Attrs["until"])), factOf("From", e.ClientAddress))
		}
		n.queueLocked(e.Resource, CatSecurity, message{kind: kindTerminal, title: title, owner: e.UserEmail, lead: lead, facts: fs,
			note:   "If the account's owner did not do this, an admin changes the account's role or disables it, which closes terminal access at once; then select Sign out to end its sessions.",
			action: "Open your Profile", url: urlRef("/profile")})
	case "service.public_create":
		// ADR-0020 §5: a page anyone with the link can open, until it expires.
		n.queueLocked(e.Resource, CatSecurity, message{kind: kindPublicLink, title: "Public link made: {{DEVICE}}",
			lead: "A device's web page was shared with a public link. Anyone who has the link can open the page, without an account, until it expires or is revoked.",
			facts: facts([]fact{{"Device", "{{DEVICE}}"}}, factOf("Service", e.Attrs["service_name"]), factOf("Made by", e.UserEmail),
				factOf("Works until", utcTime(e.Attrs["expires_at"])), factOf("From", e.ClientAddress)),
			note:   "If this is not expected, revoke the link on the device's page, under Services. Turning public links off in Settings ends every link at once.",
			action: "Review the device", url: urlRef("/devices/" + strings.TrimPrefix(e.Resource, "device:") + "?tab=services")})
	case "service.cert_changed":
		// ADR-0021 5b: an https page presented another certificate than the
		// one remembered. People see a warning; public links stop. The device
		// layer says which records are worth a mail (mail false: the page went
		// back to its certificate, or one more change within 10 minutes, which
		// the digest counts).
		if mail, ok := e.Attrs["mail"].(bool); ok && !mail {
			if restored, _ := e.Attrs["restored"].(bool); !restored {
				n.foldLocked(CatSecurity) // one more change within 10 minutes: in the digest
			}
			return
		}
		// A device's pages together get perSourceHour of the shared budget.
		if !n.takeKeyLocked("cert:"+e.Resource, perSourceHour, n.now()) {
			n.foldLocked(CatSecurity)
			return
		}
		n.queueLocked(e.Resource, CatSecurity, message{kind: kindWebCert, title: "Web page certificate changed: {{DEVICE}}",
			lead: "A device's web page presented a different certificate from the one RemoteHound remembered. People opening it see a warning they can continue past; its public links stop until an admin accepts the new certificate.",
			facts: facts([]fact{{"Device", "{{DEVICE}}"}}, factOf("Service", e.Attrs["service"]), factOf("Remembered", e.Attrs["remembered"]),
				factOf("Now", e.Attrs["fingerprint"])),
			note:   "Expected after the service was reinstalled or its certificate renewed: then select Accept the new certificate under Services. Otherwise something on the device's network may be pretending to be the page.",
			action: "Review the device", url: urlRef("/devices/" + strings.TrimPrefix(e.Resource, "device:") + "?tab=services")})
	case "device.login_enable":
		// ADR-0012: root on the device turned it on; nobody here did.
		n.queueLocked(e.Resource, CatDevices, message{kind: kindPasskeyLogin, title: "Passkey sign-in turned on: {{DEVICE}}",
			lead:   "An administrator of this machine turned on SSH sign-in with a passkey. The people allowed to use it can now open a shell there without the machine's password.",
			facts:  facts([]fact{{"Device", "{{DEVICE}}"}}, factOf("Account", e.Attrs["account"]), factOf("Who may use it", e.Attrs["who"])),
			note:   "If you did not expect this, turn it off on the device's page and check who has administrator access to the machine.",
			action: "Review the device", url: devURL})
	case "device.went_offline":
		// Raised by internal/presence only for devices with the switch on,
		// after the offline threshold, at most once per device per cooldown.
		lead := "A device's tunnel has been down long enough to count as offline."
		if after, _ := e.Attrs["after_restart"].(bool); after {
			lead = "A device that was connected before RemoteHound restarted has not reconnected."
		}
		n.queueLocked(e.Resource, CatDeviceStatus, message{kind: kindOffline, title: "Device went offline: {{DEVICE}}",
			lead:   lead,
			facts:  facts([]fact{{"Device", "{{DEVICE}}"}}, factOf("Offline since", utcTime(e.Attrs["offline_since"]))),
			note:   "If it should be on, check its power and network, or look at its client logs once it is back.",
			action: "Open the device", url: devURL})
	case "device.came_online":
		n.queueLocked(e.Resource, CatDeviceStatus, message{kind: kindOnline, title: "Device came online: {{DEVICE}}",
			lead:   "A device's tunnel connected again after it had been offline.",
			facts:  facts([]fact{{"Device", "{{DEVICE}}"}}, factOf("Offline since", utcTime(e.Attrs["offline_since"])), factOf("Offline for", minutesText(e.Attrs["offline_minutes"]))),
			action: "Open the device", url: devURL})
	case "firewall.entry_create", "firewall.entry_update":
		verb := map[string]string{"firewall.entry_create": "added", "firewall.entry_update": "changed"}[e.Event]
		owner := ownerRef(e.Attrs)
		title := fmt.Sprintf("Firewall allowlist %s: %v", verb, e.Attrs["cidr"])
		if owner != "" {
			title += " for " + owner
		}
		n.queueLocked(e.Resource, CatFirewall, message{kind: kindFirewall, title: title,
			lead: "An address was " + verb + " on the host firewall's allowlist.",
			facts: facts(factOf("Address", e.Attrs["cidr"]), factOf("Entry", e.Attrs["label"]), factOf("Ports", e.Attrs["profiles"]),
				factOf("Device", resRef("device", e.Attrs["device_id"])), factOf("Group", resRef("group", e.Attrs["group_id"])),
				factOf("By", e.UserEmail), factOf("Added by", e.Attrs["by"]), factOf("Reason", e.Attrs["reason"]), factOf("Expires", e.Attrs["expires_at"])),
			action: "Open the firewall", url: urlRef("/firewall")})
	case "firewall.knock_create":
		if auto, _ := e.Attrs["auto"].(bool); auto {
			// A device's own credential, made at enrollment (auto-knock): the
			// "New device joined" mail covers the enrollment, and install-over-SSH
			// refetches must not be able to spend the instant-mail budget.
			return
		}
		title := "Knock command created"
		if l, _ := e.Attrs["label"].(string); l != "" {
			title += ": " + l
		}
		if dev := resRef("device", e.Attrs["device_id"]); dev != "" {
			title += " for " + dev
		}
		n.queueLocked(e.Resource, CatFirewall, message{kind: kindKnock, title: title,
			lead: "A knock command was created: whoever holds it can open their own address on the protected ports for a while.",
			facts: facts(factOf("Knock command", e.Attrs["label"]), factOf("Device", resRef("device", e.Attrs["device_id"])),
				factOf("Ports", e.Attrs["profiles"]), factOf("By", e.UserEmail)),
			action: "Open the firewall", url: urlRef("/firewall")})
	case "firewall.knock_open":
		if known, _ := e.Attrs["known_addr"].(bool); known {
			return // an address seen before: the audit log has it, nobody is told
		}
		addr, _ := e.Attrs["addr"].(string)
		// One credential knocking from address after address (a copied knock
		// command) gets perSourceHour of the shared budget, not all of it.
		if !n.takeKeyLocked("knock_open:"+e.Resource, perSourceHour, n.now()) {
			n.foldLocked(CatFirewall)
			return
		}
		devID, _ := e.Attrs["device_id"].(string)
		dev := resRef("device", devID)
		auto, _ := e.Attrs["auto"].(bool)
		who, lead := "{{DEVICE}}", "A knock command opened an address on the host firewall."
		if dev != "" {
			who = dev
		}
		if auto {
			lead = "The device's own tunnel knocked (automatic knock), usually because its public address changed, and the host firewall opened that address."
		}
		var how []fact
		if auto {
			how = []fact{{"Knock", "automatic (the device's own credential)"}}
		}
		if blocked, _ := e.Attrs["geo_blocked"].(bool); blocked {
			c, _ := e.Attrs["country"].(string)
			how = append(how, fact{"Country rule", "from a blocked country (" + c + "); let in by its knock"})
		}
		prev, _ := e.Attrs["previous_addr"].(string)
		if prev == addr {
			prev = ""
		}
		action, url := "Open the firewall", urlRef("/firewall")
		if devID != "" {
			action, url = "Open the device", urlRef("/devices/"+devID+"?tab=firewall")
		}
		loc, prevLoc := n.where(addr), n.where(prev)
		n.queueLocked(e.Resource, CatFirewall, message{kind: kindKnock, title: "Knock opened " + addr + " for " + who,
			lead: lead,
			facts: facts(factOf("Device", dev), factOf("Knock command", "{{DEVICE}}"), how, factOf("Address", addr), factOf("Location", loc),
				factOf("Previous address", withPlace(prev, prevLoc)), factOf("Ports", e.Attrs["profiles"]), factOf("Until", e.Attrs["expires_at"])),
			note:   "If this address is not one you expect for this device or command, close the opening and delete the command on the Firewall screen.",
			action: action, url: url, geo: loc != "" || prevLoc != ""})
	}
}

// isProxyProvider: the identity namespaces of a sign-in proxy (internal/auth).
func isProxyProvider(v any) bool { return v == "proxy" || v == "proxy-sub" }

// wrongBrowserLocked: a web-page link, or the console's way back, was used by
// a browser that is not its owner's console session (ADR-0021 5a): the link
// leaked, or someone is replaying it. Mailed at once to admins and to the
// link's owner, who knows whether it was them on another browser.
func (n *Notifier) wrongBrowserLocked(e audit.Event) {
	owner, _ := e.Attrs["owner"].(string)
	n.queueLocked("", CatSecurity, message{kind: kindLinkMisuse, title: "Web-page link used from another browser", ownerID: owner,
		lead: "A link to a device's web page that a RemoteHound user opened was used by a browser that is not signed in to that user's console session. The page was not opened.",
		facts: facts(factOf("Link opened by", "{{OWNER}}"), factOf("Service", e.Attrs["service"]), factOf("Used from", withPlace(e.ClientAddress, n.where(e.ClientAddress))),
			factOf("Browser", e.UserAgent), factOf("Signed in there as", e.UserEmail)),
		note:   "If the link's owner did not open it from another browser, the link was copied from their browser or a message. Ask them to sign out, which ends every session of the account, and check where the link could have been seen.",
		action: "Open the audit log", url: urlRef("/audit")})
}

// dailyCountLocked counts one event for the daily accounts digest.
func (n *Notifier) dailyCountLocked(kind, src string) {
	d := &n.daily
	if d.since.IsZero() {
		d.since = n.now()
	}
	if d.counts == nil {
		d.counts, d.sources = map[string]int{}, map[string]map[string]int{}
	}
	d.counts[kind]++
	if src == "" {
		return
	}
	m := d.sources[kind]
	if m == nil {
		m = map[string]int{}
		d.sources[kind] = m
	}
	if _, ok := m[src]; ok || len(m) < 1024 {
		m[src]++
	}
}

// takeDailyLocked returns the daily digest when a day has passed since it
// began (and starts the next), or ok=false.
func (n *Notifier) takeDailyLocked() (d dailyDigest, ok bool) {
	now := n.now()
	if n.daily.since.IsZero() {
		n.daily.since = now
	}
	if now.Sub(n.daily.since) < DailyInterval {
		return dailyDigest{}, false
	}
	d, n.daily = n.daily, dailyDigest{since: now}
	return d, len(d.counts) > 0
}

// where is Locate for addr ("" without it, or when nothing is known).
func (n *Notifier) where(addr string) string {
	if n.Locate == nil || addr == "" {
		return ""
	}
	return n.Locate(addr)
}

// withPlace: "203.0.113.7 (Berlin, Germany)", or addr alone.
func withPlace(addr, place string) string {
	if addr == "" || place == "" {
		return addr
	}
	return addr + " (" + place + ")"
}

// ownerRef names whom a firewall entry belongs to (device, else group, else
// its label), resolved at send time.
func ownerRef(attrs map[string]any) string {
	if d := resRef("device", attrs["device_id"]); d != "" {
		return d
	}
	if g := resRef("group", attrs["group_id"]); g != "" {
		return "group " + g
	}
	l, _ := attrs["label"].(string)
	return l
}

// taskFailedLocked: the first failure of a task schedule in an hour is an
// instant email (category tasks, under the hourly cap); the rest are a
// digest line, so a fleet-wide failure is one email plus a count.
func (n *Notifier) taskFailedLocked(e audit.Event) {
	sch, _ := e.Attrs["schedule_id"].(string)
	key := "task|" + sch
	if t, ok := n.taskSeen[key]; ok && n.now().Sub(t) < taskFailQuiet {
		n.countLocked(taskFailKind, fmt.Sprint(e.Attrs["task"]))
		return
	}
	n.taskSeen[key] = n.now()
	if len(n.taskSeen) > 4096 {
		n.taskSeen = map[string]time.Time{key: n.now()}
	}
	dev, _ := e.Attrs["device_id"].(string)
	n.queueLocked("device:"+dev, CatTasks, message{kind: kindTask, title: fmt.Sprintf("Task %v %v on {{DEVICE}}", e.Attrs["task"], e.Attrs["status"]),
		lead: "A device task did not succeed.",
		facts: facts([]fact{{"Device", "{{DEVICE}}"}}, factOf("Task", e.Attrs["task"]), factOf("Status", e.Attrs["status"]),
			factOf("Exit code", e.Attrs["exit"]), factOf("Run", strings.TrimPrefix(e.Resource, "task_run:"))),
		note:   "Further failures of this task in the next hour are counted in the digest instead.",
		action: "Open task history", url: urlRef("/tasks?tab=history")})
}

// utcTime shows an RFC 3339 attribute as "2006-01-02 15:04 UTC" (nil when
// absent or unreadable, so factOf drops it).
func utcTime(v any) any {
	s, _ := v.(string)
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil
	}
	return t.UTC().Format("2006-01-02 15:04") + " UTC"
}

// minutesText shows a whole number of minutes as "45 min", "2 h 5 min" or
// "3 days 4 h" (nil when absent).
func minutesText(v any) any {
	var m int
	switch x := v.(type) {
	case int:
		m = x
	case int64:
		m = int(x)
	case float64:
		m = int(x)
	default:
		return nil
	}
	switch d, h := m/(24*60), m/60%24; {
	case m < 60:
		return fmt.Sprintf("%d min", m)
	case d == 1:
		return fmt.Sprintf("1 day %d h", h)
	case d > 1:
		return fmt.Sprintf("%d days %d h", d, h)
	default:
		return fmt.Sprintf("%d h %d min", h, m%60)
	}
}

// listText joins a list attribute ([]string, or []any after a JSON round
// trip) with commas; anything else is returned as it is.
func listText(v any) any {
	var parts []string
	switch l := v.(type) {
	case []string:
		parts = l
	case []any:
		for _, x := range l {
			parts = append(parts, fmt.Sprint(x))
		}
	default:
		return v
	}
	return strings.Join(parts, ", ")
}

// poolText is the entries trimmed from a provisioning code's pool, with the
// pool size: "avd-1, avd-2 (keeps the newest 3)". Unchanged when none were.
func poolText(names, keep any) any {
	l := listText(names)
	if s, ok := l.(string); ok && s != "" && keep != nil {
		return fmt.Sprintf("%s (keeps the newest %v)", s, keep)
	}
	return l
}

func (n *Notifier) describe(resource string) string {
	if n.Describe != nil {
		if d := n.Describe(resource); d != "" {
			return d
		}
	}
	return resource
}

func (n *Notifier) link(path string) string {
	if n.PublicURL == nil {
		return path
	}
	return strings.TrimRight(n.PublicURL(), "/") + path
}

func (n *Notifier) initLocked() {
	if n.taskSeen == nil {
		n.taskSeen = map[string]time.Time{}
	}
	if n.dg.counts == nil {
		n.dg = digest{since: n.now(), counts: map[string]int{}, sources: map[string]map[string]int{}, foldedBy: map[string]int{}}
	}
}

func (n *Notifier) countLocked(kind, src string) {
	n.dg.counts[kind]++
	if src == "" {
		return
	}
	m := n.dg.sources[kind]
	if m == nil {
		m = map[string]int{}
		n.dg.sources[kind] = m
	}
	if _, ok := m[src]; ok || len(m) < 1024 {
		m[src]++
	}
}

// queueLocked adds an instant email, or folds it into the digest when the
// hourly cap or the queue is full (a burst of real events stays readable).
//
// The categories in ownBudget have an hourly budget of their own and never
// use the shared one: devices drive their volume (online/offline notices,
// which operators can also switch on in bulk; a fleet-wide false positive
// putting many devices at risk), so they must not be able to push
// new-device, firewall or knock emails into the digest (THREAT_MODEL D3).
func (n *Notifier) queueLocked(resource, category string, m message) {
	now := n.now()
	budget, limit := &n.sentTimes, instantPerHour
	if own, ok := ownBudget[category]; ok {
		if n.catTimes == nil {
			n.catTimes = map[string][]time.Time{}
		}
		b := n.catTimes[category]
		budget, limit = &b, own
		defer func() { n.catTimes[category] = b }()
	}
	if m.owner != "" || m.ownerID != "" {
		key := m.owner
		if key == "" {
			key = "id:" + m.ownerID
		}
		// Each account has its own budget and the queue cap does not apply:
		// neither other events nor someone busy with their own account can
		// keep this from being sent.
		if n.takeKeyLocked("owner:"+key, instantPerHour, now) {
			n.queue = append(n.queue, instant{resource: resource, category: category, msg: m})
		} else {
			n.foldLocked(category)
		}
		return
	}
	if m.kind == kindPasskeyLogin {
		// Devices drive these: a looping one must not use up the budget of
		// other alerts, nor of other devices.
		budget = &n.loginTimes
		if !n.takeKeyLocked("login:"+resource, loginPerDeviceHour, now) {
			n.foldLocked(category)
			return
		}
	}
	keep := (*budget)[:0]
	for _, t := range *budget {
		if now.Sub(t) < time.Hour {
			keep = append(keep, t)
		}
	}
	*budget = keep
	if len(*budget) >= limit || len(n.queue) >= maxQueue {
		n.foldLocked(category)
		return
	}
	*budget = append(*budget, now)
	n.queue = append(n.queue, instant{resource: resource, category: category, msg: m})
}

// ownBudget: categories with an hourly email budget of their own (see
// queueLocked).
var ownBudget = map[string]int{CatDeviceStatus: statusPerHour, CatPosture: posturePerHour, CatIntegrity: integrityPerHour}

// loginPerDeviceHour: "passkey sign-in turned on" emails per device and hour.
const loginPerDeviceHour = 3

// perSourceHour: "connected from a new address" emails per device, and
// "knock opened an address" emails per knock credential, per hour; more are
// counted in the digest. They still use the shared budget, so one device or
// copied knock command cannot use it all (THREAT_MODEL D3).
const perSourceHour = 3

// healthDigestsPerHour: the health digest's own budget. It goes out at most
// once per digest window (15 minutes), so this never holds a real one back,
// and it never takes from the shared budget other alerts use.
const healthDigestsPerHour = 4

// takeKeyLocked spends one of key's perHour slots, or reports that they are
// used up.
func (n *Notifier) takeKeyLocked(key string, perHour int, now time.Time) bool {
	if n.keyTimes == nil {
		n.keyTimes = map[string][]time.Time{}
	}
	for k, ts := range n.keyTimes { // bounded: only keys used in the last hour stay
		ts = slices.DeleteFunc(ts, func(t time.Time) bool { return now.Sub(t) >= time.Hour })
		if len(ts) == 0 {
			delete(n.keyTimes, k)
		} else {
			n.keyTimes[k] = ts
		}
	}
	if len(n.keyTimes[key]) >= perHour {
		return false
	}
	n.keyTimes[key] = append(n.keyTimes[key], now)
	return true
}

// foldLocked counts an event in the next digest, which then always goes out.
func (n *Notifier) foldLocked(category string) {
	n.dg.folded++
	n.dg.foldedBy[category]++
	n.stats.Folded++
}

// SendQueued sends waiting instant emails (job notify-send, every 10 s).
func (n *Notifier) SendQueued(ctx context.Context) error {
	if !n.Configured() {
		return nil
	}
	n.mu.Lock()
	q := n.queue
	n.queue = nil
	n.mu.Unlock()
	var firstErr error
	var again []instant
	for _, it := range q {
		if ctx.Err() != nil { // the job's time ran out: the rest waits for the next run, untried
			again = append(again, it)
			continue
		}
		failed, err := n.deliverTo(ctx, []string{it.category}, "", n.render(it), it.retry)
		if err == nil {
			continue
		}
		if firstErr == nil {
			firstErr = err
		}
		if it.attempts++; it.attempts < maxSendAttempts && !failed.empty() {
			it.retry = failed // only who missed it: no one gets it twice
			again = append(again, it)
		}
	}
	if len(again) > 0 {
		n.mu.Lock()
		n.queue = append(again, n.queue...) // oldest first
		if len(n.queue) > maxQueue {
			// Over the cap: mails about a user's own account (they cannot be
			// turned off) always stay; others beyond the cap go into the digest.
			n.initLocked()
			room := maxQueue
			for _, it := range n.queue {
				if it.msg.owner != "" || it.msg.ownerID != "" {
					room--
				}
			}
			kept := make([]instant, 0, maxQueue)
			for _, it := range n.queue {
				switch {
				case it.msg.owner != "" || it.msg.ownerID != "":
					kept = append(kept, it)
				case room > 0:
					kept = append(kept, it)
					room--
				default:
					n.foldLocked(it.category)
				}
			}
			n.queue = kept
		}
		n.mu.Unlock()
	}
	return firstErr
}

// Digest builds and sends the security digest when something happened
// (job notify-digest, every 15 min). Nothing to report: no email.
func (n *Notifier) Digest(ctx context.Context) error {
	if !n.Configured() {
		return nil
	}
	var cur Counters
	if n.Counters != nil {
		cur = n.Counters()
	}
	n.mu.Lock()
	n.initLocked()
	dg := n.dg
	prev := n.prev
	n.prev = cur
	n.dg = digest{since: n.now(), counts: map[string]int{}, sources: map[string]map[string]int{}, foldedBy: map[string]int{}}
	hl, more := n.health, n.healthMore
	n.health, n.healthMore = nil, 0
	daily, dailyDue := n.takeDailyLocked()
	healthOK := len(hl) == 0 || n.takeKeyLocked("health_digest", healthDigestsPerHour, n.now())
	if !healthOK { // over the hourly cap: kept for the next window
		n.health, n.healthMore = hl, more
	}
	n.mu.Unlock()

	var firstErr error
	if len(hl) > 0 && healthOK {
		items := make([]item, 0, len(hl)+1)
		for _, l := range hl {
			items = append(items, item{n.describe(l.resource) + ": " + l.title + " — " + l.reason, n.link("/devices/" + strings.TrimPrefix(l.resource, "device:") + "?tab=health")})
		}
		if more > 0 {
			items = append(items, item{text: fmt.Sprintf("and %d more (see Overview → Health)", more)})
		}
		firstErr = n.deliver(ctx, CatHealth, message{kind: kindHealth, title: fmt.Sprintf("Device health: %d newly critical", len(hl)+more),
			lead:  "These devices newly turned critical on a health rule (each device and rule is mailed at most once a day).",
			items: items, action: "Open fleet health", url: n.link("/")})
	}
	if dailyDue {
		if err := n.deliver(ctx, CatAccounts, renderDaily(daily, n.now(), n.link("/audit"))); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	msg, any := renderDigest(dg, prev, cur, n.now(), n.link("/audit"), n.link("/firewall"))
	if !any {
		return firstErr
	}
	if n.LivePublicLinks != nil {
		if live := n.LivePublicLinks(); live > 0 {
			msg.items = append(msg.items, item{text: fmt.Sprintf("Public links live now: %d (anyone with one can open a device's web page)", live)})
		}
	}
	if err := n.deliver(ctx, CatSecurity, msg); err != nil && firstErr == nil {
		firstErr = err
	}
	// Events folded into it were meant for their own category's recipients
	// (devices, firewall, posture…). Those who do not get the security digest
	// get a short count of their kind instead (not the digest's sources and
	// sign-in failures), so a held-back alert is never lost to them.
	var names []string
	total := 0
	for c, k := range dg.foldedBy {
		if c != CatSecurity {
			names = append(names, c)
			total += k
		}
	}
	if len(names) == 0 {
		return firstErr
	}
	slices.Sort(names)
	items := make([]item, 0, len(names))
	for _, c := range names {
		items = append(items, item{text: fmt.Sprintf("%s: %d", c, dg.foldedBy[c])})
	}
	held := message{kind: kindNotice, title: fmt.Sprintf("%d alerts held back", total),
		lead:  "More alerts arrived than the hourly email limit allows. These were counted instead of sent one by one; the detail is in the audit log.",
		items: items, action: "Open the audit log", url: n.link("/audit")}
	if err := n.deliverExcept(ctx, names, CatSecurity, held); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// healthLine is one device's newly critical rule, for the health digest.
type healthLine struct{ resource, title, reason string }

// blockedAlarm: blocked-packet growth per profile in one digest window that
// is worth an email on its own (a scan or a flood, not background noise).
const blockedAlarm = 500

// knockMissAlarm: wrong-port knock datagrams in one digest window worth an
// email on their own. A device that loses its first datagram on flaky Wi-Fi
// makes 2, a wrong clock 3; a port spray makes many more.
const knockMissAlarm = 5

func renderDigest(dg digest, prev, cur Counters, now time.Time, auditURL, firewallURL string) (message, bool) {
	var lines []string
	alarm := false
	kinds := make([]string, 0, len(dg.counts))
	for k := range dg.counts {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		lines = append(lines, fmt.Sprintf("- %s: %d%s", k, dg.counts[k], topSources(dg.sources[k])))
		switch {
		case strings.HasPrefix(k, "Refused knocks"), strings.HasPrefix(k, "Addresses banned"):
			alarm = true
		case strings.HasPrefix(k, "Wrong or unusable enrollment") && dg.counts[k] >= 5:
			alarm = true
		case strings.HasPrefix(k, "Failed sign-ins") && dg.counts[k] >= 3:
			alarm = true
		case k == taskFailKind && dg.counts[k] >= 5:
			alarm = true
		case dg.counts[k] >= 20:
			alarm = true
		}
	}
	if d := cur.KnockJunk - prev.KnockJunk; d > 0 && prev.KnockJunk >= 0 {
		lines = append(lines, fmt.Sprintf("- Junk knock datagrams (bad format or unknown knock command — possibly forged): %d%s", d, topSources64(cur.TopKnockSources)))
		alarm = alarm || d >= 10
	}
	if d := cur.KnockMisses - prev.KnockMisses; d > 0 {
		lines = append(lines, fmt.Sprintf("- Wrong-port knock datagrams for a real knock command: %d%s", d, topSources64(cur.TopKnockMisses)))
		alarm = alarm || d >= knockMissAlarm
	}
	if d := cur.KnockThrottled - prev.KnockThrottled; d > 0 {
		lines = append(lines, fmt.Sprintf("- Knock datagrams ignored from throttled sources (a spray): %d", d))
		alarm = true
	}
	profiles := make([]string, 0, len(cur.BlockedPackets))
	for p := range cur.BlockedPackets {
		profiles = append(profiles, p)
	}
	sort.Strings(profiles)
	for _, p := range profiles {
		d := cur.BlockedPackets[p] - prev.BlockedPackets[p]
		if d > 0 && prev.BlockedPackets != nil {
			lines = append(lines, fmt.Sprintf("- Packets blocked (or that would be, in monitor mode) on %s: %d", p, d))
			alarm = alarm || d >= blockedAlarm
		}
	}
	if dg.folded > 0 {
		cats := make([]string, 0, len(dg.foldedBy))
		for c, k := range dg.foldedBy {
			cats = append(cats, fmt.Sprintf("%s %d", c, k))
		}
		sort.Strings(cats)
		lines = append(lines, fmt.Sprintf("- Events not mailed one by one (over %d emails an hour, %d device online/offline or %d devices at risk): %d (%s) — see the Audit screen", instantPerHour, statusPerHour, posturePerHour, dg.folded, strings.Join(cats, ", ")))
		alarm = true
	}
	if !alarm || len(lines) == 0 {
		return message{}, false
	}
	subject := "Security digest: " + strings.SplitN(strings.TrimPrefix(lines[0], "- "), ":", 2)[0]
	if len(lines) > 1 {
		subject += fmt.Sprintf(" and %d more", len(lines)-1)
	}
	items := make([]item, len(lines))
	for i, l := range lines {
		items[i] = item{text: strings.TrimPrefix(l, "- ")}
	}
	return message{kind: kindSecurity, title: subject,
		lead:  fmt.Sprintf("Security events between %s and %s (UTC).", dg.since.UTC().Format("2006-01-02 15:04"), now.UTC().Format("2006-01-02 15:04")),
		items: items,
		note: "Many refused or junk knocks from changing addresses usually mean someone is guessing or replaying; " +
			"a jump in blocked packets is a scan or a flood. Neither gets in on its own — devices still need their keys — " +
			"but check that the sources are not your own devices.",
		action: "Open the audit log", url: auditURL, after: "Firewall: " + firewallURL}, true
}

// renderDaily is the accounts digest: one line per kind, with the top sources.
func renderDaily(d dailyDigest, now time.Time, auditURL string) message {
	kinds := make([]string, 0, len(d.counts))
	total := 0
	for k, c := range d.counts {
		kinds = append(kinds, k)
		total += c
	}
	sort.Strings(kinds)
	items := make([]item, 0, len(kinds))
	for _, k := range kinds {
		items = append(items, item{text: fmt.Sprintf("%s: %d%s", k, d.counts[k], topSources(d.sources[k]))})
	}
	return message{kind: kindAccount, title: fmt.Sprintf("Daily sign-in digest: %d refused", total),
		lead: fmt.Sprintf("Sign-ins refused between %s and %s (UTC). Each address is counted at most once an hour.",
			d.since.UTC().Format("2006-01-02 15:04"), now.UTC().Format("2006-01-02 15:04")),
		items:  items,
		note:   "These people got past the sign-in proxy but have no RemoteHound account, or theirs is disabled. Add the ones who should have access under Users, or map their groups to a role in Settings.",
		action: "Open the audit log", url: auditURL}
}

func topSources(m map[string]int) string {
	conv := make(map[string]int64, len(m))
	for k, v := range m {
		conv[k] = int64(v)
	}
	return topSources64(conv)
}

func topSources64(m map[string]int64) string {
	if len(m) == 0 {
		return ""
	}
	type kv struct {
		k string
		v int64
	}
	var xs []kv
	for k, v := range m {
		xs = append(xs, kv{k, v})
	}
	sort.Slice(xs, func(i, j int) bool { return xs[i].v > xs[j].v || (xs[i].v == xs[j].v && xs[i].k < xs[j].k) })
	if len(xs) > topSourcesPerKind {
		xs = xs[:topSourcesPerKind]
	}
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = fmt.Sprintf("%s ×%d", x.k, x.v)
	}
	more := ""
	if len(m) > topSourcesPerKind {
		more = fmt.Sprintf(", %d more sources", len(m)-topSourcesPerKind)
	}
	return " (top: " + strings.Join(parts, ", ") + more + ")"
}

// deliver sends one message to every recipient of category: each admin's
// email (when SMTP is set up) and each channel that takes the category.
func (n *Notifier) deliver(ctx context.Context, category string, m message) error {
	return n.deliverAny(ctx, []string{category}, m)
}

// deliverAny sends m once to every channel and recipient that wants any of
// categories (the first names it in logs).
func (n *Notifier) deliverAny(ctx context.Context, categories []string, m message) error {
	return n.deliverExcept(ctx, categories, "", m)
}

// deliverExcept is deliverAny, leaving out every channel and recipient that
// wants except (they got the fuller message already).
func (n *Notifier) deliverExcept(ctx context.Context, categories []string, except string, m message) error {
	_, err := n.deliverTo(ctx, categories, except, m, nil)
	return err
}

// deliverTo is deliverExcept limited to only's targets when only is set, and
// reports the targets that failed.
func (n *Notifier) deliverTo(ctx context.Context, categories []string, except string, m message, only *targets) (*targets, error) {
	category := categories[0]
	failed := &targets{}
	subject, body := m.subject(), m.text()
	n.mu.Lock()
	chs := append([]Channel(nil), n.channels...)
	n.mu.Unlock()
	var firstErr error
	for _, c := range chs {
		if !slices.ContainsFunc(categories, c.wants) || (except != "" && c.wants(except)) {
			continue
		}
		if only != nil && !slices.Contains(only.channels, c.ID) {
			continue
		}
		if err := n.sendChannel(ctx, c, subject, body); err != nil {
			failed.channels = append(failed.channels, c.ID)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	var to []string
	if n.Recipients != nil && n.Mailer != nil {
		var skip []string
		if except != "" {
			skip = n.Recipients(except)
		}
		for _, cat := range categories {
			for _, addr := range n.Recipients(cat) {
				if !slices.Contains(to, addr) && !slices.Contains(skip, addr) {
					to = append(to, addr)
				}
			}
		}
	}
	if m.owner != "" && n.Mailer != nil && !slices.Contains(to, m.owner) {
		to = append(slices.Clone(to), m.owner)
	}
	for _, addr := range to {
		if only != nil && !slices.Contains(only.addrs, addr) {
			continue
		}
		footer := "You get this because you are a RemoteHound admin. Choose which notifications you get on your Profile."
		if addr == m.owner {
			footer = "You get this because it is about your RemoteHound account. It cannot be turned off."
		}
		err := n.Mailer.Send(ctx, addr, subject, body+"\n--\n"+footer+" "+n.link("/profile")+"\n", m.html(footer, n.link("/profile")))
		n.mu.Lock()
		if err != nil {
			n.stats.Failed++
			n.stats.LastError = err.Error()
			failed.addrs = append(failed.addrs, addr)
			if firstErr == nil {
				firstErr = err
			}
		} else {
			n.stats.Sent++
			n.stats.LastSentAt = n.now()
		}
		n.mu.Unlock()
		if err != nil {
			logx.L().WarnContext(ctx, "Notification email not sent", logx.Event("notify.failed"), slog.String("app.category", category), logx.Err(err))
		} else {
			logx.L().InfoContext(ctx, "Notification email sent", logx.Event("notify.sent"), slog.String("app.category", category))
		}
	}
	return failed, firstErr
}

// Test sends a test email to one address (Settings → Send test email).
func (n *Notifier) Test(ctx context.Context, to string) error {
	if !n.EmailConfigured() {
		return fmt.Errorf("email is not configured (RH_SMTP_HOST is empty)")
	}
	m := message{kind: kindNotice, title: "Test email", lead: "This is a test from RemoteHound. If you can read it, notifications can reach you.",
		action: "Open settings", url: n.link("/settings")}
	err := n.Mailer.Send(ctx, to, m.subject(), m.text(), m.html("Sent from Settings → Send test email.", ""))
	n.mu.Lock()
	if err != nil {
		n.stats.Failed++
		n.stats.LastError = err.Error()
	} else {
		n.stats.Sent++
		n.stats.LastSentAt = n.now()
	}
	n.mu.Unlock()
	return err
}

// Snapshot returns the notifier's health.
func (n *Notifier) Snapshot() Stats {
	if n == nil {
		return Stats{}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.stats
	s.Configured = n.Mailer != nil
	s.Queued = len(n.queue)
	return s
}
