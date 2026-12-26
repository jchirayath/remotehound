package notify

import (
	"fmt"
	"strings"

	"github.com/jchirayath/remotehound/internal/core/audit"
)

// integrityNote is the shared advice: what a signal can mean, and where the
// operator's steps are. A signal is a sign, not proof (ADR-0018).
const integrityNote = "If nobody you know did this, treat the server as compromised: follow \"If the server is compromised\" in the runbook (rotate the secrets, check who has access to the host)."

// integrityLocked turns an integrity.* audit record (ADR-0018) into one
// instant e-mail under the integrity budget. Every one is sent, whatever its
// outcome: the record itself is the anomaly.
func (n *Notifier) integrityLocked(e audit.Event) {
	at := func(k string) any { return e.Attrs[k] }
	from := e.ClientAddress
	if ip, ok := e.Attrs["client_ip"].(string); ok && ip != "" {
		from = ip
	}
	m := message{kind: kindIntegrity, action: "Open the audit log", url: urlRef("/audit?event=" + e.Event), note: integrityNote}
	switch e.Event {
	case "integrity.session_unclaimed":
		why := "nobody had connected to this device's service in the previous 12 hours"
		if r, _ := e.Attrs["reason"].(string); r == "not_guacd" {
			why = "it came from an address that is not Guacamole's (guacd)"
		}
		m.title = fmt.Sprintf("Connection nobody asked for: {{DEVICE}} (%v)", at("service"))
		m.lead = "A remote-desktop connection reached this device without anyone selecting Connect in RemoteHound, and " + why + ". Someone may be making Guacamole connections with RemoteHound's Guacamole key, or something else on the internal network is reaching the device."
		m.facts = facts([]fact{{"Device", "{{DEVICE}}"}}, factOf("Service", at("service")), factOf("From (internal)", at("origin")), factOf("Session", at("session_id")))
		m.note = "End the session on the Sessions screen if it is still open. " + integrityNote
		m.action, m.url = "Open sessions", urlRef("/sessions")
	case "integrity.guac_link_forged":
		m.title = "Forged connect link refused"
		m.lead = "A connect link was opened with RemoteHound's Guacamole key, but RemoteHound never issued it. It was refused. Whoever made it has the key (RH_GUAC_JSON_SECRET)."
		m.facts = facts(factOf("Signed in as", e.UserEmail), factOf("From", from))
		m.note = "Rotate RH_GUAC_JSON_SECRET (runbook, \"Rotate secrets\"). " + integrityNote
	case "integrity.session_forged":
		m.title = "Forged sign-in refused"
		m.lead = "A browser presented a correctly signed RemoteHound session that RemoteHound never issued. It was refused. Whoever made it has the server's secret key (RH_SECRET_KEY)."
		m.facts = facts(factOf("Claimed account", at("claimed_email")), factOf("Claimed sign-in time", at("issued_at")), factOf("From", from))
		m.note = "Rotate RH_SECRET_KEY (runbook, \"Rotate secrets\"): it also signs everyone out. " + integrityNote
	case "integrity.state_changed":
		switch w, _ := e.Attrs["when"].(string); w {
		case "stopped":
			m.title = "State file changed while RemoteHound was stopped"
			m.lead = "state.json did not match its checksum when RemoteHound started. Something other than RemoteHound wrote it while it was stopped. RemoteHound started with the changed file."
			m.note = "Expected only if you restored a backup by hand. Otherwise check users, roles, devices and firewall entries for changes you did not make. " + integrityNote
			if k, _ := e.Attrs["key_changed"].(bool); k {
				m.note = "The server's secret key also seems to have changed (every setting's fingerprint differs), and the checksum is keyed with it: expected once if you just rotated RH_SECRET_KEY. That hint comes from the same file, so if you did not rotate it, check users, roles, devices and firewall entries. " + integrityNote
			}
		case "checksum_missing":
			m.title = "State file checksum was deleted"
			m.lead = "RemoteHound started and found no checksum for state.json, although an earlier start wrote one. Removing it is how an edit to the file would be hidden. RemoteHound started with the file as it is."
			m.note = "Expected only if you copied the data folder without state.json.mac. Otherwise check users, roles, devices and firewall entries for changes you did not make. " + integrityNote
		case "future_times":
			m.title = "State file holds sign-in times in the future"
			m.lead = "RemoteHound's sign-in record in state.json held times later than now. RemoteHound never writes those; set far ahead, they would let forged sign-ins through. RemoteHound reset them to now."
			m.note = "Check users, roles, devices and firewall entries for changes you did not make. " + integrityNote
		case "recovered":
			m.title = "RemoteHound started from a backup of its state"
			m.lead = "state.json could not be read, so RemoteHound started from its newest backup. Changes since that backup are lost, and the backup cannot be checked against a checksum."
			m.note = "Check users, roles, devices and firewall entries. If nothing damaged the disk, someone may have broken the file on purpose. " + integrityNote
		case "history_stopped", "history_running":
			m.title = "Session history was edited"
			m.lead = "history.jsonl, the record of ended sessions, no longer checks out: a record was changed, moved or removed, or the newest ones were cut off. Every record carries a keyed checksum that chains it to the one before, and state.json keeps the newest."
			if w == "history_stopped" {
				m.lead += " This was found when RemoteHound started: the file changed while it was stopped."
			} else {
				m.lead += " This was found while RemoteHound was running: something other than RemoteHound wrote the file."
			}
			if mv, _ := e.Attrs["moved_to"].(string); mv != "" {
				m.lead += " No record checked out, so the file was moved aside (" + mv + ") and a new one started: sessions from now on are protected again."
			}
			m.note = "Records that fail their checksum are left out of the Sessions screen and of every check that reads them. Expected only if you restored history.jsonl from a different backup than state.json, or rotated RH_SECRET_KEY (the checksum is keyed with it). Otherwise compare the file with your backups and the audit log's session.open records. " + integrityNote
		default:
			m.title = "State file changed by something other than RemoteHound"
			m.lead = "state.json on disk no longer matches what RemoteHound wrote. RemoteHound did not load the change and overwrites the file at its next change; the edited file was kept for you to inspect."
			m.note = "Nothing should write this file while RemoteHound runs. " + integrityNote
		}
		m.facts = facts(factOf("Kept as", at("kept_as")), factOf("Problems", at("error")), factOf("Moved aside as", at("moved_to")))
	case "integrity.audit_broken":
		m.title = "Audit log was edited"
		m.lead = "The audit log's hash chain no longer checks out: a record was changed or removed."
		m.facts = facts(factOf("First problem", at("error")))
		m.note = "Keep a copy of the audit log and compare it with your backups. " + integrityNote
	case "integrity.restart_changed":
		if first, _ := e.Attrs["first_start"].(bool); first {
			m.title = "RemoteHound started without a record of earlier starts"
			m.lead = "This server already has users, but no record of a previous start. That is expected once, the first time a version with these checks starts. Later it means someone removed the record from state.json."
			m.facts = facts(factOf("Version", at("version_to")))
			m.note = "From now on every start with a different version or configuration is reported. If you did not just upgrade, " + strings.ToLower(integrityNote[:1]) + integrityNote[1:]
			m.action, m.url = "Open services", urlRef("/services")
			break
		}
		m.title = "RemoteHound restarted with changes"
		m.lead = "RemoteHound started with a different version or configuration than last time. This is expected after a deploy or a configuration change."
		changed := listText(at("changed"))
		if all, _ := e.Attrs["all_changed"].(bool); all {
			changed = "every setting (the server's secret key changed, so no other comparison is possible)"
		}
		m.facts = facts(factOf("Version", versionChange(at("version_from"), at("version_to"))), factOf("Settings changed", changed),
			factOf("Settings added", listText(at("added"))), factOf("Settings removed", listText(at("removed"))))
		m.note = "Values are never shown, only which settings changed. If nobody deployed or changed the configuration, someone changed the server. " + integrityNote
		m.action, m.url = "Open services", urlRef("/services")
	default:
		m.title = "Integrity signal: " + strings.TrimPrefix(e.Event, "integrity.")
		m.lead = "RemoteHound saw something only an intruder or a leaked secret should cause."
	}
	n.queueLocked(e.Resource, CatIntegrity, m)
}

// versionChange is "a → b", "" when neither is known or they are equal.
func versionChange(from, to any) any {
	f, t := fmt.Sprint(from), fmt.Sprint(to)
	if from == nil || to == nil || f == t {
		return nil
	}
	return f + " → " + t
}
