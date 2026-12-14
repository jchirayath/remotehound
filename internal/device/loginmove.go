package device

import (
	"context"
	"maps"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/posture"
)

// Moving saved logins after a re-enrollment (ADR-0017). A re-enrolled machine
// is a new device and inherits nothing: anyone with a code can claim a
// hostname. So a person moves the logins, per old entry, after seeing both.
// Only the caller's own personal logins move; the shared ones only for admins. Secrets are opened and sealed again for the new
// device in here; no API returns them.

// MoveQuiet is how long the old entry must have been offline before anything
// moves: longer than a live client's longest reconnect delay (about 7.5
// minutes), so a machine that dropped for a moment, was told to reconnect, or
// waits out a server restart is not taken for one that is gone.
const MoveQuiet = 10 * time.Minute

// Why one login stays on the old entry.
const (
	MoveNoService   = "NO_SERVICE"  // the new device does not have this service
	MoveHasLogin    = "HAS_LOGIN"   // the new device already has one; never overwritten
	MoveCertificate = "CERTIFICATE" // the old RDP service verifies the certificate, the new one does not
	MoveNLA         = "NLA"         // the old RDP service requires NLA, the new one does not
)

// Whose login it is.
const (
	sharedLogin   = "shared"   // Service.CredentialSealed: everyone's
	personalLogin = "personal" // model.Credential: the caller's own
)

// MoveLogin is one saved login on an older entry. Never the secret.
type MoveLogin struct {
	Service  string `json:"service"`
	Scope    string `json:"scope"` // personal | shared
	Username string `json:"username"`
	Stays    string `json:"stays,omitempty"` // why it would not move: NO_SERVICE | HAS_LOGIN | CERTIFICATE | NLA
}

// MoveSource is an older entry of the same machine that has saved logins the
// caller may move, with what helps to judge whether it is the same machine.
type MoveSource struct {
	DeviceID   string      `json:"device_id"`
	DeviceName string      `json:"device_name"`
	Hostname   string      `json:"hostname"`
	LastIP     string      `json:"last_ip"`
	LastSeenAt *time.Time  `json:"last_seen_at"`
	CreatedAt  time.Time   `json:"created_at"`
	Blocked    string      `json:"blocked,omitempty"` // a sentence: why nothing can move from it now
	Logins     []MoveLogin `json:"logins"`
	// Who enrolled the NEW entry: a machine someone else enrolled is the one to
	// ask about first. The name is for admins; "" also when it is not known.
	EnrolledByYou bool   `json:"new_enrolled_by_you"`
	EnrolledBy    string `json:"new_enrolled_by,omitempty"`
}

// MoveResult is what a move did.
type MoveResult struct {
	FromDeviceID   string      `json:"from_device_id"`
	FromDeviceName string      `json:"from_device_name"`
	Moved          []MoveLogin `json:"moved"`
	Stayed         []MoveLogin `json:"stayed"`
}

// olderEntry: from is an earlier enrollment of the machine to is. The same
// group (the unit of visibility), and never a one-time session, which is not a
// lasting entry. Both values are claims of the devices: they decide what is
// offered, the person decides whether it is true.
func olderEntry(from, to *model.Device) bool {
	return from.ID != to.ID && from.GroupID == to.GroupID && from.CreatedAt.Before(to.CreatedAt) &&
		from.Transport != model.TransportAttended && to.Transport != model.TransportAttended &&
		(SameMachine(from, to) || sameSerial(from, to))
}

// moveBlocked says why nothing may move from one entry to the other now, or "".
// An old entry that is online is a second live machine, not a re-enrollment:
// refusing it means a machine claiming another's hostname cannot be given its
// logins while the real one is connected.
func (s *Service) moveBlocked(st *model.State, from, to *model.Device, now time.Time) string {
	switch {
	case s.Tunnel == nil || s.Tunnel.Online(from.ID):
		return from.Name + " is connected right now, so these are two machines, or the old client still runs next to the new one. Logins move only from an entry that is offline."
	case from.Status == model.DeviceDisabled:
		return from.Name + " is disabled. Enable it first if its logins may be used again."
	case to.Status == model.DeviceDisabled:
		return to.Name + " is disabled. Enable it first."
	case posture.AtRisk(st, from.ID):
		return from.Name + " is at risk. An admin has to check and clear it first."
	case posture.AtRisk(st, to.ID):
		return to.Name + " is at risk. An admin has to check and clear it first."
	}
	return s.notGoneYet(from, to, now)
}

// notGoneYet: an offline entry that is, or may be, a machine still in use.
// Being offline at this instant says little: anyone who may update a device can
// make it reconnect.
func (s *Service) notGoneYet(from, to *model.Device, now time.Time) string {
	last := from.LastSeenAt
	if g := s.Tunnel.GoneAt(from.ID); g.After(last) { // recorded before LastSeenAt is written
		last = g
	}
	if last.IsZero() {
		return "" // it never connected
	}
	if last.After(to.CreatedAt.Add(MoveQuiet)) {
		return from.Name + " was still connecting after " + to.Name + " was enrolled, so these look like two machines. Save the login again on " + to.Name + " with Use my own login."
	}
	if s.StartedAt.IsZero() {
		last = now
	} else if s.StartedAt.After(last) {
		last = s.StartedAt // presence before the start is unknown
	}
	if left := MoveQuiet - now.Sub(last); left > 0 {
		return "Logins can move once " + from.Name + " has been offline for 10 minutes, so that a machine that only dropped for a moment keeps them. Try again in " + minutes(left) + "."
	}
	return ""
}

func minutes(d time.Duration) string {
	if n := int((d + time.Minute - 1) / time.Minute); n > 1 {
		return strconv.Itoa(n) + " minutes"
	}
	return "a minute"
}

// rdpChecks: what an RDP service makes sure of before guacd sends it a
// password: the certificate, and NLA (which never hands over the password
// itself). Certificate checking turns "any" into NLA (rdpCertParams).
func rdpChecks(set model.Settings, sv *model.Service) (cert, nla bool) {
	cert = set.RDPCertsFor(sv) == model.RDPCertVerify
	sec := strings.ToLower(strings.TrimSpace(sv.Options["security"]))
	return cert, sec == "nla" || sec == "nla-ext" || cert && (sec == "" || sec == "any")
}

// movedOptions are the options a service has after the shared login of was
// moved to it: its own, or, when it has none, those of was (an RDP domain is
// part of the login) without an RDP security mode weaker than the default.
func movedOptions(was, svc *model.Service) map[string]string {
	if len(svc.Options) > 0 {
		return svc.Options
	}
	out := maps.Clone(was.Options)
	if sec := strings.ToLower(strings.TrimSpace(out["security"])); sec != "nla" && sec != "nla-ext" {
		delete(out, "security")
	}
	return out
}

// movableLogins lists the logins on from that a may move to to: their own,
// and, for admins, the shared ones.
func movableLogins(st *model.State, a *authz.Actor, from, to *model.Device) []MoveLogin {
	out := []MoveLogin{}
	stays := func(kind, scope string) string {
		ns, was := to.Service(kind), from.Service(kind)
		if ns == nil {
			return MoveNoService
		}
		if kind != model.ServiceRDP || was == nil {
			return ""
		}
		after := *ns
		if scope == sharedLogin {
			after.Options = movedOptions(was, ns)
		}
		wasCert, wasNLA := rdpChecks(st.Settings, was)
		cert, nla := rdpChecks(st.Settings, &after)
		switch {
		case wasCert && !cert:
			return MoveCertificate
		case wasNLA && !nla:
			return MoveNLA
		}
		return ""
	}
	for _, c := range st.Credentials {
		if c.UserID != a.UserID || c.DeviceID != from.ID {
			continue
		}
		l := MoveLogin{Service: c.Service, Scope: personalLogin, Username: c.Username, Stays: stays(c.Service, personalLogin)}
		if _, has := st.Credentials[model.CredentialKey(a.UserID, to.ID, c.Service)]; has {
			l.Stays = MoveHasLogin
		}
		out = append(out, l)
	}
	if authz.Can(a, authz.DeviceMoveSharedLogin, authz.Resource{GroupID: from.GroupID}) && authz.Can(a, authz.DeviceMoveSharedLogin, authz.Resource{GroupID: to.GroupID}) {
		for _, sv := range from.Services {
			if sv.Username == "" && sv.CredentialSealed == "" {
				continue
			}
			l := MoveLogin{Service: sv.Kind, Scope: sharedLogin, Username: sv.Username, Stays: stays(sv.Kind, sharedLogin)}
			if ns := to.Service(sv.Kind); ns != nil && (ns.Username != "" || ns.CredentialSealed != "") {
				l.Stays = MoveHasLogin
			}
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Service+out[i].Scope < out[j].Service+out[j].Scope })
	return out
}

// LoginMoves lists the older entries of device id's machine that have logins
// the caller may move to it, newest first. Empty when there is nothing to offer.
func (s *Service) LoginMoves(a *authz.Actor, id string) ([]MoveSource, error) {
	if _, err := s.Load(a, authz.DeviceConnect, id); err != nil {
		return nil, err
	}
	out := []MoveSource{}
	s.Store.View(func(st *model.State) {
		to := st.Devices[id]
		if to == nil {
			return
		}
		byYou, by := enrolledBy(st, a, to)
		for _, from := range groupPeers(st, to.GroupID) {
			if !olderEntry(from, to) || !authz.Can(a, authz.DeviceConnect, authz.Resource{GroupID: from.GroupID}) {
				continue
			}
			if logins := movableLogins(st, a, from, to); len(logins) > 0 {
				out = append(out, MoveSource{DeviceID: from.ID, DeviceName: from.Name, Hostname: from.Hostname, LastIP: from.LastIP,
					LastSeenAt: timePtr(from.LastSeenAt), CreatedAt: from.CreatedAt, Blocked: s.moveBlocked(st, from, to, time.Now()), Logins: logins,
					EnrolledByYou: byYou, EnrolledBy: by})
			}
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// enrolledBy says whether a created the code d was enrolled with, and for
// admins who did. A code that was deleted since is nobody's.
func enrolledBy(st *model.State, a *authz.Actor, d *model.Device) (you bool, name string) {
	id := ""
	if e := st.Enrollments[d.EnrollmentID]; e != nil {
		id = e.CreatedBy
	} else if p := st.ProvisioningCodes[d.ProvisioningCodeID]; p != nil {
		id = p.CreatedBy
	}
	if u := st.Users[id]; u != nil && a.IsAdmin() {
		name = u.Email
	}
	return id != "" && id == a.UserID, name
}

// moveGate finds both devices and what would move, or why not: 404 when the
// actor cannot see one of them, 403 when their role cannot connect, 409 when
// the rules of ADR-0017 refuse it.
func (s *Service) moveGate(st *model.State, a *authz.Actor, id, fromID string) (from, to *model.Device, logins []MoveLogin, err error) {
	to, from = st.Devices[id], st.Devices[fromID]
	for _, d := range []*model.Device{to, from} {
		if d == nil || !authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: d.GroupID}) {
			return nil, nil, nil, apierr.NotFound(apierr.CodeDeviceNotFound, "No device with that ID (or you cannot see it).")
		}
		if !authz.Can(a, authz.DeviceConnect, authz.Resource{GroupID: d.GroupID}) {
			return nil, nil, nil, apierr.Forbidden("Your role cannot do that on this device.")
		}
	}
	if !olderEntry(from, to) {
		return nil, nil, nil, apierr.Conflict(apierr.CodeLoginMoveRefused, from.Name+" is not an older entry of the same machine in the same group, so its logins cannot move to "+to.Name+".")
	}
	if why := s.moveBlocked(st, from, to, time.Now()); why != "" {
		return nil, nil, nil, apierr.Conflict(apierr.CodeLoginMoveRefused, why)
	}
	logins = movableLogins(st, a, from, to)
	for _, l := range logins {
		if l.Stays == "" {
			return from, to, logins, nil
		}
	}
	return nil, nil, nil, apierr.Conflict(apierr.CodeLoginMoveRefused, "There is no saved login on "+from.Name+" that can move to "+to.Name+".")
}

// CheckMoveLogins makes MoveLogins' checks without changing anything (the HTTP
// layer asks for step-up in between). A refusal is audited.
func (s *Service) CheckMoveLogins(ctx context.Context, a *authz.Actor, id, fromID string) error {
	var err error
	s.Store.View(func(st *model.State) { _, _, _, err = s.moveGate(st, a, id, fromID) })
	if err != nil {
		s.Audit.Record(ctx, "device.logins_move", outcomeOf(err), "device:"+id, map[string]any{"from_device_id": fromID})
	}
	return err
}

// MoveLogins moves the caller's own saved logins, and for admins the shared
// ones, from an older entry of the same machine to
// device id. A login the new device already has is kept and the old one stays.
func (s *Service) MoveLogins(ctx context.Context, a *authz.Actor, id, fromID string) (MoveResult, error) {
	var res MoveResult
	err := s.Store.Update(func(st *model.State) error {
		from, to, logins, err := s.moveGate(st, a, id, fromID)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		res = MoveResult{FromDeviceID: from.ID, FromDeviceName: from.Name, Moved: []MoveLogin{}, Stayed: []MoveLogin{}}
		shared := false
		for _, l := range logins {
			if l.Stays != "" {
				res.Stayed = append(res.Stayed, l)
				continue
			}
			res.Moved = append(res.Moved, l)
			if l.Scope == personalLogin {
				oldKey, newKey := model.CredentialKey(a.UserID, from.ID, l.Service), model.CredentialKey(a.UserID, to.ID, l.Service)
				c := *st.Credentials[oldKey]
				oldAAD, newAAD := credentialAAD(a.UserID, from.ID, l.Service), credentialAAD(a.UserID, to.ID, l.Service)
				if c.Sealed, err = s.reseal(c.Sealed, oldAAD, newAAD); err != nil {
					return err
				}
				if c.SealedKey, err = s.reseal(c.SealedKey, oldAAD+"/key", newAAD+"/key"); err != nil {
					return err
				}
				c.DeviceID = to.ID
				c.Touch(now)
				st.Credentials[newKey] = &c
				delete(st.Credentials, oldKey)
				continue
			}
			was, svc := from.Service(l.Service), to.Service(l.Service)
			sealed, err := s.reseal(was.CredentialSealed, from.ID+"/"+l.Service, to.ID+"/"+l.Service)
			if err != nil {
				return err
			}
			shared = true
			svc.Username, svc.CredentialSealed = was.Username, sealed
			svc.Options = movedOptions(was, svc)
			was.Username, was.CredentialSealed = "", ""
		}
		if shared {
			from.Touch(now)
			to.Touch(now)
		}
		return nil
	})
	attrs := map[string]any{"from_device_id": fromID}
	if err != nil {
		s.Audit.Record(ctx, "device.logins_move", outcomeOf(err), "device:"+id, attrs)
		return MoveResult{}, err
	}
	attrs["from_device_name"] = res.FromDeviceName
	for _, scope := range []string{personalLogin, sharedLogin} {
		kinds := []string{}
		for _, l := range res.Moved {
			if l.Scope == scope {
				kinds = append(kinds, l.Service)
			}
		}
		attrs[scope] = kinds
	}
	s.Audit.Record(ctx, "device.logins_move", audit.Success, "device:"+id, attrs)
	return res, nil
}

// reseal opens a sealed value and seals it for its new owner. "" stays "".
func (s *Service) reseal(sealed, oldAAD, newAAD string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	v, err := s.Secrets.Open(sealed, oldAAD)
	if err != nil {
		return "", apierr.Internal(err)
	}
	out, err := s.Secrets.Seal(v, newAAD)
	if err != nil {
		return "", apierr.Internal(err)
	}
	return out, nil
}
