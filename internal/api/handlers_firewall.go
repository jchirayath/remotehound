package api

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/stepup"
)

// Host firewall allowlist (ADR-0006). Entries are owned by a device, a group,
// or nobody (named entries). Non-admins with firewall.read see the entries of
// devices and groups in their own groups; everything else is 404 to them.

type firewallEntryView struct {
	ID         string     `json:"id"`
	CIDR       string     `json:"cidr"`
	Profiles   []string   `json:"profiles"`
	DeviceID   string     `json:"device_id,omitempty"`
	DeviceName string     `json:"device_name,omitempty"`
	GroupID    string     `json:"group_id,omitempty"`
	GroupName  string     `json:"group_name,omitempty"`
	Label      string     `json:"label"`
	Note       string     `json:"note"`
	ExpiresAt  *time.Time `json:"expires_at"`
	State      string     `json:"state"` // active | expired | inactive (device deleted or disabled)
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	ETag       string     `json:"etag"`
	// Applied (create/update answers only): whether the host firewall took the
	// change before this response. false = saved, not yet on the host (the
	// status shows why; the firewall-sync job retries every minute).
	Applied *bool `json:"applied,omitempty"`
}

func toFirewallEntryView(e *model.FirewallEntry, st *model.State, now time.Time) firewallEntryView {
	v := firewallEntryView{ID: e.ID, CIDR: e.CIDR, Profiles: nonNil(e.Profiles), DeviceID: e.DeviceID, GroupID: e.GroupID,
		Label: e.Label, Note: e.Note, ExpiresAt: e.ExpiresAt, State: "active", CreatedBy: e.CreatedBy,
		CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt, ETag: e.ETag()}
	if e.DeviceID != "" {
		if d, ok := st.Devices[e.DeviceID]; ok {
			v.DeviceName = d.Name
			if d.Status != model.DeviceActive {
				v.State = "inactive"
			}
		} else {
			v.State = "inactive"
		}
	}
	if e.GroupID != "" {
		if g, ok := st.Groups[e.GroupID]; ok {
			v.GroupName = g.Name
		}
	}
	if e.Expired(now) {
		v.State = "expired"
	}
	return v
}

// entryGroup is the group that scopes an entry for non-admins ("" = admins only).
func entryGroup(e *model.FirewallEntry, st *model.State) string {
	if e.DeviceID != "" {
		if d, ok := st.Devices[e.DeviceID]; ok {
			return d.GroupID
		}
		return ""
	}
	return e.GroupID
}

func (s *Server) firewallOff(w http.ResponseWriter, r *http.Request) bool {
	if s.Firewall.Configured() {
		return false
	}
	s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeFirewallOff,
		"The host firewall is not set up (RH_FIREWALL_URL is empty). See the Firewall help page."))
	return true
}

// ---- status -----------------------------------------------------------------

type firewallProfileView struct {
	Name           string   `json:"name"`
	Ports          []string `json:"ports"`
	Entries        int      `json:"entries"` // applied static addresses/ranges
	Temporary      int      `json:"temporary"`
	Banned         int      `json:"banned"`         // addresses banned on this profile now
	BannedPackets  int64    `json:"banned_packets"` // packets dropped by bans
	BlockedPackets int64    `json:"blocked_packets"`
	BlockedSources []string `json:"blocked_sources,omitempty"` // admins only
}

type firewallStatusView struct {
	Configured   bool                  `json:"configured"`
	Address      string                `json:"address,omitempty"`
	Reachable    bool                  `json:"reachable"`
	Error        string                `json:"error,omitempty"`
	Mode         string                `json:"mode,omitempty"`
	TableCurrent bool                  `json:"table_current"`
	AlwaysAllow  []string              `json:"always_allow,omitempty"` // admins only
	Profiles     []firewallProfileView `json:"profiles"`
	CheckedAt    *time.Time            `json:"checked_at"`
	LastPush     *firewall.ApplyResult `json:"last_push"`
	Knocking     bool                  `json:"knocking"`              // the helper listens for knocks
	KnockPorts   string                `json:"knock_ports,omitempty"` // e.g. "udp/40000-41023"
	AutoBan      bool                  `json:"auto_ban"`              // Settings: automatic bans on
	// Applying: the helper was applying a change when asked, so the sets and
	// counters are its last read from before it (ReadAt).
	Applying bool       `json:"applying,omitempty"`
	ReadAt   *time.Time `json:"read_at,omitempty"`
}

func (s *Server) firewallStatus(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.FirewallRead) {
		return
	}
	out := firewallStatusView{Configured: s.Firewall.Configured(), Profiles: []firewallProfileView{}}
	if !out.Configured {
		writeJSON(w, http.StatusOK, out, nil)
		return
	}
	admin := authz.ActorFrom(r.Context()).IsAdmin()
	s.Store.View(func(st *model.State) { out.AutoBan = st.Settings.FirewallAutoBan })
	snap := s.Firewall.Snapshot()
	if snap.StatusAt.IsZero() {
		s.Firewall.Profiles(r.Context()) // first look: fetch once
		snap = s.Firewall.Snapshot()
	}
	if admin {
		out.Address = s.Firewall.Client.Address()
	}
	if !snap.StatusAt.IsZero() {
		t := snap.StatusAt
		out.CheckedAt = &t
	}
	// Raw helper/nft error text names internal addresses: admins only.
	if snap.StatusErr != nil {
		out.Error = "The rh-firewall helper is not answering."
		if admin {
			out.Error += " " + snap.StatusErr.Error()
		}
	} else {
		out.Reachable = true
		out.Mode = snap.Status.Mode
		out.TableCurrent = snap.Status.TableCurrent
		out.Applying = snap.Status.Applying
		if !snap.Status.ReadAt.IsZero() {
			t := snap.Status.ReadAt
			out.ReadAt = &t
		}
		if snap.Status.KnockRange > 0 {
			out.Knocking = true
			out.KnockPorts = "udp/" + strconv.Itoa(snap.Status.KnockBase) + "-" + strconv.Itoa(snap.Status.KnockBase+snap.Status.KnockRange-1)
		}
		if admin {
			out.AlwaysAllow = nonNil(snap.Status.AlwaysAllow)
		}
		for _, p := range snap.Status.Profiles {
			pv := firewallProfileView{Name: p.Name, Ports: nonNil(p.Ports), Entries: len(p.Static), Temporary: len(p.Temporary),
				Banned: len(p.Banned), BannedPackets: p.BannedPkts, BlockedPackets: p.Blocked}
			if admin {
				pv.BlockedSources = nonNil(p.BlockedFor)
			}
			out.Profiles = append(out.Profiles, pv)
		}
	}
	if !snap.Push.At.IsZero() {
		p := snap.Push
		if p.Error != "" && !admin {
			p.Error = "The last change was not applied on the host. An admin can see why."
		}
		out.LastPush = &p
	}
	writeJSON(w, http.StatusOK, out, nil)
}

func (s *Server) firewallSync(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.FirewallWrite) || s.firewallOff(w, r) {
		return
	}
	err := s.Firewall.Sync(r.Context())
	s.Audit.Record(r.Context(), "firewall.sync", outcome(err), "firewall", nil)
	if err != nil {
		s.fail(w, r, apierr.New(http.StatusBadGateway, apierr.CodeFirewallOff, "The firewall could not be updated: "+err.Error()))
		return
	}
	s.firewallStatus(w, r)
}

func outcome(err error) string {
	if err != nil {
		return audit.Failure
	}
	return audit.Success
}

// ---- entries ----------------------------------------------------------------

func (s *Server) listFirewallEntries(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.FirewallRead) {
		return
	}
	a := authz.ActorFrom(r.Context())
	q := r.URL.Query()
	devID, grpID := q.Get("device_id"), q.Get("group_id")
	now := time.Now().UTC()
	var out []firewallEntryView
	s.Store.View(func(st *model.State) {
		for _, e := range st.FirewallEntries {
			g := entryGroup(e, st)
			if !a.IsAdmin() && (g == "" || !authz.SeesGroup(a, g)) {
				continue
			}
			if (devID != "" && e.DeviceID != devID) || (grpID != "" && e.GroupID != grpID) {
				continue
			}
			out = append(out, toFirewallEntryView(e, st, now))
		}
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].Label != out[j].Label {
			return strings.ToLower(out[i].Label) < strings.ToLower(out[j].Label)
		}
		return out[i].ID < out[j].ID
	})
	writeJSON(w, http.StatusOK, nonNil(out), &meta{Total: len(out)})
}

func (s *Server) getFirewallEntry(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.FirewallRead) {
		return
	}
	a := authz.ActorFrom(r.Context())
	var out *firewallEntryView
	s.Store.View(func(st *model.State) {
		e, ok := st.FirewallEntries[r.PathValue("id")]
		if !ok {
			return
		}
		if g := entryGroup(e, st); a.IsAdmin() || (g != "" && authz.SeesGroup(a, g)) {
			v := toFirewallEntryView(e, st, time.Now().UTC())
			out = &v
		}
	})
	if out == nil {
		s.fail(w, r, apierr.NotFound(apierr.CodeFirewallEntry, "No firewall entry with that ID."))
		return
	}
	w.Header().Set("ETag", out.ETag)
	writeJSON(w, http.StatusOK, out, nil)
}

type firewallEntryInput struct {
	CIDR      *string    `json:"cidr"`
	Profiles  *[]string  `json:"profiles"`
	DeviceID  *string    `json:"device_id"`
	GroupID   *string    `json:"group_id"`
	Label     *string    `json:"label"`
	Note      *string    `json:"note"`
	ExpiresAt *time.Time `json:"expires_at"`
	// NoExpiry clears expires_at on PATCH (JSON null is indistinguishable
	// from "absent" with these pointers).
	NoExpiry bool `json:"no_expiry"`
}

// validate checks fields present in the input; create=true requires the
// mandatory ones. known is the helper's profile list.
func (in *firewallEntryInput) validate(create bool, known map[string]bool, now time.Time) (cidr string, err error) {
	var fe []apierr.FieldError
	add := func(ptr, code, detail string) {
		fe = append(fe, apierr.FieldError{Pointer: ptr, Code: code, Detail: detail})
	}
	if in.CIDR != nil || create {
		if in.CIDR == nil {
			add("/cidr", "REQUIRED", "Enter an IP address or range, e.g. 203.0.113.7 or 203.0.113.0/24.")
		} else if p, perr := firewall.ParseEntryPrefix(*in.CIDR); perr != nil {
			add("/cidr", "INVALID", perr.Error()+".")
		} else {
			cidr = p.String()
		}
	}
	if in.Profiles != nil || create {
		switch {
		case in.Profiles == nil || len(*in.Profiles) == 0:
			add("/profiles", "REQUIRED", "Choose at least one protected port profile.")
		case len(*in.Profiles) > 16:
			add("/profiles", "TOO_MANY", "At most 16 profiles.")
		default:
			for i, p := range *in.Profiles {
				if !known[p] {
					add("/profiles/"+strconv.Itoa(i), "UNKNOWN", "The host firewall has no profile named "+p+".")
				}
			}
		}
	}
	if in.Label != nil || create {
		if in.Label == nil || strings.TrimSpace(*in.Label) == "" {
			add("/label", "REQUIRED", "Give the entry a name, e.g. Ada home.")
		} else if utf8.RuneCountInString(*in.Label) > 80 {
			add("/label", "TOO_LONG", "At most 80 characters.")
		}
	}
	if in.Note != nil && utf8.RuneCountInString(*in.Note) > 500 {
		add("/note", "TOO_LONG", "At most 500 characters.")
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(now) {
		add("/expires_at", "PAST", "The expiry must be in the future.")
	}
	if in.ExpiresAt != nil && in.NoExpiry {
		add("/no_expiry", "CONFLICT", "Send an expiry or no_expiry, not both.")
	}
	if in.DeviceID != nil && in.GroupID != nil && *in.DeviceID != "" && *in.GroupID != "" {
		add("/group_id", "CONFLICT", "An entry belongs to a device or a group, not both.")
	}
	if len(fe) > 0 {
		return "", apierr.Validation(fe)
	}
	return cidr, nil
}

func (s *Server) knownProfiles(w http.ResponseWriter, r *http.Request) (map[string]bool, bool) {
	known, ok := s.Firewall.Profiles(r.Context())
	if !ok {
		s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeFirewallOff,
			"The rh-firewall helper has not answered yet, so its port profiles are unknown. Check that it is running."))
		return nil, false
	}
	return known, true
}

func (s *Server) createFirewallEntry(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.FirewallWrite) || s.firewallOff(w, r) {
		return
	}
	var in firewallEntryInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	known, ok := s.knownProfiles(w, r)
	if !ok {
		return
	}
	now := time.Now().UTC()
	cidr, err := in.validate(true, known, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.stepUp(w, r, stepup.ActFirewallEntryCreate) {
		return
	}
	a := authz.ActorFrom(r.Context())
	e := &model.FirewallEntry{Meta: model.Meta{ID: ids.New("fw"), CreatedAt: now, UpdatedAt: now, Version: 1},
		CIDR: cidr, Profiles: dedupe(*in.Profiles), DeviceID: deref(in.DeviceID), GroupID: deref(in.GroupID),
		Label: strings.TrimSpace(*in.Label), Note: deref(in.Note), ExpiresAt: in.ExpiresAt, CreatedBy: a.Email}
	var out firewallEntryView
	err = s.Store.Update(func(st *model.State) error {
		if len(st.FirewallEntries) >= firewall.MaxEntries {
			return apierr.Conflict(apierr.CodeValidation, "The allowlist is full (2000 entries). Remove some first.")
		}
		if e.DeviceID != "" {
			if _, ok := st.Devices[e.DeviceID]; !ok {
				return apierr.Validation([]apierr.FieldError{{Pointer: "/device_id", Code: "NOT_FOUND", Detail: "No device with that ID."}})
			}
		}
		if e.GroupID != "" {
			if _, ok := st.Groups[e.GroupID]; !ok {
				return apierr.Validation([]apierr.FieldError{{Pointer: "/group_id", Code: "NOT_FOUND", Detail: "No group with that ID."}})
			}
		}
		for _, o := range st.FirewallEntries {
			if o.CIDR == e.CIDR && o.DeviceID == e.DeviceID && o.GroupID == e.GroupID {
				return apierr.Validation([]apierr.FieldError{{Pointer: "/cidr", Code: "DUPLICATE", Detail: "This address already has an entry here (" + o.Label + "). Edit that one instead."}})
			}
		}
		st.FirewallEntries[e.ID] = e
		out = toFirewallEntryView(e, st, now)
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "firewall.entry_create", audit.Success, "firewall_entry:"+e.ID,
		map[string]any{"cidr": e.CIDR, "profiles": e.Profiles, "device_id": e.DeviceID, "group_id": e.GroupID, "label": e.Label})
	out.Applied = s.kickFirewall(r)
	writeJSON(w, http.StatusCreated, out, nil)
}

func (s *Server) patchFirewallEntry(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.FirewallWrite) || s.firewallOff(w, r) {
		return
	}
	etag, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var in firewallEntryInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if in.DeviceID != nil || in.GroupID != nil {
		s.fail(w, r, apierr.Validation([]apierr.FieldError{{Pointer: "/device_id", Code: "IMMUTABLE", Detail: "An entry's owner cannot change; delete it and add a new one."}}))
		return
	}
	known, ok := s.knownProfiles(w, r)
	if !ok {
		return
	}
	now := time.Now().UTC()
	cidr, err := in.validate(false, known, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id := r.PathValue("id")
	// Changing what an entry allows (address, ports, expiry) is as dangerous as
	// deleting it or adding one (ADR-0009); a label or note edit is not.
	accessChange := func(e *model.FirewallEntry) bool {
		return (in.CIDR != nil && cidr != e.CIDR) || (in.Profiles != nil && !sameSet(*in.Profiles, e.Profiles)) ||
			(in.ExpiresAt != nil && (e.ExpiresAt == nil || !in.ExpiresAt.Equal(*e.ExpiresAt))) || (in.NoExpiry && e.ExpiresAt != nil)
	}
	gated, found := false, false
	s.Store.View(func(st *model.State) {
		if e, ok := st.FirewallEntries[id]; ok {
			found, gated = true, accessChange(e)
		}
	})
	if !found {
		s.fail(w, r, apierr.NotFound(apierr.CodeFirewallEntry, "No firewall entry with that ID."))
		return
	}
	if gated && !s.stepUp(w, r, stepup.ActFirewallEntryChange) {
		return
	}
	var out firewallEntryView
	err = s.Store.Update(func(st *model.State) error {
		e, ok := st.FirewallEntries[id]
		if ok && accessChange(e) && !gated {
			return apierr.Precondition() // changed meanwhile: the confirmation decision is stale
		}
		if !ok {
			return apierr.NotFound(apierr.CodeFirewallEntry, "No firewall entry with that ID.")
		}
		if e.ETag() != etag {
			return apierr.Precondition()
		}
		if cidr != "" && cidr != e.CIDR {
			for _, o := range st.FirewallEntries {
				if o.ID != e.ID && o.CIDR == cidr && o.DeviceID == e.DeviceID && o.GroupID == e.GroupID {
					return apierr.Validation([]apierr.FieldError{{Pointer: "/cidr", Code: "DUPLICATE", Detail: "This address already has an entry here (" + o.Label + "). Edit that one instead."}})
				}
			}
			e.CIDR = cidr
		}
		if in.Profiles != nil {
			e.Profiles = dedupe(*in.Profiles)
		}
		if in.Label != nil {
			e.Label = strings.TrimSpace(*in.Label)
		}
		if in.Note != nil {
			e.Note = *in.Note
		}
		if in.ExpiresAt != nil {
			e.ExpiresAt = in.ExpiresAt
		} else if in.NoExpiry {
			e.ExpiresAt = nil
		}
		e.Touch(now)
		out = toFirewallEntryView(e, st, now)
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "firewall.entry_update", audit.Success, "firewall_entry:"+id,
		map[string]any{"cidr": out.CIDR, "profiles": out.Profiles, "device_id": out.DeviceID, "group_id": out.GroupID, "label": out.Label})
	out.Applied = s.kickFirewall(r)
	w.Header().Set("ETag", out.ETag)
	writeJSON(w, http.StatusOK, out, nil)
}

func (s *Server) deleteFirewallEntry(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.FirewallWrite) {
		return
	}
	id := r.PathValue("id")
	if !s.existsOr404(w, r, func(st *model.State) bool { _, ok := st.FirewallEntries[id]; return ok },
		apierr.NotFound(apierr.CodeFirewallEntry, "No firewall entry with that ID.")) || !s.stepUp(w, r, stepup.ActFirewallEntryDelete) {
		return
	}
	var cidr string
	err := s.Store.Update(func(st *model.State) error {
		e, ok := st.FirewallEntries[id]
		if !ok {
			return apierr.NotFound(apierr.CodeFirewallEntry, "No firewall entry with that ID.")
		}
		cidr = e.CIDR
		delete(st.FirewallEntries, id)
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "firewall.entry_delete", audit.Success, "firewall_entry:"+id, map[string]any{"cidr": cidr})
	s.kickFirewall(r)
	w.WriteHeader(http.StatusNoContent)
}

// existsOr404 writes notFound unless exists(state) — so a missing item is a
// 404 before any step-up prompt.
func (s *Server) existsOr404(w http.ResponseWriter, r *http.Request, exists func(*model.State) bool, notFound error) bool {
	ok := false
	s.Store.View(func(st *model.State) { ok = exists(st) })
	if !ok {
		s.fail(w, r, notFound)
	}
	return ok
}

// kickFirewall pushes the new state now, so the change is on the host when
// the response arrives (the firewall-sync job also pushes every minute). A
// failed push does not undo the saved change: the answer says applied=false,
// the status shows the error and the job retries. nil = no firewall.
func (s *Server) kickFirewall(r *http.Request) *bool {
	if !s.Firewall.Configured() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	ok := true
	if err := s.Firewall.Sync(ctx); err != nil {
		ok = false
		logx.L().WarnContext(r.Context(), "Firewall change saved but not yet applied", logx.Event("firewall.sync"), logx.Err(err))
	}
	return &ok
}

func dedupe(xs []string) []string {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}
