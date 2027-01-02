package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/enroll"
	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/geo"
	"github.com/jchirayath/remotehound/internal/geoblock"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/posture"
	"github.com/jchirayath/remotehound/internal/rollout"
	"github.com/jchirayath/remotehound/internal/secscan"
	"github.com/jchirayath/remotehound/internal/stepup"
)

// ---- enrollments ---------------------------------------------------------------

func (s *Server) listEnrollments(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.EnrollmentRead) {
		return
	}
	state := qparam(r, "state")
	var v validate.Collector
	v.OneOf("/state", state, "open", "used", "expired")
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	size, token := pageParams(r)
	items, next, err := s.Enroll.List(authz.ActorFrom(r.Context()), state, size, token)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, nonNil(items), &meta{NextPageToken: next, Total: len(items)})
}

func (s *Server) createEnrollment(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.EnrollmentCreate) {
		return
	}
	var in struct {
		Name       string `json:"name"`
		GroupID    string `json:"group_id"`
		TTLMinutes int    `json:"ttl_minutes"`
		ExpectedOS string `json:"expected_os"`
		Mode       string `json:"mode"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var v validate.Collector
	if in.Name != "" {
		v.Name("/name", in.Name)
	}
	v.ID("/group_id", in.GroupID, "grp")
	if in.TTLMinutes != 0 {
		v.Range("/ttl_minutes", in.TTLMinutes, 5, enroll.CodeMaxMinutesWithBans) // the bans decide 24 h or 7 d (Enroll.MaxCodeMinutes)
	}
	v.OneOf("/expected_os", in.ExpectedOS, "", "macos", "linux", "windows")
	v.OneOf("/mode", in.Mode, "", model.EnrollModePersistent, model.EnrollModeAttended)
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	a := authz.ActorFrom(r.Context())
	if err := s.Enroll.CheckCreate(a, in.GroupID, in.ExpectedOS, in.Mode, in.TTLMinutes); err != nil {
		s.Audit.Record(r.Context(), "enrollment.create", refusal(err), "", map[string]any{"reason": errCode(err)})
		s.fail(w, r, err)
		return
	}
	if !s.stepUp(w, r, stepup.ActEnrollmentCreate) {
		return
	}
	out, err := s.Enroll.Create(r.Context(), a, in.Name, in.GroupID, in.ExpectedOS, in.Mode, in.TTLMinutes)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, out, nil)
}

func (s *Server) getEnrollment(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.EnrollmentRead) {
		return
	}
	v, err := s.Enroll.Get(authz.ActorFrom(r.Context()), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v, nil)
}

func (s *Server) revokeEnrollment(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.EnrollmentDelete) {
		return
	}
	if err := s.Enroll.Revoke(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id")); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) updateEnrollment(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.EnrollmentCreate) {
		return
	}
	var in struct {
		Name       *string `json:"name"`
		GroupID    *string `json:"group_id"`
		ExpectedOS *string `json:"expected_os"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var v validate.Collector
	if in.Name != nil && *in.Name != "" {
		v.Name("/name", *in.Name)
	}
	if in.GroupID != nil {
		v.ID("/group_id", *in.GroupID, "grp")
	}
	if in.ExpectedOS != nil {
		v.OneOf("/expected_os", *in.ExpectedOS, "", "macos", "linux", "windows")
	}
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	out, err := s.Enroll.Update(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id"), in.Name, in.GroupID, in.ExpectedOS)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out, nil)
}

// cleanupEnrollments removes the used and expired codes the caller may delete.
func (s *Server) cleanupEnrollments(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.EnrollmentDelete) {
		return
	}
	n, err := s.Enroll.Cleanup(r.Context(), authz.ActorFrom(r.Context()))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"removed": n}, nil)
}

// ---- groups ---------------------------------------------------------------------

// Group colors are domain tokens (color.domain.group.*) defined in design/.
var groupColors = []string{"teal", "violet", "amber", "rose", "sky", "lime", "slate", "orange"}

type groupView struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Color       string    `json:"color"`
	DeviceCount int       `json:"device_count"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	ETag        string    `json:"etag"`
}

func toGroupView(g *model.Group, st *model.State) groupView {
	n := 0
	for _, d := range st.Devices {
		if d.GroupID == g.ID {
			n++
		}
	}
	return groupView{ID: g.ID, Name: g.Name, Description: g.Description, Color: g.Color, DeviceCount: n, CreatedAt: g.CreatedAt, UpdatedAt: g.UpdatedAt, ETag: g.ETag()}
}

type groupInput struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
	Color       *string `json:"color"`
}

func (in groupInput) validate(create bool) error {
	var v validate.Collector
	if create || in.Name != nil {
		v.Name("/name", deref(in.Name))
	}
	if in.Description != nil {
		v.MaxLen("/description", *in.Description, 500)
	}
	if in.Color != nil {
		v.OneOf("/color", *in.Color, groupColors...)
	}
	return v.Err()
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func (s *Server) listGroups(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.GroupRead) {
		return
	}
	a := authz.ActorFrom(r.Context())
	var out []groupView
	s.Store.View(func(st *model.State) {
		for _, g := range st.Groups {
			if authz.SeesGroup(a, g.ID) {
				out = append(out, toGroupView(g, st))
			}
		}
	})
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	writeJSON(w, http.StatusOK, nonNil(out), &meta{Total: len(out)})
}

func (s *Server) getGroup(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.GroupRead) {
		return
	}
	a := authz.ActorFrom(r.Context())
	var out *groupView
	s.Store.View(func(st *model.State) {
		if g, ok := st.Groups[r.PathValue("id")]; ok && authz.SeesGroup(a, g.ID) {
			v := toGroupView(g, st)
			out = &v
		}
	})
	if out == nil {
		s.fail(w, r, apierr.NotFound(apierr.CodeGroupNotFound, "No group with that ID."))
		return
	}
	w.Header().Set("ETag", out.ETag)
	writeJSON(w, http.StatusOK, out, nil)
}

func (s *Server) createGroup(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.GroupWrite) {
		return
	}
	var in groupInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := in.validate(true); err != nil {
		s.fail(w, r, err)
		return
	}
	now := time.Now().UTC()
	g := &model.Group{Meta: model.Meta{ID: ids.New("grp"), CreatedAt: now, UpdatedAt: now, Version: 1},
		Name: strings.TrimSpace(*in.Name), Description: deref(in.Description), Color: deref(in.Color)}
	if g.Color == "" {
		g.Color = "teal"
	}
	var out groupView
	err := s.Store.Update(func(st *model.State) error {
		for _, o := range st.Groups {
			if strings.EqualFold(o.Name, g.Name) {
				return apierr.Validation([]apierr.FieldError{{Pointer: "/name", Code: "DUPLICATE", Detail: "A group with this name exists."}})
			}
		}
		st.Groups[g.ID] = g
		out = toGroupView(g, st)
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "group.create", audit.Success, "group:"+g.ID, map[string]any{"name": g.Name})
	writeJSON(w, http.StatusCreated, out, nil)
}

func (s *Server) patchGroup(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.GroupWrite) {
		return
	}
	etag, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var in groupInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := in.validate(false); err != nil {
		s.fail(w, r, err)
		return
	}
	id := r.PathValue("id")
	var out groupView
	err = s.Store.Update(func(st *model.State) error {
		g, ok := st.Groups[id]
		if !ok {
			return apierr.NotFound(apierr.CodeGroupNotFound, "No group with that ID.")
		}
		if g.ETag() != etag {
			return apierr.Precondition()
		}
		if in.Name != nil {
			g.Name = strings.TrimSpace(*in.Name)
		}
		if in.Description != nil {
			g.Description = *in.Description
		}
		if in.Color != nil {
			g.Color = *in.Color
		}
		g.Touch(time.Now().UTC())
		out = toGroupView(g, st)
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "group.update", audit.Success, "group:"+id, nil)
	writeJSON(w, http.StatusOK, out, nil)
}

func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.GroupWrite) {
		return
	}
	id := r.PathValue("id")
	// The group's firewall entries go with it: as dangerous as deleting them (ADR-0009).
	entries, found := false, false
	s.Store.View(func(st *model.State) {
		_, found = st.Groups[id]
		for _, e := range st.FirewallEntries {
			entries = entries || e.GroupID == id
		}
	})
	if !found {
		s.fail(w, r, apierr.NotFound(apierr.CodeGroupNotFound, "No group with that ID."))
		return
	}
	if entries && !s.stepUp(w, r, stepup.ActFirewallEntryDelete) {
		return
	}
	err := s.Store.Update(func(st *model.State) error {
		if _, ok := st.Groups[id]; !ok {
			return apierr.NotFound(apierr.CodeGroupNotFound, "No group with that ID.")
		}
		for _, d := range st.Devices {
			if d.GroupID == id {
				return apierr.Conflict(apierr.CodeGroupNotEmpty, "Move or delete this group's devices first.")
			}
		}
		delete(st.Groups, id)
		for _, u := range st.Users {
			u.GroupIDs = removeString(u.GroupIDs, id)
		}
		// The group's firewall allowlist entries end with it (ADR-0006).
		for k, e := range st.FirewallEntries {
			if e.GroupID == id {
				delete(st.FirewallEntries, k)
			}
		}
		if st.Settings.DefaultGroupID == id {
			st.Settings.DefaultGroupID = ""
		}
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "group.delete", audit.Success, "group:"+id, nil)
	s.kickFirewall(r) // the group's allowlist entries went with it
	w.WriteHeader(http.StatusNoContent)
}

func removeString(xs []string, x string) []string {
	out := xs[:0]
	for _, v := range xs {
		if v != x {
			out = append(out, v)
		}
	}
	return out
}

// ---- users ------------------------------------------------------------------------

type userView struct {
	ID          string     `json:"id"`
	Email       string     `json:"email"`
	DisplayName string     `json:"display_name"`
	Role        string     `json:"role"`
	GroupIDs    []string   `json:"group_ids"`
	Disabled    bool       `json:"disabled"`
	LastLoginAt *time.Time `json:"last_login_at"`
	Bound       bool       `json:"bound"` // has signed in at least once (subject bound)
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	ETag        string     `json:"etag"`
	// Owns: what the user made that keeps working without them (GET one user
	// only), so whoever deletes them can revoke it too.
	Owns *ownedCounts `json:"owns,omitempty"`
	// EmailShared: another user has the same email (left from before emails
	// were kept unique). Shown on the Users screen to clean up; omitted when false.
	EmailShared bool `json:"email_shared,omitempty"`
}

// ownedCounts: notification channels, provisioning codes and knock commands
// a user created. They belong to the organization (a team's chat webhook, a
// code in a build system), so deleting the user does not end them unless
// asked to (DELETE /users/{id}?revoke_owned=true).
type ownedCounts struct {
	NotifyChannels    int `json:"notify_channels"`
	ProvisioningCodes int `json:"provisioning_codes"`
	KnockCommands     int `json:"knock_commands"`
	// SharedEmail: channels and knock commands recorded under this user's
	// email while another user has the same email. They are not counted (or
	// revoked) as this user's; the console says so, to review them by hand.
	SharedEmail int `json:"shared_email"`
}

// owned lists the IDs of what u created (knock credentials made for a
// device's own watchdog at enrollment are the device's, not the user's).
// Channels and knock credentials record the creator's email, provisioning
// codes their ID.
func owned(st *model.State, u *model.User) (channels, codes, knocks []string, shared int) {
	// Channels and knock commands record the creator's email, and nothing keeps
	// emails unique (an IdP can supply any preferred_username). The email
	// counts only while no other user has it, so deleting a look-alike never
	// takes the real owner's channels or knock commands with it.
	byEmail := u.Email != ""
	for _, o := range st.Users {
		if o.ID != u.ID && strings.EqualFold(o.Email, u.Email) {
			byEmail = false
		}
	}
	by := func(s string) bool {
		if s == "" {
			return false
		}
		if s == u.ID {
			return true
		}
		if u.Email != "" && strings.EqualFold(s, u.Email) {
			if !byEmail {
				shared++
			}
			return byEmail
		}
		return false
	}
	for id, c := range st.NotifyChannels {
		if by(c.CreatedBy) {
			channels = append(channels, id)
		}
	}
	for id, p := range st.ProvisioningCodes {
		if by(p.CreatedBy) {
			codes = append(codes, id)
		}
	}
	for id, k := range st.KnockCreds {
		if !k.Auto && by(k.CreatedBy) {
			knocks = append(knocks, id)
		}
	}
	sort.Strings(channels)
	sort.Strings(codes)
	sort.Strings(knocks)
	return channels, codes, knocks, shared
}

func toUserView(u *model.User) userView {
	v := userView{ID: u.ID, Email: u.Email, DisplayName: u.DisplayName, Role: u.Role, GroupIDs: append([]string{}, u.GroupIDs...),
		Disabled: u.Disabled, Bound: len(u.Identities) > 0, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt, ETag: u.ETag()}
	if !u.LastLoginAt.IsZero() {
		t := u.LastLoginAt
		v.LastLoginAt = &t
	}
	return v
}

type userInput struct {
	Email       *string   `json:"email"`
	DisplayName *string   `json:"display_name"`
	Role        *string   `json:"role"`
	GroupIDs    *[]string `json:"group_ids"`
	Disabled    *bool     `json:"disabled"`
}

func (in userInput) validate(create bool) error {
	var v validate.Collector
	if create {
		v.Required("/email", deref(in.Email))
		v.Required("/role", deref(in.Role))
	}
	if in.Email != nil {
		v.Email("/email", strings.ToLower(*in.Email))
	}
	if in.DisplayName != nil {
		v.MaxLen("/display_name", *in.DisplayName, 128)
	}
	if in.Role != nil {
		v.OneOf("/role", *in.Role, model.RoleAdmin, model.RoleOperator, model.RoleViewer)
	}
	if in.GroupIDs != nil {
		for _, g := range *in.GroupIDs {
			v.ID("/group_ids", g, "grp")
		}
	}
	return v.Err()
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.UserRead) {
		return
	}
	q := qparam(r, "q")
	var all []*model.User
	emails := map[string]int{}
	s.Store.View(func(st *model.State) {
		for _, u := range st.Users {
			if u.Email != "" {
				emails[strings.ToLower(u.Email)]++
			}
		}
		for _, u := range st.Users {
			if store.Contains(q, u.Email, u.DisplayName) {
				cp := *u
				all = append(all, &cp)
			}
		}
	})
	sort.Slice(all, func(i, j int) bool { return all[i].Email < all[j].Email })
	size, token := pageParams(r)
	page, next, err := store.PageOf(all, func(u *model.User) string { return u.ID }, size, token)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]userView, len(page))
	for i, u := range page {
		out[i] = toUserView(u)
		out[i].EmailShared = emails[strings.ToLower(out[i].Email)] > 1
	}
	writeJSON(w, http.StatusOK, out, &meta{NextPageToken: next, Total: len(all)})
}

func (s *Server) getUser(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.UserRead) {
		return
	}
	var out *userView
	s.Store.View(func(st *model.State) {
		if u, ok := st.Users[r.PathValue("id")]; ok {
			v := toUserView(u)
			ch, codes, kn, shared := owned(st, u)
			v.Owns = &ownedCounts{NotifyChannels: len(ch), ProvisioningCodes: len(codes), KnockCommands: len(kn), SharedEmail: shared}
			out = &v
		}
	})
	if out == nil {
		s.fail(w, r, apierr.NotFound(apierr.CodeUserNotFound, "No user with that ID."))
		return
	}
	w.Header().Set("ETag", out.ETag)
	writeJSON(w, http.StatusOK, out, nil)
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.UserWrite) {
		return
	}
	var in userInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := in.validate(true); err != nil {
		s.fail(w, r, err)
		return
	}
	if *in.Role == model.RoleAdmin && !s.stepUp(w, r, stepup.ActUserRole) {
		return
	}
	now := time.Now().UTC()
	u := &model.User{Meta: model.Meta{ID: ids.New("usr"), CreatedAt: now, UpdatedAt: now, Version: 1},
		Email: strings.ToLower(*in.Email), DisplayName: deref(in.DisplayName), Role: *in.Role, GroupIDs: []string{}, Theme: "system"}
	if in.GroupIDs != nil {
		u.GroupIDs = *in.GroupIDs
	}
	err := s.Store.Update(func(st *model.State) error {
		for _, o := range st.Users {
			if strings.EqualFold(o.Email, u.Email) {
				return apierr.Conflict(apierr.CodeUserExists, "A user with this email already exists.")
			}
		}
		for _, g := range u.GroupIDs {
			if _, ok := st.Groups[g]; !ok {
				return apierr.BadRequest(apierr.CodeGroupNotFound, "One of the groups does not exist.")
			}
		}
		st.Users[u.ID] = u
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "user.create", audit.Success, "user:"+u.ID, map[string]any{"role": u.Role})
	writeJSON(w, http.StatusCreated, toUserView(u), nil)
}

func (s *Server) patchUser(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.UserWrite) {
		return
	}
	etag, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var in userInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := in.validate(false); err != nil {
		s.fail(w, r, err)
		return
	}
	me := authz.ActorFrom(r.Context())
	id := r.PathValue("id")
	gated, exists := false, false
	s.Store.View(func(st *model.State) {
		if u, ok := st.Users[id]; ok {
			exists, gated = true, userChangeNeedsStepUp(u, in)
		}
	})
	if !exists {
		s.fail(w, r, apierr.NotFound(apierr.CodeUserNotFound, "No user with that ID."))
		return
	}
	if gated && !s.stepUp(w, r, stepup.ActUserRole) {
		return
	}
	var out userView
	privChange := false
	err = s.Store.Update(func(st *model.State) error {
		privChange = false
		u, ok := st.Users[id]
		if !ok {
			return apierr.NotFound(apierr.CodeUserNotFound, "No user with that ID.")
		}
		if u.ETag() != etag || (!gated && userChangeNeedsStepUp(u, in)) {
			return apierr.Precondition()
		}
		// Only an enabled admin counts toward the last one (adminCount): a disabled admin may be demoted or deleted.
		losesAdmin := u.Role == model.RoleAdmin && !u.Disabled && ((in.Role != nil && *in.Role != model.RoleAdmin) || (in.Disabled != nil && *in.Disabled))
		if losesAdmin && adminCount(st) <= 1 {
			return apierr.Conflict(apierr.CodeLastAdmin, "This is the last admin. Make someone else admin first.")
		}
		if id == me.UserID && in.Disabled != nil && *in.Disabled {
			return apierr.Conflict(apierr.CodeLastAdmin, "You cannot disable yourself.")
		}
		if in.Email != nil && !strings.EqualFold(*in.Email, u.Email) {
			if len(u.Identities) > 0 {
				return apierr.Validation([]apierr.FieldError{{Pointer: "/email", Code: "IMMUTABLE", Detail: "Email is fixed once the user has signed in."}})
			}
			for _, o := range st.Users {
				if o.ID != u.ID && strings.EqualFold(o.Email, *in.Email) {
					return apierr.Conflict(apierr.CodeUserExists, "A user with this email already exists.")
				}
			}
			u.Email = strings.ToLower(*in.Email)
		}
		if in.DisplayName != nil {
			u.DisplayName = *in.DisplayName
		}
		if in.Role != nil && *in.Role != u.Role {
			u.Role, privChange = *in.Role, true
		}
		if in.GroupIDs != nil {
			for _, g := range *in.GroupIDs {
				if _, ok := st.Groups[g]; !ok {
					return apierr.BadRequest(apierr.CodeGroupNotFound, "One of the groups does not exist.")
				}
			}
			// The edit form always sends the groups; only a real change ends
			// sessions (it also rotates a proxy session's CSRF token).
			if !sameSet(u.GroupIDs, *in.GroupIDs) {
				privChange = true
			}
			u.GroupIDs = *in.GroupIDs
		}
		if in.Disabled != nil && *in.Disabled != u.Disabled {
			u.Disabled, privChange = *in.Disabled, true
		}
		if privChange {
			u.SessionGen++ // end existing sessions so the new rights apply now
		}
		u.Touch(time.Now().UTC())
		out = toUserView(u)
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "user.update", audit.Success, "user:"+id, map[string]any{"role": out.Role, "disabled": out.Disabled})
	if privChange {
		s.EndUserAccess(r.Context(), id, "user_updated")
	}
	writeJSON(w, http.StatusOK, out, nil)
}

// userChangeNeedsStepUp: a change that can hand out admin rights (ADR-0009) —
// a role change; or, on an admin, re-enabling them or re-pointing the email of
// an admin nobody has signed in as yet (the next sign-in with that verified
// email becomes that admin).
func userChangeNeedsStepUp(u *model.User, in userInput) bool {
	if in.Role != nil && *in.Role != u.Role {
		return true
	}
	if u.Role != model.RoleAdmin {
		return false
	}
	if in.Disabled != nil && !*in.Disabled && u.Disabled {
		return true
	}
	return in.Email != nil && !strings.EqualFold(*in.Email, u.Email) && len(u.Identities) == 0
}

func adminCount(st *model.State) int {
	n := 0
	for _, u := range st.Users {
		if u.Role == model.RoleAdmin && !u.Disabled {
			n++
		}
	}
	return n
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.UserWrite) {
		return
	}
	me := authz.ActorFrom(r.Context())
	id := r.PathValue("id")
	if !s.existsOr404(w, r, func(st *model.State) bool { _, ok := st.Users[id]; return ok },
		apierr.NotFound(apierr.CodeUserNotFound, "No user with that ID.")) || !s.stepUp(w, r, stepup.ActUserDelete) {
		return
	}
	revokeOwned := r.URL.Query().Get("revoke_owned") == "true"
	removedKeys := 0
	var channels, codes, knocks []string
	var closed map[string]int // knock openings closed, per knock command
	keptShared := 0           // left in place: recorded under an email another user shares
	err := s.Store.Update(func(st *model.State) error {
		u, ok := st.Users[id]
		if !ok {
			return apierr.NotFound(apierr.CodeUserNotFound, "No user with that ID.")
		}
		if id == me.UserID {
			return apierr.Conflict(apierr.CodeLastAdmin, "You cannot delete yourself.")
		}
		if u.Role == model.RoleAdmin && !u.Disabled && adminCount(st) <= 1 {
			return apierr.Conflict(apierr.CodeLastAdmin, "This is the last admin.")
		}
		delete(st.Users, id)
		for k, c := range st.Credentials {
			if c.UserID == id {
				delete(st.Credentials, k)
			}
		}
		removedKeys = 0
		for k, p := range st.Passkeys {
			if p.UserID == id {
				delete(st.Passkeys, k)
				removedKeys++
			}
		}
		channels, codes, knocks, closed, keptShared = nil, nil, nil, map[string]int{}, 0
		if revokeOwned {
			channels, codes, knocks, keptShared = owned(st, u)
			for _, c := range channels {
				delete(st.NotifyChannels, c)
			}
			for _, c := range codes {
				delete(st.ProvisioningCodes, c)
			}
			for _, k := range knocks {
				delete(st.KnockCreds, k)
				for o, op := range st.KnockOpenings {
					if op.CredID == k {
						delete(st.KnockOpenings, o)
						closed[k]++
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var delAttrs map[string]any
	if keptShared > 0 {
		delAttrs = map[string]any{"owned_kept_shared_email": keptShared}
	}
	s.Audit.Record(r.Context(), "user.delete", audit.Success, "user:"+id, delAttrs)
	if removedKeys > 0 {
		s.Audit.Record(r.Context(), "passkey.delete", audit.Success, "user:"+id, map[string]any{"all": true, "count": removedKeys, "reason": "user_deleted"})
	}
	// What they created, when asked: the same events as one by one, with the reason.
	for _, c := range channels {
		s.Audit.Record(r.Context(), "notify.channel_delete", audit.Success, "notify_channel:"+c, map[string]any{"reason": "user_deleted", "created_by": id})
	}
	for _, c := range codes {
		s.Audit.Record(r.Context(), "provisioning.revoke", audit.Success, "provisioning:"+c, map[string]any{"reason": "user_deleted", "created_by": id})
	}
	for _, k := range knocks {
		s.Audit.Record(r.Context(), "firewall.knock_delete", audit.Success, "knock:"+k, map[string]any{"reason": "user_deleted", "created_by": id, "openings_closed": closed[k]})
	}
	if len(channels) > 0 {
		s.reloadChannels(r.Context())
	}
	if len(knocks) > 0 {
		s.kickFirewall(r)
	}
	s.StepUp.RevokeUser(id)
	s.EndUserAccess(r.Context(), id, "user_deleted")
	w.WriteHeader(http.StatusNoContent)
}

// ---- settings ----------------------------------------------------------------------

type settingsView struct {
	model.Settings
	ETag   string         `json:"etag"`
	StepUp stepUpSettings `json:"step_up"`
	// Geo: the IP location databases as they are now (read-only).
	Geo geo.Status `json:"geo"`
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.SettingsRead) {
		return
	}
	var st model.Settings
	s.Store.View(func(x *model.State) { st = x.Settings })
	w.Header().Set("ETag", st.ETag())
	writeJSON(w, http.StatusOK, s.toSettingsView(st), nil)
}

// toSettingsView fills in the defaults of settings an older state lacks. The
// keys and versions of client updates have their own endpoint.
func (s *Server) toSettingsView(st model.Settings) settingsView {
	etag := st.ETag()
	st.StepUpPolicy, st.RDPCertMode = st.StepUp(), st.RDPCerts()
	st.ClientUpdatesKinds, st.ClientUpdatesSigner = st.ClientKinds(), st.ClientSigner()
	st.ClientUpdateKeys, st.SignedClients = nil, nil
	st.ClientUpdatesSoakHours, st.ClientUpdatesBatch = st.ClientSoak(), st.ClientBatch()
	if st.ClientUpdatesCanaries == nil {
		st.ClientUpdatesCanaries = []string{}
	}
	st.SecurityScanLevel, st.SecurityScanTools = secscan.DefaultLevel(&st), secscan.Allowed(&st)
	gs := geo.Status{Enabled: st.GeoEnabled, State: "off", Files: []geo.File{}}
	if s.Geo != nil {
		gs = s.Geo.Status()
	}
	return settingsView{Settings: st, ETag: etag, StepUp: s.stepUpSettings(), Geo: gs}
}

type settingsPatch struct {
	PublicURL               *string             `json:"public_url"`
	SSHPublicHost           *string             `json:"ssh_public_host"`
	SSHPublicPort           *int                `json:"ssh_public_port"`
	EnrollmentTTLMinutes    *int                `json:"enrollment_ttl_minutes"`
	ConnectTokenTTLSeconds  *int                `json:"connect_token_ttl_seconds"`
	RecordingEnabled        *bool               `json:"recording_enabled"`
	RecordingRetentionDays  *int                `json:"recording_retention_days"`
	LogLevel                *string             `json:"log_level"`
	SessionIdleMinutes      *int                `json:"session_idle_minutes"`
	SessionAbsoluteHours    *int                `json:"session_absolute_hours"`
	RolesClaim              *string             `json:"roles_claim"`
	RolesMap                *map[string]*string `json:"roles_map"` // merge patch: null deletes a key
	DefaultGroupID          *string             `json:"default_group_id"`
	VNCEnabled              *bool               `json:"vnc_enabled"`
	ClientLogsEnabled       *bool               `json:"client_logs_enabled"`
	TerminalAccess          *bool               `json:"terminal_access"`
	PublicLinks             *bool               `json:"public_links"`
	AuditRetentionDays      *int                `json:"audit_retention_days"`
	SessionRetentionDays    *int                `json:"session_retention_days"`
	ConnectionRetentionDays *int                `json:"connection_retention_days"`
	StepUpPolicy            *string             `json:"step_up_policy"`
	RDPCertMode             *string             `json:"rdp_certs"`
	// Host firewall automation (ADR-0006).
	FirewallAutoAllowEnrollment *bool   `json:"firewall_auto_allow_enrolment"`
	FirewallAutoAllowDays       *int    `json:"firewall_auto_allow_days"`
	FirewallAutoAllowProfile    *string `json:"firewall_auto_allow_profile"`
	FirewallAutoBan             *bool   `json:"firewall_auto_ban"`
	FirewallBanTunnelFailures   *int    `json:"firewall_ban_tunnel_failures"`
	FirewallBanWrongCodes       *int    `json:"firewall_ban_wrong_codes"`
	FirewallBanMinutes          *int    `json:"firewall_ban_minutes"`
	FirewallBanRepeatMinutes    *int    `json:"firewall_ban_repeat_minutes"`
	FirewallBanAllowlisted      *bool   `json:"firewall_ban_allowlisted"`
	FirewallBanIgnoreKnocks     *bool   `json:"firewall_ban_ignore_knocks"`
	TaskOutputRetentionDays     *int    `json:"task_output_retention_days"`
	TasksOperatorsRun           *bool   `json:"tasks_operators_run"`
	// Device health (ADR-0010).
	HealthCollect            *bool `json:"health_collect"`
	HealthOfflineWarnDays    *int  `json:"health_offline_warn_days"`
	HealthOfflineCritDays    *int  `json:"health_offline_crit_days"`
	HealthDiskWarnPct        *int  `json:"health_disk_warn_pct"`
	HealthDiskCritPct        *int  `json:"health_disk_crit_pct"`
	HealthUpdatesWarn        *int  `json:"health_updates_warn"`
	HealthSecurityCritDays   *int  `json:"health_security_crit_days"`
	HealthInventoryStaleDays *int  `json:"health_inventory_stale_days"`
	// Device posture (ADR-0015).
	PostureCollect       *bool     `json:"posture_collect"`
	PostureIntervalHours *int      `json:"posture_interval_hours"`
	PostureIgnore        *[]string `json:"posture_ignore"`
	// Security scan (ADR-0025).
	SecurityScanLevel *int      `json:"security_scan_level"`
	SecurityScanTools *[]string `json:"security_scan_tools"`
	// IP location (internal/geo).
	GeoEnabled *bool `json:"geo_enabled"`
	GeoCity    *bool `json:"geo_city"`
	// Country rules and per-address limits (ADR-0014, internal/geoblock).
	GeoMode                  *string   `json:"geo_mode"`
	GeoCountries             *[]string `json:"geo_countries"`
	GeoWeb                   *bool     `json:"geo_web"`
	GeoKnockBypass           *bool     `json:"geo_knock_bypass"`
	RateLimitPublicPerMinute *int      `json:"rate_limit_public_per_minute"`
	RateLimitLoginPerMinute  *int      `json:"rate_limit_login_per_minute"`
	// Kernel rules in rh-firewall (ADR-0014).
	GeoProfiles                   *[]string `json:"geo_profiles"`
	RateLimitMode                 *string   `json:"rate_limit_mode"`
	RateLimitTunnelNewPerMinute   *int      `json:"rate_limit_tunnel_new_per_minute"`
	RateLimitTunnelConnsPerSource *int      `json:"rate_limit_tunnel_conns_per_source"`
	RateLimitKnockPerSecond       *int      `json:"rate_limit_knock_per_second"`
	// Device online/offline alerts (internal/presence).
	AlertOnlineAfterMinutes  *int `json:"alert_online_after_minutes"`
	AlertOfflineAfterMinutes *int `json:"alert_offline_after_minutes"`
	// Signed client updates (ADR-0013). The keys and versions: handlers_clientupdates.go.
	ClientUpdatesOffer  *bool   `json:"client_updates_offer"`
	ClientUpdatesKinds  *string `json:"client_updates_kinds"`
	ClientUpdatesSigner *string `json:"client_updates_signer"`
	// Automatic client updates (ADR-0023). The status: handlers_rollouts.go.
	ClientUpdatesAuto      *bool     `json:"client_updates_auto"`
	ClientUpdatesCanaries  *[]string `json:"client_updates_canaries"`
	ClientUpdatesSoakHours *int      `json:"client_updates_soak_hours"`
	ClientUpdatesBatch     *int      `json:"client_updates_batch"`
	// Read-only fields the UI may echo back; accepted and ignored.
	StepUp    *json.RawMessage `json:"step_up"`
	ID        *string          `json:"id"`
	ETag      *string          `json:"etag"`
	Version   *int             `json:"version"`
	CreatedAt *string          `json:"created_at"`
	UpdatedAt *string          `json:"updated_at"`
}

func (p settingsPatch) validate(allowHTTP bool) error {
	var v validate.Collector
	if p.PublicURL != nil {
		v.PublicURL("/public_url", *p.PublicURL, allowHTTP) // substituted into bootstrap scripts: strict allow-list
	}
	if p.SSHPublicHost != nil {
		v.Required("/ssh_public_host", *p.SSHPublicHost)
		v.Hostname("/ssh_public_host", *p.SSHPublicHost)
	}
	rng := func(ptr string, x *int, lo, hi int) {
		if x != nil {
			v.Range(ptr, *x, lo, hi)
		}
	}
	rng("/ssh_public_port", p.SSHPublicPort, 1, 65535)
	rng("/enrollment_ttl_minutes", p.EnrollmentTTLMinutes, 5, enroll.CodeMaxMinutesWithBans)
	rng("/connect_token_ttl_seconds", p.ConnectTokenTTLSeconds, 15, 600)
	rng("/recording_retention_days", p.RecordingRetentionDays, 1, 3650)
	rng("/session_idle_minutes", p.SessionIdleMinutes, 5, 1440)
	rng("/session_absolute_hours", p.SessionAbsoluteHours, 1, 168)
	rng("/audit_retention_days", p.AuditRetentionDays, 30, 3650)
	rng("/session_retention_days", p.SessionRetentionDays, 7, 3650)
	rng("/connection_retention_days", p.ConnectionRetentionDays, 7, 3650)
	rng("/firewall_auto_allow_days", p.FirewallAutoAllowDays, 1, firewall.MaxAutoAllowDays)
	rng("/firewall_ban_tunnel_failures", p.FirewallBanTunnelFailures, 3, 1000)
	rng("/firewall_ban_wrong_codes", p.FirewallBanWrongCodes, 3, 1000)
	rng("/firewall_ban_minutes", p.FirewallBanMinutes, 5, 1440)
	rng("/firewall_ban_repeat_minutes", p.FirewallBanRepeatMinutes, 60, int(firewall.MaxBanTTL/time.Minute))
	if p.FirewallAutoAllowProfile != nil && !firewall.ValidProfileName(*p.FirewallAutoAllowProfile) {
		v.Add("/firewall_auto_allow_profile", "INVALID", "A profile name as the firewall helper reports it, e.g. tunnel.")
	}
	rng("/task_output_retention_days", p.TaskOutputRetentionDays, 7, 3650)
	rng("/health_offline_warn_days", p.HealthOfflineWarnDays, 1, 365)
	rng("/health_offline_crit_days", p.HealthOfflineCritDays, 1, 3650)
	rng("/health_disk_warn_pct", p.HealthDiskWarnPct, 1, 50)
	rng("/health_disk_crit_pct", p.HealthDiskCritPct, 1, 50)
	rng("/health_updates_warn", p.HealthUpdatesWarn, 1, 10000)
	rng("/health_security_crit_days", p.HealthSecurityCritDays, 1, 365)
	rng("/health_inventory_stale_days", p.HealthInventoryStaleDays, 1, 90)
	rng("/alert_online_after_minutes", p.AlertOnlineAfterMinutes, 1, 1440)
	rng("/alert_offline_after_minutes", p.AlertOfflineAfterMinutes, 1, 1440)
	rng("/rate_limit_public_per_minute", p.RateLimitPublicPerMinute, 5, 1000)
	rng("/rate_limit_login_per_minute", p.RateLimitLoginPerMinute, 5, 1000)
	rng("/rate_limit_tunnel_new_per_minute", p.RateLimitTunnelNewPerMinute, firewall.MinNewPerMinute, firewall.MaxNewPerMinute)
	rng("/rate_limit_tunnel_conns_per_source", p.RateLimitTunnelConnsPerSource, firewall.MinConnsPerSource, firewall.MaxConnsPerSource)
	rng("/rate_limit_knock_per_second", p.RateLimitKnockPerSecond, firewall.MinKnockPerSecond, firewall.MaxKnockPerSecond)
	if p.RateLimitMode != nil {
		v.OneOf("/rate_limit_mode", *p.RateLimitMode, model.GeoOff, model.GeoMonitor, model.GeoEnforce)
	}
	if p.PostureIntervalHours != nil && *p.PostureIntervalHours != 1 && *p.PostureIntervalHours != 6 && *p.PostureIntervalHours != 24 {
		v.Add("/posture_interval_hours", "OUT_OF_RANGE", "Every 1, 6 or 24 hours.")
	}
	if p.SecurityScanLevel != nil && (*p.SecurityScanLevel < 1 || *p.SecurityScanLevel > len(secscan.Levels)) {
		v.Add("/security_scan_level", "OUT_OF_RANGE", "1, 2 or 3.")
	}
	if p.SecurityScanTools != nil {
		if len(*p.SecurityScanTools) > len(secscan.Tools) {
			v.Add("/security_scan_tools", "TOO_MANY", "List each approved tool at most once.")
		}
		for i, id := range *p.SecurityScanTools {
			if !slices.Contains(secscan.ToolIDs(), id) {
				v.Add("/security_scan_tools/"+strconv.Itoa(i), "UNKNOWN", "Not an approved tool. One of: "+strings.Join(secscan.ToolIDs(), ", ")+".")
			}
		}
	}
	if p.PostureIgnore != nil {
		if len(*p.PostureIgnore) > 50 {
			v.Add("/posture_ignore", "TOO_MANY", "List at most 50 threat names.")
		}
		for i, name := range *p.PostureIgnore {
			if !posture.ThreatNameOK(name) {
				v.Add("/posture_ignore/"+strconv.Itoa(i), "INVALID", "An exact threat name as the device reports it, e.g. PUA:Win32/Presenoker.")
			}
		}
	}
	if p.GeoProfiles != nil {
		if len(*p.GeoProfiles) > 16 {
			v.Add("/geo_profiles", "TOO_MANY", "List at most 16 profiles.")
		}
		for i, name := range *p.GeoProfiles {
			if !firewall.ValidProfileName(name) {
				v.Add("/geo_profiles/"+strconv.Itoa(i), "INVALID", "A profile name as the firewall helper reports it, e.g. tunnel.")
			}
		}
	}
	if p.GeoMode != nil {
		v.OneOf("/geo_mode", *p.GeoMode, model.GeoOff, model.GeoMonitor, model.GeoEnforce)
	}
	if p.GeoCountries != nil {
		if len(*p.GeoCountries) > geoblock.MaxCountries {
			v.Add("/geo_countries", "TOO_MANY", "List at most 250 countries.")
		}
		for i, c := range *p.GeoCountries {
			if !geoblock.Known(c) {
				v.Add("/geo_countries/"+strconv.Itoa(i), "UNKNOWN_COUNTRY", "Use two-letter ISO 3166-1 country codes, e.g. CN.")
			}
		}
	}
	if p.LogLevel != nil {
		v.OneOf("/log_level", *p.LogLevel, "DEBUG", "INFO", "WARN", "ERROR")
	}
	if p.RolesClaim != nil {
		v.MaxLen("/roles_claim", *p.RolesClaim, 64)
	}
	if p.RolesMap != nil {
		if len(*p.RolesMap) > 100 {
			v.Add("/roles_map", "TOO_MANY", "Use at most 100 mappings.")
		}
		for k, role := range *p.RolesMap {
			if k == "" || len(k) > 256 {
				v.Add("/roles_map", "INVALID_KEY", "Group names must be 1–256 characters.")
			}
			if role != nil {
				v.Required("/roles_map/"+k, *role)
				v.OneOf("/roles_map/"+k, *role, model.RoleAdmin, model.RoleOperator, model.RoleViewer)
			}
		}
	}
	if p.DefaultGroupID != nil {
		v.ID("/default_group_id", *p.DefaultGroupID, "grp")
	}
	if p.StepUpPolicy != nil {
		v.Required("/step_up_policy", *p.StepUpPolicy)
		v.OneOf("/step_up_policy", *p.StepUpPolicy, model.StepUpOff, model.StepUpAdmins, model.StepUpRequired)
	}
	if p.RDPCertMode != nil {
		v.Required("/rdp_certs", *p.RDPCertMode)
		v.OneOf("/rdp_certs", *p.RDPCertMode, model.RDPCertIgnore, model.RDPCertVerify)
	}
	if p.ClientUpdatesKinds != nil {
		v.Required("/client_updates_kinds", *p.ClientUpdatesKinds)
		v.OneOf("/client_updates_kinds", *p.ClientUpdatesKinds, model.ClientKindsReleases, model.ClientKindsUrgent, model.ClientKindsAll)
	}
	if p.ClientUpdatesSigner != nil {
		v.Required("/client_updates_signer", *p.ClientUpdatesSigner)
		v.OneOf("/client_updates_signer", *p.ClientUpdatesSigner, model.ClientSignerProject, model.ClientSignerOwn)
	}
	rng("/client_updates_soak_hours", p.ClientUpdatesSoakHours, 1, model.ClientSoakMax)
	rng("/client_updates_batch", p.ClientUpdatesBatch, 1, model.ClientBatchMax)
	if p.ClientUpdatesCanaries != nil {
		if len(*p.ClientUpdatesCanaries) > model.ClientCanariesMax {
			v.Add("/client_updates_canaries", "TOO_MANY", fmt.Sprintf("Choose at most %d canary devices.", model.ClientCanariesMax))
		}
		for i, id := range *p.ClientUpdatesCanaries {
			v.ID("/client_updates_canaries/"+strconv.Itoa(i), id, "dev")
		}
	}
	return v.Err()
}

func (s *Server) patchSettings(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.SettingsWrite) {
		return
	}
	etag, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var p settingsPatch
	if err := decode(r, &p); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := p.validate(s.AllowHTTPPublicURL); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.settingsStepUp(w, r, p) {
		return
	}
	var out model.Settings
	var changed []string
	collectWas, updatesWere, autoWas := false, "", ""
	actor := authz.ActorFrom(r.Context())
	var postureWas, scanWas string
	var geoWas [2]bool
	var ruleWas string
	err = s.Store.Update(func(st *model.State) error {
		x := &st.Settings
		updatesWere, autoWas = clientUpdateChoices(x), autoUpdateChoices(x)
		if x.ETag() != etag {
			return apierr.Precondition()
		}
		if p.DefaultGroupID != nil && *p.DefaultGroupID != "" {
			if _, ok := st.Groups[*p.DefaultGroupID]; !ok {
				return apierr.BadRequest(apierr.CodeGroupNotFound, "That group does not exist.")
			}
		}
		set := func(name string, apply func()) { apply(); changed = append(changed, name) }
		if p.PublicURL != nil {
			set("public_url", func() { x.PublicURL = strings.TrimRight(*p.PublicURL, "/") })
		}
		if p.SSHPublicHost != nil {
			set("ssh_public_host", func() { x.SSHPublicHost = *p.SSHPublicHost })
		}
		if p.SSHPublicPort != nil {
			set("ssh_public_port", func() { x.SSHPublicPort = *p.SSHPublicPort })
		}
		if p.EnrollmentTTLMinutes != nil {
			set("enrollment_ttl_minutes", func() { x.EnrollmentTTLMinutes = *p.EnrollmentTTLMinutes })
		}
		if p.ConnectTokenTTLSeconds != nil {
			set("connect_token_ttl_seconds", func() { x.ConnectTokenTTLSeconds = *p.ConnectTokenTTLSeconds })
		}
		if p.RecordingEnabled != nil {
			set("recording_enabled", func() { x.RecordingEnabled = *p.RecordingEnabled })
		}
		if p.RecordingRetentionDays != nil {
			set("recording_retention_days", func() { x.RecordingRetentionDays = *p.RecordingRetentionDays })
		}
		if p.LogLevel != nil {
			set("log_level", func() { x.LogLevel = *p.LogLevel })
		}
		if p.SessionIdleMinutes != nil {
			set("session_idle_minutes", func() { x.SessionIdleMinutes = *p.SessionIdleMinutes })
		}
		if p.SessionAbsoluteHours != nil {
			set("session_absolute_hours", func() { x.SessionAbsoluteHours = *p.SessionAbsoluteHours })
		}
		if p.RolesClaim != nil {
			set("roles_claim", func() { x.RolesClaim = *p.RolesClaim })
		}
		if p.RolesMap != nil {
			set("roles_map", func() {
				if x.RolesMap == nil {
					x.RolesMap = map[string]string{}
				}
				for k, role := range *p.RolesMap {
					if role == nil {
						delete(x.RolesMap, k)
					} else {
						x.RolesMap[k] = *role
					}
				}
			})
		}
		if p.DefaultGroupID != nil {
			set("default_group_id", func() { x.DefaultGroupID = *p.DefaultGroupID })
		}
		if p.VNCEnabled != nil {
			set("vnc_enabled", func() { x.VNCEnabled = *p.VNCEnabled })
		}
		if p.PublicLinks != nil {
			set("public_links", func() { x.PublicLinks = *p.PublicLinks })
		}
		if p.TerminalAccess != nil {
			set("terminal_access", func() { x.TerminalAccess = *p.TerminalAccess })
		}
		if p.ClientLogsEnabled != nil {
			set("client_logs_enabled", func() { x.ClientLogsEnabled = *p.ClientLogsEnabled })
		}
		if p.AuditRetentionDays != nil {
			set("audit_retention_days", func() { x.AuditRetentionDays = *p.AuditRetentionDays })
		}
		if p.SessionRetentionDays != nil {
			set("session_retention_days", func() { x.SessionRetentionDays = *p.SessionRetentionDays })
		}
		if p.ConnectionRetentionDays != nil {
			set("connection_retention_days", func() { x.ConnectionRetentionDays = *p.ConnectionRetentionDays })
		}
		if p.StepUpPolicy != nil {
			set("step_up_policy", func() { x.StepUpPolicy = *p.StepUpPolicy })
		}
		if p.RDPCertMode != nil {
			set("rdp_certs", func() { x.RDPCertMode = *p.RDPCertMode })
		}
		if p.ClientUpdatesOffer != nil {
			set("client_updates_offer", func() { x.ClientUpdatesOffer = *p.ClientUpdatesOffer })
		}
		if p.ClientUpdatesKinds != nil {
			set("client_updates_kinds", func() { x.ClientUpdatesKinds = *p.ClientUpdatesKinds })
		}
		if p.ClientUpdatesSigner != nil {
			if *p.ClientUpdatesSigner == model.ClientSignerOwn && len(x.ClientUpdateKeys) == 0 { // new devices would get no key at all
				return apierr.Validation([]apierr.FieldError{{Pointer: "/client_updates_signer", Code: "NO_KEYS", Detail: "Add the public keys of your signing keys first."}})
			}
			set("client_updates_signer", func() { x.ClientUpdatesSigner = *p.ClientUpdatesSigner })
		}
		if err := s.applyAutoUpdates(st, actor, p, set); err != nil {
			return err
		}
		if p.FirewallAutoAllowEnrollment != nil {
			set("firewall_auto_allow_enrolment", func() { x.FirewallAutoAllowEnrollment = *p.FirewallAutoAllowEnrollment })
		}
		if p.FirewallAutoAllowDays != nil {
			set("firewall_auto_allow_days", func() { x.FirewallAutoAllowDays = *p.FirewallAutoAllowDays })
		}
		if p.FirewallAutoAllowProfile != nil {
			set("firewall_auto_allow_profile", func() { x.FirewallAutoAllowProfile = *p.FirewallAutoAllowProfile })
		}
		if p.FirewallAutoBan != nil {
			set("firewall_auto_ban", func() { x.FirewallAutoBan = *p.FirewallAutoBan })
		}
		if p.FirewallBanTunnelFailures != nil {
			set("firewall_ban_tunnel_failures", func() { x.FirewallBanTunnelFailures = *p.FirewallBanTunnelFailures })
		}
		if p.FirewallBanWrongCodes != nil {
			set("firewall_ban_wrong_codes", func() { x.FirewallBanWrongCodes = *p.FirewallBanWrongCodes })
		}
		if p.FirewallBanMinutes != nil {
			set("firewall_ban_minutes", func() { x.FirewallBanMinutes = *p.FirewallBanMinutes })
		}
		if p.FirewallBanRepeatMinutes != nil {
			set("firewall_ban_repeat_minutes", func() { x.FirewallBanRepeatMinutes = *p.FirewallBanRepeatMinutes })
		}
		if p.FirewallBanAllowlisted != nil {
			set("firewall_ban_allowlisted", func() { x.FirewallBanAllowlisted = *p.FirewallBanAllowlisted })
		}
		if p.FirewallBanIgnoreKnocks != nil {
			set("firewall_ban_ignore_knocks", func() { x.FirewallBanIgnoreKnocks = *p.FirewallBanIgnoreKnocks })
		}
		if x.FirewallBanRepeatMinutes < x.FirewallBanMinutes {
			return apierr.Validation([]apierr.FieldError{{Pointer: "/firewall_ban_repeat_minutes", Code: "RANGE", Detail: "A repeat offender's ban cannot be shorter than a first ban."}})
		}
		if p.TaskOutputRetentionDays != nil {
			set("task_output_retention_days", func() { x.TaskOutputRetentionDays = *p.TaskOutputRetentionDays })
		}
		if p.TasksOperatorsRun != nil {
			set("tasks_operators_run", func() { x.TasksOperatorsRun = *p.TasksOperatorsRun })
		}
		geoWas = [2]bool{x.GeoEnabled || x.GeoMode != model.GeoOff, x.GeoCity}
		ruleWas = geoRule(x)
		if p.GeoEnabled != nil {
			set("geo_enabled", func() { x.GeoEnabled = *p.GeoEnabled })
		}
		if p.GeoCity != nil {
			set("geo_city", func() { x.GeoCity = *p.GeoCity })
		}
		if p.GeoMode != nil {
			set("geo_mode", func() { x.GeoMode = *p.GeoMode })
		}
		if p.GeoCountries != nil {
			set("geo_countries", func() {
				cs := slices.Clone(*p.GeoCountries)
				slices.Sort(cs)
				x.GeoCountries = slices.Compact(cs)
			})
		}
		if p.GeoWeb != nil {
			set("geo_web", func() { x.GeoWeb = *p.GeoWeb })
		}
		if p.GeoKnockBypass != nil {
			set("geo_knock_bypass", func() { x.GeoKnockBypass = *p.GeoKnockBypass })
		}
		if p.RateLimitPublicPerMinute != nil {
			set("rate_limit_public_per_minute", func() { x.RateLimitPublicPerMinute = *p.RateLimitPublicPerMinute })
		}
		if p.RateLimitLoginPerMinute != nil {
			set("rate_limit_login_per_minute", func() { x.RateLimitLoginPerMinute = *p.RateLimitLoginPerMinute })
		}
		if p.GeoProfiles != nil {
			set("geo_profiles", func() { x.GeoProfiles = sortedUnique(*p.GeoProfiles) })
		}
		if p.RateLimitMode != nil {
			set("rate_limit_mode", func() { x.RateLimitMode = *p.RateLimitMode })
		}
		if p.RateLimitTunnelNewPerMinute != nil {
			set("rate_limit_tunnel_new_per_minute", func() { x.RateLimitTunnelNewPerMinute = *p.RateLimitTunnelNewPerMinute })
		}
		if p.RateLimitTunnelConnsPerSource != nil {
			set("rate_limit_tunnel_conns_per_source", func() { x.RateLimitTunnelConnsPerSource = *p.RateLimitTunnelConnsPerSource })
		}
		if p.RateLimitKnockPerSecond != nil {
			set("rate_limit_knock_per_second", func() { x.RateLimitKnockPerSecond = *p.RateLimitKnockPerSecond })
		}
		if err := s.geoLockout(r, ruleWas, x, st); err != nil {
			return err
		}
		if err := s.kernelLockout(r, ruleWas, x, st); err != nil {
			return err
		}
		collectWas = x.HealthCollect
		if p.HealthCollect != nil {
			set("health_collect", func() { x.HealthCollect = *p.HealthCollect })
		}
		postureWas = postureRule(x)
		if p.PostureCollect != nil {
			set("posture_collect", func() { x.PostureCollect = *p.PostureCollect })
		}
		if p.PostureIntervalHours != nil {
			set("posture_interval_hours", func() { x.PostureIntervalHours = *p.PostureIntervalHours })
		}
		if p.PostureIgnore != nil {
			set("posture_ignore", func() { x.PostureIgnore = sortedUnique(*p.PostureIgnore) })
		}
		scanWas = scanRule(x)
		if p.SecurityScanLevel != nil {
			set("security_scan_level", func() { x.SecurityScanLevel = *p.SecurityScanLevel })
		}
		if p.SecurityScanTools != nil { // an empty list stays one: no tools (nil would allow all)
			set("security_scan_tools", func() { x.SecurityScanTools = nonNil(sortedUnique(*p.SecurityScanTools)) })
		}
		ints := []struct {
			name string
			in   *int
			out  *int
		}{
			{"health_offline_warn_days", p.HealthOfflineWarnDays, &x.HealthOfflineWarnDays},
			{"health_offline_crit_days", p.HealthOfflineCritDays, &x.HealthOfflineCritDays},
			{"health_disk_warn_pct", p.HealthDiskWarnPct, &x.HealthDiskWarnPct},
			{"health_disk_crit_pct", p.HealthDiskCritPct, &x.HealthDiskCritPct},
			{"health_updates_warn", p.HealthUpdatesWarn, &x.HealthUpdatesWarn},
			{"health_security_crit_days", p.HealthSecurityCritDays, &x.HealthSecurityCritDays},
			{"health_inventory_stale_days", p.HealthInventoryStaleDays, &x.HealthInventoryStaleDays},
			{"alert_online_after_minutes", p.AlertOnlineAfterMinutes, &x.AlertOnlineAfterMinutes},
			{"alert_offline_after_minutes", p.AlertOfflineAfterMinutes, &x.AlertOfflineAfterMinutes},
		}
		for _, f := range ints {
			if f.in != nil {
				v, dst := *f.in, f.out
				set(f.name, func() { *dst = v })
			}
		}
		if x.HealthOfflineCritDays <= x.HealthOfflineWarnDays {
			return apierr.Validation([]apierr.FieldError{{Pointer: "/health_offline_crit_days", Code: "OUT_OF_RANGE", Detail: "Critical must be more days than warning."}})
		}
		if x.HealthDiskCritPct >= x.HealthDiskWarnPct {
			return apierr.Validation([]apierr.FieldError{{Pointer: "/health_disk_crit_pct", Code: "OUT_OF_RANGE", Detail: "Critical must be a lower percentage than warning."}})
		}
		x.Touch(time.Now().UTC())
		out = *x
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if p.LogLevel != nil {
		logx.SetLevel(*p.LogLevel)
	}
	attrs := map[string]any{"fields": strings.Join(changed, ",")}
	if is := clientUpdateChoices(&out); is != updatesWere { // these decide what devices trust and get
		attrs["client_updates_before"], attrs["client_updates_after"] = updatesWere, is
	}
	if is := autoUpdateChoices(&out); is != autoWas { // whether the server starts updates by itself
		attrs["client_updates_auto_before"], attrs["client_updates_auto_after"] = autoWas, is
	}
	if is := geoRule(&out); is != ruleWas { // who may reach the server
		attrs["geo_before"], attrs["geo_after"] = ruleWas, is
	}
	if is := postureRule(&out); is != postureWas { // what quarantines a device
		attrs["posture_before"], attrs["posture_after"] = postureWas, is
	}
	if is := scanRule(&out); is != scanWas { // what a scan may install on devices
		attrs["security_scan_before"], attrs["security_scan_after"] = scanWas, is
	}
	if p.PublicLinks != nil && !out.PublicLinks {
		// Off stops every public link at once; the sweep records each end.
		attrs["public_links_ended"] = len(s.Devices.EndAllPublicLinks(r.Context(), "public_links_off"))
		s.endAllPublic("public_links_off")
	}
	outcome := audit.Success
	if p.TerminalAccess != nil && !out.TerminalAccess {
		// Off closes every window and ends every open jump login now, so
		// turning it on again opens nothing until people open it themselves.
		err := s.Store.Update(func(st *model.State) error {
			for _, u := range st.Users {
				if !u.TerminalUntil.IsZero() || len(u.SSHCerts) > 0 {
					u.TerminalUntil, u.SSHCerts = time.Time{}, nil // and every jump certificate (ADR-0021 5c)
					u.Touch(time.Now().UTC())
				}
			}
			return nil
		})
		attrs["terminal_logins_ended"] = s.endJump("", "terminal_off")
		if err != nil {
			// The setting is saved; the open windows and certificates
			// were not cleared.
			logx.L().ErrorContext(r.Context(), "Terminal windows not closed", logx.Event("settings.update"), logx.Err(err))
			outcome, attrs["reason"], attrs["error"] = audit.Failure, "terminal_windows_not_closed", err.Error()
		}
	}
	s.Audit.Record(r.Context(), "settings.update", outcome, "settings", attrs)
	if postureRule(&out) != postureWas && s.Posture != nil {
		// Device posture checks (ADR-0015): create, retime or stop the
		// schedule now (audited as task.create / task.delete).
		if err := s.Posture.SyncSchedule(r.Context(), authz.ActorFrom(r.Context()).UserID); err != nil {
			logx.L().ErrorContext(r.Context(), "Posture schedule not updated", logx.Event("posture.schedule"), logx.Err(err))
		}
	}
	if out.HealthCollect != collectWas && s.Health != nil {
		// Device health collection (ADR-0010): create or stop the daily
		// schedule now (audited as task.create / task.delete); the job keeps it.
		if err := s.Health.SyncCollect(r.Context(), authz.ActorFrom(r.Context()).UserID); err != nil {
			logx.L().ErrorContext(r.Context(), "Health collection schedule not updated", logx.Event("health.collect"), logx.Err(err))
		}
	}
	if geoRule(&out) != ruleWas {
		s.GeoGate.Refresh()
		s.refreshLimits()
		if s.Firewall.Configured() && s.Jobs != nil {
			_ = s.Jobs.RunNow(firewall.RulesJobName) // the helper's country sets and limits, now
		}
	}
	if autoUpdateChoices(&out) != autoWas && s.Jobs != nil {
		_ = s.Jobs.RunNow(rollout.JobName) // start, or stop, automatic updates now
	}
	if [2]bool{out.GeoEnabled || out.GeoMode != model.GeoOff, out.GeoCity} != geoWas && s.Jobs != nil {
		_ = s.Jobs.RunNow(geo.JobName) // fetch (or let go of) the databases now, not in 6 hours
	}
	w.Header().Set("ETag", out.ETag())
	writeJSON(w, http.StatusOK, s.toSettingsView(out), nil)
}

func clientUpdateChoices(x *model.Settings) string {
	return "offer=" + strconv.FormatBool(x.ClientUpdatesOffer) + " kinds=" + x.ClientKinds() + " signer=" + x.ClientSigner()
}

func autoUpdateChoices(x *model.Settings) string {
	return "auto=" + strconv.FormatBool(x.ClientUpdatesAuto) + " canaries=" + strings.Join(x.ClientUpdatesCanaries, ",") +
		" soak_hours=" + strconv.Itoa(x.ClientSoak()) + " batch=" + strconv.Itoa(x.ClientBatch())
}

// applyAutoUpdates applies the automatic client update fields (ADR-0023):
// canaries are devices the admin can see (others are "not found"), and the
// switch goes on only with the offer on and at least one canary.
func (s *Server) applyAutoUpdates(st *model.State, a *authz.Actor, p settingsPatch, set func(string, func())) error {
	x := &st.Settings
	if p.ClientUpdatesCanaries != nil {
		ids := sortedUnique(*p.ClientUpdatesCanaries)
		var fe []apierr.FieldError
		for i, id := range *p.ClientUpdatesCanaries {
			if d, ok := st.Devices[id]; !ok || !authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: d.GroupID}) {
				fe = append(fe, apierr.FieldError{Pointer: "/client_updates_canaries/" + strconv.Itoa(i), Code: "NOT_FOUND", Detail: "No device with that ID."})
			}
		}
		if len(fe) > 0 {
			return apierr.Validation(fe)
		}
		set("client_updates_canaries", func() { x.ClientUpdatesCanaries = ids })
	}
	if p.ClientUpdatesSoakHours != nil {
		set("client_updates_soak_hours", func() { x.ClientUpdatesSoakHours = *p.ClientUpdatesSoakHours })
	}
	if p.ClientUpdatesBatch != nil {
		set("client_updates_batch", func() { x.ClientUpdatesBatch = *p.ClientUpdatesBatch })
	}
	if p.ClientUpdatesAuto != nil {
		set("client_updates_auto", func() { x.ClientUpdatesAuto = *p.ClientUpdatesAuto })
	}
	if !x.ClientUpdatesAuto {
		return nil
	}
	if p.ClientUpdatesAuto != nil && !x.ClientUpdatesOffer {
		return apierr.Validation([]apierr.FieldError{{Pointer: "/client_updates_auto", Code: "OFFER_OFF", Detail: "Turn on Offer signed client updates first."}})
	}
	n := 0
	for _, id := range x.ClientUpdatesCanaries {
		if _, ok := st.Devices[id]; ok {
			n++
		}
	}
	if n == 0 {
		return apierr.Validation([]apierr.FieldError{{Pointer: "/client_updates_canaries", Code: "REQUIRED", Detail: "Choose at least one canary device: it gets each new version first."}})
	}
	return nil
}

// settingsStepUp applies ADR-0009 to a settings change:
//   - changes to the public URL, sign-in roles, session lifetimes, recording,
//     recording/audit retention, RDP certificate checking, signed client
//     updates or the step-up policy are a dangerous action (settings.security);
//   - switching the policy to "required" always needs your own passkey and a
//     fresh confirmation, whatever the current policy;
//   - the public URL's host cannot change while step-up is on and passkeys
//     exist: it is their RP ID, so every passkey would stop working.
func (s *Server) settingsStepUp(w http.ResponseWriter, r *http.Request, p settingsPatch) bool {
	var cur model.Settings
	passkeys := 0
	s.Store.View(func(st *model.State) { cur, passkeys = st.Settings, len(st.Passkeys) })
	auth := false
	if p.PublicURL != nil && strings.TrimRight(*p.PublicURL, "/") != cur.PublicURL {
		auth = true
		oldRP, _ := stepup.RPFor(cur.PublicURL)
		newRP, _ := stepup.RPFor(strings.TrimRight(*p.PublicURL, "/"))
		policy := cur.StepUp()
		if p.StepUpPolicy != nil {
			policy = *p.StepUpPolicy
		}
		if oldRP.ID != newRP.ID && passkeys > 0 && (cur.StepUp() != model.StepUpOff || policy != model.StepUpOff) {
			s.fail(w, r, apierr.Conflict(apierr.CodeStepUpRPLocked,
				"Changing the public URL's host would make every passkey stop working. Set Step-up confirmation to Off first, change the address, then have people register passkeys again."))
			return false
		}
	}
	if p.RolesClaim != nil && *p.RolesClaim != cur.RolesClaim {
		auth = true
	}
	if p.RolesMap != nil {
		for k, role := range *p.RolesMap {
			old, ok := cur.RolesMap[k]
			if (role == nil && ok) || (role != nil && (!ok || old != *role)) {
				auth = true
			}
		}
	}
	if (p.SessionIdleMinutes != nil && *p.SessionIdleMinutes != cur.SessionIdleMinutes) ||
		(p.SessionAbsoluteHours != nil && *p.SessionAbsoluteHours != cur.SessionAbsoluteHours) {
		auth = true
	}
	// Terminal access (ADR-0020 §4) opens a new way in; turning it off only narrows.
	if p.TerminalAccess != nil && *p.TerminalAccess && !cur.TerminalAccess {
		auth = true
	}
	// So do public links (ADR-0020 §5): pages shown to people with no account.
	if p.PublicLinks != nil && *p.PublicLinks && !cur.PublicLinks {
		auth = true
	}
	// Evidence: turning recording off or shortening what is kept destroys it.
	if (p.RecordingEnabled != nil && *p.RecordingEnabled != cur.RecordingEnabled) ||
		(p.RecordingRetentionDays != nil && *p.RecordingRetentionDays != cur.RecordingRetentionDays) ||
		(p.AuditRetentionDays != nil && *p.AuditRetentionDays != cur.AuditRetentionDays) {
		auth = true
	}
	// Either way: ignore stops checking every device's certificate; verify can
	// stop every RDP connection that has no pin.
	if p.RDPCertMode != nil && *p.RDPCertMode != cur.RDPCerts() {
		auth = true
	}
	// What devices are offered, and whose keys new devices get (ADR-0013).
	if (p.ClientUpdatesOffer != nil && *p.ClientUpdatesOffer != cur.ClientUpdatesOffer) ||
		(p.ClientUpdatesKinds != nil && *p.ClientUpdatesKinds != cur.ClientKinds()) ||
		(p.ClientUpdatesSigner != nil && *p.ClientUpdatesSigner != cur.ClientSigner()) {
		auth = true
	}
	// Whether, where first and how fast the server updates clients by itself (ADR-0023).
	anext := cur
	if p.ClientUpdatesAuto != nil {
		anext.ClientUpdatesAuto = *p.ClientUpdatesAuto
	}
	if p.ClientUpdatesCanaries != nil {
		anext.ClientUpdatesCanaries = sortedUnique(*p.ClientUpdatesCanaries)
	}
	if p.ClientUpdatesSoakHours != nil {
		anext.ClientUpdatesSoakHours = *p.ClientUpdatesSoakHours
	}
	if p.ClientUpdatesBatch != nil {
		anext.ClientUpdatesBatch = *p.ClientUpdatesBatch
	}
	if autoUpdateChoices(&anext) != autoUpdateChoices(&cur) {
		auth = true
	}
	// Who may reach the server at all (ADR-0014).
	next := cur
	if p.GeoMode != nil {
		next.GeoMode = *p.GeoMode
	}
	if p.GeoCountries != nil {
		cs := slices.Clone(*p.GeoCountries)
		slices.Sort(cs)
		next.GeoCountries = slices.Compact(cs)
	}
	if p.GeoWeb != nil {
		next.GeoWeb = *p.GeoWeb
	}
	if p.GeoKnockBypass != nil {
		next.GeoKnockBypass = *p.GeoKnockBypass
	}
	if p.RateLimitPublicPerMinute != nil {
		next.RateLimitPublicPerMinute = *p.RateLimitPublicPerMinute
	}
	if p.RateLimitLoginPerMinute != nil {
		next.RateLimitLoginPerMinute = *p.RateLimitLoginPerMinute
	}
	if p.GeoProfiles != nil {
		next.GeoProfiles = sortedUnique(*p.GeoProfiles)
	}
	if p.RateLimitMode != nil {
		next.RateLimitMode = *p.RateLimitMode
	}
	if p.RateLimitTunnelNewPerMinute != nil {
		next.RateLimitTunnelNewPerMinute = *p.RateLimitTunnelNewPerMinute
	}
	if p.RateLimitTunnelConnsPerSource != nil {
		next.RateLimitTunnelConnsPerSource = *p.RateLimitTunnelConnsPerSource
	}
	if p.RateLimitKnockPerSecond != nil {
		next.RateLimitKnockPerSecond = *p.RateLimitKnockPerSecond
	}
	if geoRule(&next) != geoRule(&cur) {
		auth = true
	}
	// What quarantines a device, and whether devices are checked (ADR-0015).
	pnext := cur
	if p.PostureCollect != nil {
		pnext.PostureCollect = *p.PostureCollect
	}
	if p.PostureIntervalHours != nil {
		pnext.PostureIntervalHours = *p.PostureIntervalHours
	}
	if p.PostureIgnore != nil {
		pnext.PostureIgnore = sortedUnique(*p.PostureIgnore)
	}
	if postureRule(&pnext) != postureRule(&cur) {
		auth = true
	}
	// How deep scans go and what they may install (ADR-0025).
	snext := cur
	if p.SecurityScanLevel != nil {
		snext.SecurityScanLevel = *p.SecurityScanLevel
	}
	if p.SecurityScanTools != nil {
		snext.SecurityScanTools = nonNil(sortedUnique(*p.SecurityScanTools))
	}
	if scanRule(&snext) != scanRule(&cur) {
		auth = true
	}
	toRequired := false
	if p.StepUpPolicy != nil && *p.StepUpPolicy != cur.StepUp() {
		auth = true
		toRequired = *p.StepUpPolicy == model.StepUpRequired
	}
	if toRequired {
		return s.stepUpGate(w, r, stepup.ActPolicyRequired, true)
	}
	return !auth || s.stepUp(w, r, stepup.ActSettingsSecurity)
}

// refusal is the audit outcome of a refused request: denied for 403/404,
// failure for anything else (invalid input, a conflict).
func refusal(err error) string {
	var e *apierr.Error
	if errors.As(err, &e) && (e.Status == http.StatusForbidden || e.Status == http.StatusNotFound) {
		return audit.Denied
	}
	return audit.Failure
}

// errCode is the stable code of an error ("" when untyped).
func errCode(err error) string {
	var e *apierr.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// nonNil turns a nil slice into an empty one so JSON says [] not null.
func nonNil[T any](xs []T) []T {
	if xs == nil {
		return []T{}
	}
	return xs
}

// sameSet reports whether a and b hold the same IDs, ignoring order and repeats.
func sameSet(a, b []string) bool {
	in := map[string]bool{}
	for _, x := range a {
		in[x] = true
	}
	seen := map[string]bool{}
	for _, x := range b {
		if !in[x] {
			return false
		}
		seen[x] = true
	}
	return len(seen) == len(in)
}

// geoRule summarizes the country rule and per-address limits, for the audit
// record's before/after and for "did it change" (step-up, lockout checks).
func geoRule(x *model.Settings) string {
	return "mode=" + x.GeoMode + " countries=" + strings.Join(x.GeoCountries, ",") +
		" web=" + strconv.FormatBool(x.GeoWeb) + " knock_bypass=" + strconv.FormatBool(x.GeoKnockBypass) +
		" public_per_minute=" + strconv.Itoa(x.RateLimitPublicPerMinute) + " login_per_minute=" + strconv.Itoa(x.RateLimitLoginPerMinute) +
		" profiles=" + strings.Join(x.GeoProfiles, ",") + " kernel_limits=" + x.RateLimitMode +
		" new_per_minute=" + strconv.Itoa(x.RateLimitTunnelNewPerMinute) + " conns_per_source=" + strconv.Itoa(x.RateLimitTunnelConnsPerSource) +
		" knock_per_second=" + strconv.Itoa(x.RateLimitKnockPerSecond)
}

// geoLockout refuses a change that leaves the country rule enforcing when
// there is no data to enforce it with, or that would block the admin making
// it (ADR-0014 "Lockout and recovery"). Only checked when the rule changes,
// so an admin who is already exempt can still edit other settings.
func (s *Server) geoLockout(r *http.Request, was string, x *model.Settings, st *model.State) error {
	if x.GeoMode != model.GeoEnforce || geoRule(x) == was || len(x.GeoCountries) == 0 {
		return nil
	}
	if s.GeoGate == nil || s.GeoGate.StateOf(*x) == geoblock.StateNoData {
		return apierr.Conflict(apierr.CodeGeoNoData, "Country rules cannot enforce yet: no location data is loaded. Turn on Monitor, wait for the download (Settings → IP location shows it), then switch to Enforce.")
	}
	ip := clientIP(r, s.TrustedProxies)
	d := s.GeoGate.Evaluate(geoblock.SurfaceWeb, ip, *x, st)
	if d.Block {
		return apierr.Conflict(apierr.CodeGeoSelfBlock, "This would block you: your address ("+ip+") is in "+d.Country+
			", which is on the list. Add an allowlist entry without an expiry for yourself first (or keep knock bypass on and use a knock credential), or take "+d.Country+" off the list.")
	}
	// Exempt only until an allowlist entry or knock opening expires (or, with
	// knock bypass off, until the next knock is refused): that is a lockout
	// later, so it is refused now too.
	if d.Listed() && !s.GeoGate.Lasting(ip, *x, st) {
		return apierr.Conflict(apierr.CodeGeoSelfBlock, "This would block you once your current exemption ("+d.Exempt+") ends: your address ("+ip+") is in "+d.Country+
			", which is on the list. Add an allowlist entry without an expiry for yourself, keep knock bypass on, or take "+d.Country+" off the list.")
	}
	return nil
}

// kernelLockout refuses kernel rules (rh-firewall country sets or per-source
// limits) that enforce on a profile other than the tunnel's when they could
// drop the admin making the change: RemoteHound's own exemptions (knock
// bypass, device entries) do not reach the kernel there, only the break-glass
// list and a lasting allowlist entry for that profile do. The country sets
// matter only when the caller's country is listed; the limits apply to
// everyone.
func (s *Server) kernelLockout(r *http.Request, was string, x *model.Settings, st *model.State) error {
	if geoRule(x) == was || !s.Firewall.Configured() {
		return nil
	}
	ip := clientIP(r, s.TrustedProxies)
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	a = a.Unmap()
	geoHits := false
	if x.GeoMode == model.GeoEnforce && s.Geo != nil {
		c, _ := s.Geo.Country(a.String())
		geoHits = c != "" && slices.Contains(x.GeoCountries, c)
	}
	rateHits := x.RateLimitMode == firewall.RuleEnforce
	if !geoHits && !rateHits {
		return nil
	}
	if s.GeoGate != nil {
		for _, p := range s.GeoGate.AlwaysAllow {
			if p.Contains(a) {
				return nil
			}
		}
	}
	status := s.Firewall.Snapshot().Status
	tunnel := firewall.TunnelProfiles(status, x.SSHPublicPort)
	for _, prof := range firewall.PolicyFrom(*x, status, s.Firewall.GeoDisabled).Profiles {
		if !slices.Contains(tunnel, prof) && !lastingEntryFor(a, prof, st) {
			why := "the host firewall limits"
			if geoHits {
				why = "the host firewall's country sets"
			}
			return apierr.Conflict(apierr.CodeGeoSelfBlock, "This could block you: "+why+" would enforce on profile "+prof+
				", which is not the tunnel's, and your address ("+ip+") has no allowlist entry without an expiry for it. Add one first, or leave "+prof+" out of the host firewall profiles.")
		}
	}
	return nil
}

// lastingEntryFor: a non-expiring, non-device allowlist entry for profile
// covers a.
func lastingEntryFor(a netip.Addr, profile string, st *model.State) bool {
	for _, e := range st.FirewallEntries {
		if e.ExpiresAt != nil || e.DeviceID != "" || !slices.Contains(e.Profiles, profile) {
			continue
		}
		if pf, err := netip.ParsePrefix(e.CIDR); err == nil && pf.Contains(a) {
			return true
		}
	}
	return false
}

// postureRule summarizes the posture settings for the audit record and for
// "did it change" (step-up, schedule).
func postureRule(x *model.Settings) string {
	return "collect=" + strconv.FormatBool(x.PostureCollect) + " every_hours=" + strconv.Itoa(x.PostureIntervalHours) +
		" ignore=" + strings.Join(x.PostureIgnore, ",")
}

// scanRule does the same for the security scan settings.
func scanRule(x *model.Settings) string {
	return "level=" + strconv.Itoa(secscan.DefaultLevel(x)) + " tools=" + strings.Join(secscan.Allowed(x), ",")
}

// refusedStatus is the HTTP status of a typed error (0: none).
func refusedStatus(err error) int {
	var e *apierr.Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// sortedUnique sorts and de-duplicates a list of names.
func sortedUnique(xs []string) []string {
	out := slices.Clone(xs)
	slices.Sort(out)
	return slices.Compact(out)
}
