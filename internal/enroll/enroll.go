// Package enroll owns enrollment codes and the bootstrap scripts
// (docs/specs/CLIENT_PROTOCOL.md §1–2).
//
// Codes are 6 characters from an unambiguous alphabet, made with crypto/rand,
// shown once, stored only as HMAC-SHA256(enroll key, code) — so a stolen state
// file does not reveal open codes and cannot be brute-forced offline — single
// use, and short-lived. GET /e/{code} renders a script without consuming the
// code; POST /api/v1/enroll consumes it.
package enroll

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/client"
	"github.com/jchirayath/remotehound/internal/clientupdate"
	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/core/secrets"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/device"
	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/tunnel"
)

// Service implements enrollment.
type Service struct {
	Store   store.Store
	Audit   *audit.Log
	Secrets *secrets.Set
	Devices *device.Service
	Tunnel  *tunnel.Server
	// StartedAt: when this server started (app.New). For PoolRecentGuard
	// after it, no provisioning pool is trimmed (presence is still unknown);
	// zero counts as now.
	StartedAt time.Time
	// Firewall issues the device's own knock credential at enrollment when the
	// host firewall helper has knocking on (ADR-0006 auto-knock). May be nil.
	Firewall *firewall.Service
	// AllowHTTP permits an http public_url (development only), as the
	// settings validator does.
	AllowHTTP bool
	// OnEnrolled runs after a device enrolled (script or ssh), outside any
	// store transaction, with the address it enrolled from (the firewall's
	// optional enrollment-address entry). nil = nothing.
	OnEnrolled func(ctx context.Context, deviceID, ip string)
	// OnWrongCode is told the client address of every wrong code (one that
	// matches no enrollment) — the automatic bans' signal. Throttled callers
	// are not checked, so they are not reported. nil = nothing.
	OnWrongCode func(ip string)

	misses missLimiter
}

func (s *Service) hash(code string) string {
	m := hmac.New(sha256.New, s.Secrets.EnrollKey.Bytes())
	m.Write([]byte(code))
	return hex.EncodeToString(m.Sum(nil))
}

// View is the API shape of an enrollment (the code is never included after creation).
type View struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	GroupID   string     `json:"group_id"`
	CodeHint  string     `json:"code_hint"`
	State     string     `json:"state"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at"`
	DeviceID  string     `json:"device_id"`
	// ExpectedOS: the machine type the code is for (macos | linux | windows), "" = any.
	ExpectedOS string `json:"expected_os"`
	// Mode: persistent (scripts, or ssh with a key) | attended (ssh, no key; ADR-0005).
	Mode string `json:"mode"`
	// DeviceDeleted: the code was used, but that device has since been deleted.
	DeviceDeleted bool   `json:"device_deleted,omitempty"`
	CreatedBy     string `json:"created_by"`
	// CreatedByName: the creator's display name or email, only when the viewer
	// may see that user (as in the directory); "" otherwise or if deleted.
	CreatedByName string    `json:"created_by_name"`
	CreatedAt     time.Time `json:"created_at"`
}

// Created adds the one-time code and commands.
type Created struct {
	View
	Code        string `json:"code"`
	CommandUnix string `json:"command_unix"`
	// CommandUnixSystem is the same command through sudo: a system-wide install
	// that starts at boot and may turn on SSH / Screen Sharing (recommended).
	CommandUnixSystem string `json:"command_unix_system"`
	CommandWindows    string `json:"command_windows"`
	// SSH: the script-free commands (ADR-0005). Attended codes have only these;
	// the script commands are then "".
	SSH SSHCommands `json:"ssh"`
}

// creatorName is who made a code, as the viewer a may see it: the same people
// the user directory (GET /api/v1/directory) shows them, plus themselves.
// Anyone else, e.g. a viewer, gets "": the list must not leak emails.
func creatorName(a *authz.Actor, users map[string]*model.User, id string) string {
	u := users[id]
	if u == nil {
		return ""
	}
	visible := id == a.UserID || a.IsAdmin() ||
		(authz.Can(a, authz.SessionShare, authz.Resource{Global: true}) && !u.Disabled &&
			(u.Role == model.RoleAdmin || slices.ContainsFunc(u.GroupIDs, func(g string) bool { return slices.Contains(a.GroupIDs, g) })))
	if !visible {
		return ""
	}
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.Email
}

func toView(e *model.Enrollment, now time.Time, viewer string, devices map[string]*model.Device) View {
	hint := ""
	if viewer == e.CreatedBy { // the hint narrows a brute force: only the creator sees it
		hint = e.CodeHint
	}
	v := View{ID: e.ID, Name: e.Name, GroupID: e.GroupID, CodeHint: hint, State: e.State(now), ExpiresAt: e.ExpiresAt,
		DeviceID: e.DeviceID, CreatedBy: e.CreatedBy, CreatedAt: e.CreatedAt, ExpectedOS: e.ExpectedOS, Mode: model.EnrollModePersistent}
	if e.Attended() {
		v.Mode = model.EnrollModeAttended
	}
	if e.DeviceID != "" && devices != nil && devices[e.DeviceID] == nil {
		v.DeviceDeleted = true
	}
	if !e.UsedAt.IsZero() {
		t := e.UsedAt
		v.UsedAt = &t
	}
	return v
}

// Commands returns the two one-liners for a code, or "", "" when publicURL or
// code fails its allow-list: both are pasted into a shell, so this fails closed.
func Commands(publicURL, code string, allowHTTP bool) (unix, windows string) {
	if !validate.PublicURL(publicURL, allowHTTP) || !ids.ValidCode(code) {
		return "", ""
	}
	// The scheme is always spelled out (curl's default is http).
	host := strings.TrimRight(publicURL, "/")
	return "curl -fsSL " + host + "/e/" + code + " | sh", "irm " + host + "/e/" + code + " | iex"
}

// errPublicURL: settings.public_url fails the allow-list (e.g. stored by an
// older release); nothing that embeds it may be produced until it is fixed.
var errPublicURL = apierr.Conflict(apierr.CodePublicURLInvalid,
	"The public address in Settings is not valid, so no enrollment command can be made. An admin fixes it under Settings → Public URL.")

// errSSHHost: settings.ssh_public_host/port cannot go into an ssh command.
var errSSHHost = apierr.Conflict(apierr.CodePublicURLInvalid,
	"The public SSH host or port in Settings is not valid, so no ssh command can be made. An admin fixes it under Settings.")

// createChecks makes Create's checks against the state; it returns the group
// the code is for (the default group when groupID is "") and the ssh commands.
func (s *Service) createChecks(x *model.State, a *authz.Actor, groupID, expectedOS, mode, code string) (string, SSHCommands, error) {
	st := x.Settings
	if !validate.PublicURL(st.PublicURL, s.AllowHTTP) {
		return "", SSHCommands{}, errPublicURL
	}
	// The ssh commands are optional for a persistent code (the scripts still
	// work) and required for an attended one (they are its only way in).
	sshCmds, ok := BuildSSHCommands(st.SSHPublicHost, st.SSHPublicPort, s.Tunnel.KnownHostsLine(st.SSHPublicHost, st.SSHPublicPort),
		s.Tunnel.LegacyKnownHostsLine(st.SSHPublicHost, st.SSHPublicPort), code, mode, expectedOS)
	if !ok && mode == model.EnrollModeAttended {
		return "", SSHCommands{}, errSSHHost
	}
	if groupID == "" {
		groupID = st.DefaultGroupID
	}
	if groupID != "" {
		if _, ok := x.Groups[groupID]; !ok {
			return "", SSHCommands{}, apierr.BadRequest(apierr.CodeGroupNotFound, "That group does not exist.")
		}
	}
	if !authz.Can(a, authz.EnrollmentCreate, authz.Resource{GroupID: groupID, Global: a.IsAdmin()}) {
		return "", SSHCommands{}, apierr.Forbidden("You can only enroll devices into your own groups. Pick one of your groups.")
	}
	return groupID, sshCmds, nil
}

// How long a one-time code may live (THREAT_MODEL S5a): 24 hours, or 7 days
// while automatic bans are on, which cut off a single guessing address after
// a few wrong codes. Settings may hold a longer default; Create clamps it.
const (
	CodeMaxMinutes         = 24 * 60
	CodeMaxMinutesWithBans = 7 * 24 * 60
)

// MaxCodeMinutes is the longest lifetime a new code may have: 7 days only
// while bans are on AND a firewall helper is there to apply them (the
// setting alone enforces nothing), otherwise 24 hours.
func (s *Service) MaxCodeMinutes(st model.Settings) int {
	if st.FirewallAutoBan && s.Firewall.Configured() {
		return CodeMaxMinutesWithBans
	}
	return CodeMaxMinutes
}

// ttlCheck refuses an asked-for lifetime (0 = the default) above the limit.
func (s *Service) ttlCheck(st model.Settings, ttlMinutes int) error {
	max := s.MaxCodeMinutes(st)
	if ttlMinutes <= max {
		return nil
	}
	detail := "Codes can last up to 24 hours. Turn on automatic bans in Settings to allow up to 7 days."
	switch {
	case max == CodeMaxMinutesWithBans:
		detail = "Codes can last up to 7 days."
	case st.FirewallAutoBan:
		detail = "Codes can last up to 24 hours: automatic bans are on, but no firewall helper is set up to apply them."
	}
	return apierr.Validation([]apierr.FieldError{{Pointer: "/ttl_minutes", Code: "RANGE", Detail: detail}})
}

// CheckCreate makes Create's checks without issuing a code (the HTTP layer
// asks for step-up confirmation in between, ADR-0009).
func (s *Service) CheckCreate(a *authz.Actor, groupID, expectedOS, mode string, ttlMinutes int) error {
	if mode == model.EnrollModePersistent {
		mode = ""
	}
	var err error
	s.Store.View(func(x *model.State) {
		if err = s.ttlCheck(x.Settings, ttlMinutes); err == nil {
			_, _, err = s.createChecks(x, a, groupID, expectedOS, mode, ids.Code())
		}
	})
	return err
}

// Create issues a new code. mode is model.EnrollModePersistent ("" too) or
// model.EnrollModeAttended (ADR-0005).
func (s *Service) Create(ctx context.Context, a *authz.Actor, name, groupID, expectedOS, mode string, ttlMinutes int) (Created, error) {
	now := time.Now().UTC()
	code := ids.Code()
	if mode == model.EnrollModePersistent {
		mode = "" // stored as the default
	}
	var st model.Settings
	var out *model.Enrollment
	var sshCmds SSHCommands
	err := s.Store.Update(func(x *model.State) error {
		st = x.Settings
		if err := s.ttlCheck(st, ttlMinutes); err != nil {
			return err
		}
		var err error
		if groupID, sshCmds, err = s.createChecks(x, a, groupID, expectedOS, mode, code); err != nil {
			return err
		}
		if ttlMinutes == 0 {
			ttlMinutes = min(st.EnrollmentTTLMinutes, s.MaxCodeMinutes(st))
		}
		e := &model.Enrollment{Meta: model.Meta{ID: ids.New("enr"), CreatedAt: now, UpdatedAt: now, Version: 1},
			CodeHash: s.hash(code), CodeHint: code[len(code)-2:], Name: name, GroupID: groupID,
			ExpiresAt: now.Add(time.Duration(ttlMinutes) * time.Minute), CreatedBy: a.UserID, ExpectedOS: expectedOS, Mode: mode}
		x.Enrollments[e.ID] = e
		out = e
		return nil
	})
	if err != nil {
		s.Audit.Record(ctx, "enrollment.create", refusal(err), "", map[string]any{"reason": errCode(err)})
		return Created{}, err
	}
	view := toView(out, now, a.UserID, nil)
	s.Audit.Record(ctx, "enrollment.create", audit.Success, "enrollment:"+out.ID, map[string]any{"group_id": groupID, "ttl_minutes": ttlMinutes, "mode": view.Mode})
	res := Created{View: view, Code: code, SSH: sshCmds}
	if !out.Attended() { // an attended code has no script: it must never install anything
		unix, win := Commands(st.PublicURL, code, s.AllowHTTP)
		res.CommandUnix, res.CommandUnixSystem, res.CommandWindows = unix, strings.TrimSuffix(unix, "| sh")+"| sudo sh", win
	}
	return res, nil
}

// List returns enrollments visible to the actor, newest first
// (BAD_PAGE_TOKEN for an unknown token).
func (s *Service) List(a *authz.Actor, state string, pageSize int, token string) ([]View, string, error) {
	now := time.Now().UTC()
	var all []*model.Enrollment
	present := map[string]*model.Device{} // devices that still exist, for DeviceDeleted
	names := map[string]string{}
	s.Store.View(func(x *model.State) {
		for id, d := range x.Devices {
			present[id] = d
		}
		for id := range x.Users {
			names[id] = creatorName(a, x.Users, id)
		}
		for _, e := range x.Enrollments {
			if !authz.SeesGroup(a, e.GroupID) && e.CreatedBy != a.UserID {
				continue
			}
			if state != "" && e.State(now) != state {
				continue
			}
			cp := *e
			all = append(all, &cp)
		}
	})
	sort.Slice(all, func(i, j int) bool { return all[i].CreatedAt.After(all[j].CreatedAt) })
	page, next, err := store.PageOf(all, func(e *model.Enrollment) string { return e.ID }, pageSize, token)
	if err != nil {
		return nil, "", err
	}
	out := make([]View, len(page))
	for i, e := range page {
		out[i] = toView(e, now, a.UserID, present)
		out[i].CreatedByName = names[out[i].CreatedBy]
	}
	return out, next, nil
}

// Get returns one enrollment the actor may see.
func (s *Service) Get(a *authz.Actor, id string) (View, error) {
	var out *View
	s.Store.View(func(x *model.State) {
		if e, ok := x.Enrollments[id]; ok && (authz.SeesGroup(a, e.GroupID) || e.CreatedBy == a.UserID) {
			v := toView(e, time.Now().UTC(), a.UserID, x.Devices)
			v.CreatedByName = creatorName(a, x.Users, e.CreatedBy)
			out = &v
		}
	})
	if out == nil {
		return View{}, apierr.NotFound(apierr.CodeNotFound, "No enrollment code with that ID.")
	}
	return *out, nil
}

// canSee: e is in the actor's list (its group's, or one they created).
func canSee(a *authz.Actor, e *model.Enrollment) bool {
	return authz.SeesGroup(a, e.GroupID) || e.CreatedBy == a.UserID
}

// canDelete: the actor may revoke or remove e.
func canDelete(a *authz.Actor, e *model.Enrollment) bool {
	return authz.Can(a, authz.EnrollmentDelete, authz.Resource{GroupID: e.GroupID}) || e.CreatedBy == a.UserID
}

// Revoke deletes a code: an open one stops working, a used or expired one is
// removed from the list (its device, if any, is not affected).
func (s *Service) Revoke(ctx context.Context, a *authz.Actor, id string) error {
	var state string
	err := s.Store.Update(func(x *model.State) error {
		e, ok := x.Enrollments[id]
		if !ok || !canSee(a, e) {
			return apierr.NotFound(apierr.CodeNotFound, "No enrollment code with that ID.")
		}
		if !canDelete(a, e) { // visible, so 403, not 404
			return apierr.Forbidden(apierr.ForbiddenDetail)
		}
		state = e.State(time.Now().UTC())
		delete(x.Enrollments, id)
		return nil
	})
	if err == nil {
		s.Audit.Record(ctx, "enrollment.revoke", audit.Success, "enrollment:"+id, map[string]any{"state": state})
	}
	return err
}

// Cleanup removes every used and expired code the actor may delete, and
// returns how many. Open codes stay. Devices are not affected.
func (s *Service) Cleanup(ctx context.Context, a *authz.Actor) (int, error) {
	now := time.Now().UTC()
	n := 0
	err := s.Store.Update(func(x *model.State) error {
		for id, e := range x.Enrollments {
			if e.State(now) != "open" && canDelete(a, e) {
				delete(x.Enrollments, id)
				n++
			}
		}
		return nil
	})
	if err == nil {
		s.Audit.Record(ctx, "enrollment.cleanup", audit.Success, "", map[string]any{"removed": n})
	}
	return n, err
}

// Update changes an open code's device name, group or machine type. Used and
// expired codes cannot change: create a new one.
func (s *Service) Update(ctx context.Context, a *authz.Actor, id string, name, groupID, expectedOS *string) (View, error) {
	now := time.Now().UTC()
	var out View
	err := s.Store.Update(func(x *model.State) error {
		e, ok := x.Enrollments[id]
		if !ok || !canSee(a, e) {
			return apierr.NotFound(apierr.CodeNotFound, "No enrollment code with that ID.")
		}
		if !canDelete(a, e) {
			return apierr.Forbidden("You cannot change this code.")
		}
		if e.State(now) != "open" {
			return apierr.Conflict(apierr.CodeEnrollUsed, "Only an open code can be changed. Create a new code instead.")
		}
		if groupID != nil && *groupID != e.GroupID {
			g := *groupID
			if g == "" {
				g = x.Settings.DefaultGroupID
			}
			if g != "" {
				if _, ok := x.Groups[g]; !ok {
					return apierr.BadRequest(apierr.CodeGroupNotFound, "That group does not exist.")
				}
			}
			if !authz.Can(a, authz.EnrollmentCreate, authz.Resource{GroupID: g, Global: a.IsAdmin()}) {
				return apierr.Forbidden("You can only enroll devices into your own groups. Pick one of your groups.")
			}
			e.GroupID = g
		}
		if name != nil {
			e.Name = *name
		}
		if expectedOS != nil {
			e.ExpectedOS = *expectedOS
		}
		e.Touch(now)
		out = toView(e, now, a.UserID, x.Devices)
		out.CreatedByName = creatorName(a, x.Users, e.CreatedBy)
		return nil
	})
	if err == nil {
		s.Audit.Record(ctx, "enrollment.update", audit.Success, "enrollment:"+id, map[string]any{"group_id": out.GroupID, "expected_os": out.ExpectedOS})
	}
	return out, err
}

// Wrong-code limits, per fixed one-minute window. A client (ids.ClientKey:
// IPv4 address, IPv6 /64) that misses MissesPerClient times is paused — every
// lookup and redeem, so it gets no oracle. MissCeiling misses from everyone
// together pause all lookups: the backstop against a botnet guessing from
// many prefixes (docs/THREAT_MODEL.md S5 has the arithmetic).
// Paused callers are told the server is busy, never that their code is wrong.
const (
	MissesPerClient = 10
	MissCeiling     = 300
)

type missLimiter struct {
	mu     sync.Mutex
	window time.Time
	total  int
	// byClient holds only non-zero counts (a refund to zero deletes), so at
	// most MissCeiling entries: nothing is added once the ceiling is reached.
	byClient map[string]int
}

// missToken is a reserved miss, refunded if the code turns out to exist.
type missToken struct {
	key    string
	window time.Time
}

func (m *missLimiter) rollLocked() {
	if now := time.Now(); now.Sub(m.window) >= time.Minute {
		m.window, m.total, m.byClient = now, 0, map[string]int{}
	}
}

// reserve atomically checks the limits for ip and, if not paused, counts a
// miss in advance (so concurrent wrong codes cannot overshoot the limit). The
// caller refunds it when the code matches an enrollment.
func (m *missLimiter) reserve(ip string) (missToken, bool) {
	key := ids.ClientKey(ip)
	m.mu.Lock()
	m.rollLocked()
	scope := ""
	switch {
	case m.total >= MissCeiling:
		scope = "global"
	case m.byClient[key] >= MissesPerClient:
		scope = "client"
	default:
		m.total++
		m.byClient[key]++
	}
	tok := missToken{key: key, window: m.window}
	m.mu.Unlock()
	if scope != "" {
		metrics.Default.Inc("remotehound_enroll_throttled_total", "Enrollment lookups and redeems paused by the wrong-code limits.", "scope", scope)
		return missToken{}, false
	}
	return tok, true
}

// refund returns a reserved miss (no-op if the window has rolled since).
func (m *missLimiter) refund(t missToken) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.window.Equal(t.window) {
		return
	}
	m.total--
	if m.byClient[t.key]--; m.byClient[t.key] <= 0 {
		delete(m.byClient, t.key)
	}
}

// attendedDetail: an attended code used with a script (no quotes: failScript).
const attendedDetail = "RemoteHound: this code is for a one-time session without installing anything. Use the ssh command shown with the code instead."

const busyDetail = "RemoteHound is busy: too many wrong codes were tried recently. Your code was not checked; try again in a minute."

func (s *Service) wrongCode(ip string) {
	if s.OnWrongCode != nil {
		s.OnWrongCode(ip)
	}
}

// Lookup finds the enrollment for code (for script rendering) on behalf of the
// client at ip, counting a miss against it. It does not consume the code.
// The state is open | used | expired | invalid | throttled.
func (s *Service) Lookup(code, ip string) (*model.Enrollment, string) {
	tok, ok := s.misses.reserve(ip)
	if !ok {
		return nil, "throttled"
	}
	if !ids.ValidCode(code) {
		s.wrongCode(ip)
		return nil, "invalid" // the reserved miss stands
	}
	h := s.hash(code)
	now := time.Now().UTC()
	var found *model.Enrollment
	s.Store.View(func(x *model.State) {
		for _, e := range x.Enrollments {
			if hmac.Equal([]byte(e.CodeHash), []byte(h)) {
				cp := *e
				found = &cp
				return
			}
		}
	})
	if found == nil {
		s.wrongCode(ip)
		return nil, "invalid"
	}
	s.misses.refund(tok)
	return found, found.State(now)
}

// scriptDiag: the server-side values a script prints in its diagnostics block
// (CLIENT_PROTOCOL §1). Each is allow-listed, or "", before it gets here.
type scriptDiag struct {
	BaseURL string // passed validate.PublicURL; no trailing slash
	IP      string // scriptIP
	SSHAddr string // sshAddr
}

// scriptIP is the caller's address as it may enter a bootstrap script: an IP
// literal in canonical form (IPv4-mapped addresses unmapped, no IPv6 zone), or
// "" for anything else. Its only characters are [0-9a-f.:], so it is safe in a
// single-quoted sh or PowerShell literal. ip comes from api.clientIP, which
// honors X-Forwarded-For only from RH_TRUSTED_PROXIES. A device cannot learn
// its own public address, so the server tells it (allowlists, support).
func scriptIP(ip string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ""
	}
	return a.Unmap().WithZone("").String()
}

// sshAddr is "host:port" of the tunnel endpoint in settings, or "" when either
// fails its allow-list.
func sshAddr(host string, port int) string {
	if !validate.HostnameOK(host) || port < 1 || port > 65535 {
		return ""
	}
	return host + ":" + strconv.Itoa(port)
}

func orText(v, alt string) string {
	if v == "" {
		return alt
	}
	return v
}

// failScript is a script that prints msg (a constant without quotes), then the
// diagnostics block (values pre-validated by the caller), and exits 1.
func failScript(msg string, ps bool, d scriptDiag) string {
	lines := []string{
		"Public IP:   " + orText(d.IP, "not known") + " (as the server sees it)",
		"Server:      " + orText(d.BaseURL, "not set up correctly"),
		"SSH tunnel:  " + orText(d.SSHAddr, "not set up"),
		"Client:      RemoteHound script v1 (it did not start: see the line above)",
	}
	var b strings.Builder
	if ps {
		b.WriteString("Write-Host '" + msg + "' -ForegroundColor Red\n")
		b.WriteString("Write-Host ''\nWrite-Host '  Diagnostics (read these out to the person helping you):'\n")
		b.WriteString("Write-Host ('    Computer:    {0}, Windows {1}' -f ($env:COMPUTERNAME -replace '[^A-Za-z0-9._-]', ''), [Environment]::OSVersion.Version)\n")
		for _, l := range lines {
			b.WriteString("Write-Host '    " + l + "'\n")
		}
		b.WriteString("$global:LASTEXITCODE = 1\n")
		return b.String()
	}
	b.WriteString("#!/bin/sh\n{\necho '" + msg + "'\necho\necho '  Diagnostics (read these out to the person helping you):'\n")
	b.WriteString(`printf '    Computer:    %s, %s\n' "$(uname -n 2>/dev/null | tr -cd 'A-Za-z0-9._-' | cut -c1-64)" "$(uname -sr 2>/dev/null | tr -cd 'A-Za-z0-9._ -' | cut -c1-64)"` + "\n")
	for _, l := range lines {
		b.WriteString("echo '    " + l + "'\n")
	}
	b.WriteString("} >&2\nexit 1\n")
	return b.String()
}

// Messages of the scripts served for a code that cannot be used (no quotes:
// failScript). POST /api/v1/enroll already tells these states apart
// (404 / 410 used / 410 expired), so naming them here reveals nothing new.
const (
	invalidDetail  = "RemoteHound: checking the code failed: this code is not valid or has expired (mistyped, revoked or too old). Fix: check it letter by letter, or ask for a new code."
	expiredDetail  = "RemoteHound: checking the code failed: this code has expired. Fix: ask whoever gave you the command for a new code."
	usedDetail     = "RemoteHound: checking the code failed: this code was already used. Fix: ask whoever gave you the command for a new code."
	usedUpDetail   = "RemoteHound: checking the code failed: this provisioning code has reached its limit of enrollments. Fix: ask your RemoteHound admin for a new provisioning code."
	settingsDetail = "RemoteHound: the public address of the server is not set up correctly, so this command cannot run. Fix: ask your RemoteHound admin to correct the Public URL in Settings."
)

// fillScript substitutes the server's values into a bootstrap template. Every
// value must already have passed its allow-list: they land inside
// single-quoted sh / PowerShell literals.
func fillScript(tpl, base, code, updateKeys string, d scriptDiag) string {
	return strings.NewReplacer("__RH_BASE_URL__", base, "__RH_CODE__", code,
		"__RH_SEEN_IP__", d.IP, "__RH_SSH_ADDR__", d.SSHAddr,
		// The script path gets its knock credential in the redeem answer, never in the script.
		"__RH_KNOCK_ID__", "", "__RH_KNOCK_SECRET__", "", "__RH_KNOCK_BASE__", "",
		"__RH_KNOCK_RANGE__", "", "__RH_KNOCK_HOST__", "", "__RH_UPDATE_KEYS__", updateKeys).Replace(tpl)
}

// Script renders the bootstrap for code for the client at ip (one Lookup, so
// one miss at most); ps selects PowerShell, byHeader says the request carried
// the code in ProvisionHeader. It also returns the lookup state.
// Wrong codes and a paused client get a script that explains, prints the
// diagnostics block and exits non-zero.
func (s *Service) Script(code, ip string, ps, byHeader bool) (string, string) {
	var st model.Settings
	s.Store.View(func(x *model.State) { st = x.Settings })
	// Re-checked here, failing closed: these values are substituted into the
	// script inside string literals, and a stored value may predate the current
	// validator.
	d := scriptDiag{IP: scriptIP(ip), SSHAddr: sshAddr(st.SSHPublicHost, st.SSHPublicPort)}
	if validate.PublicURL(st.PublicURL, s.AllowHTTP) {
		d.BaseURL = strings.TrimRight(st.PublicURL, "/")
	}
	var state string
	attended := false
	if ids.ValidProvisionCode(code) { // ADR-0011
		state = s.lookupProvision(code, ip)
	} else {
		var e *model.Enrollment
		e, state = s.Lookup(code, ip)
		attended = e != nil && e.Attended()
	}
	switch state {
	case "open":
		if attended {
			return failScript(attendedDetail, ps, d), state
		}
	case "throttled":
		return failScript(busyDetail, ps, d), state
	case "used":
		return failScript(usedDetail, ps, d), state
	case model.ProvisionUsedUp:
		return failScript(usedUpDetail, ps, d), state
	case "expired":
		return failScript(expiredDetail, ps, d), state
	default:
		return failScript(invalidDetail, ps, d), state
	}
	if d.BaseURL == "" || !(ids.ValidCode(code) || ids.ValidProvisionCode(code)) {
		return failScript(settingsDetail, ps, d), state
	}
	tpl := client.BootstrapSH
	if ps {
		tpl = client.BootstrapPS1
		// Windows writes script text to an event log that signed-in users can
		// read, so a reusable code must not be in it: the build script has the
		// code in ProvisionEnvVar and the bootstrap reads it there (ADR-0011).
		if byHeader && ids.ValidProvisionCode(code) {
			code = ""
		}
	}
	return fillScript(tpl, d.BaseURL, code, clientupdate.EnrollKeys(&st), d), state
}

// RedeemRequest is the POST /api/v1/enroll body.
type RedeemRequest struct {
	Code          string `json:"code"`
	PublicKey     string `json:"public_key"`
	Hostname      string `json:"hostname"`
	OS            string `json:"os"`
	OSVersion     string `json:"os_version"`
	ClientVersion string `json:"client_version"`
	InstallScope  string `json:"install_scope"` // "system" | "user"; other values are dropped
	InstallUser   string `json:"install_user"`
	Services      []struct {
		Kind       string `json:"kind"`
		RemotePort int    `json:"remote_port"`
	} `json:"services"`
}

// RedeemResult is returned to the script.
type RedeemResult struct {
	DeviceID       string   `json:"device_id"`
	DeviceName     string   `json:"device_name"`
	SSHHost        string   `json:"ssh_host"`
	SSHPort        int      `json:"ssh_port"`
	KnownHostsLine string   `json:"known_hosts_line"`
	Forwards       []string `json:"forwards"`
	Fingerprint    string   `json:"fingerprint"`
	// ClientIP: the address this request came from as the server sees it
	// (scriptIP; "" if unknown), shown in the script's diagnostics.
	ClientIP string `json:"client_ip"`
	// Knock: the device's own knock credential for its watchdog (ADR-0006
	// auto-knock), only when the helper has knocking on and the client says it
	// can store it (client_version >= 2). Every value is allow-listed.
	Knock *firewall.DeviceKnock `json:"knock,omitempty"`
}

// autoKnockClient: the first client version whose watchdog knocks by itself.
// An older (saved) script would drop the secret, so it gets none.
const autoKnockClient = 2

func knockCapable(clientVersion string) bool {
	n, err := strconv.Atoi(clientVersion)
	return err == nil && n >= autoKnockClient
}

// autoKnockSkipped logs that a planned knock credential was not stored (the
// credential table is full, or the SSH settings changed meanwhile): the device
// will not knock by itself. Returns the audit attribute value.
func autoKnockSkipped(ctx context.Context, deviceID string) string {
	logx.L().WarnContext(ctx, "Device got no knock credential: the knock credential table is full or the SSH settings changed; it will not knock by itself",
		logx.Event("firewall.knock"), slog.String("app.device.id", deviceID))
	return "not_stored"
}

// redeemable reports (read-only) whether the code with hash h would be
// redeemed by a script reporting os now: open, not attended, the right OS.
func (s *Service) redeemable(h, os string, now time.Time) bool {
	ok := false
	s.Store.View(func(x *model.State) {
		if p := findProvision(x, h); p != nil {
			ok = p.State(now) == model.ProvisionOpen && p.OS == os
			return
		}
		for _, e := range x.Enrollments {
			if hmac.Equal([]byte(e.CodeHash), []byte(h)) {
				ok = e.State(now) == "open" && !e.Attended() && (e.ExpectedOS == "" || e.ExpectedOS == os)
				return
			}
		}
	})
	return ok
}

// planKnock decides the device's knock credential before the store
// transaction (it may ask the helper for its status). nil = none.
func (s *Service) planKnock(ctx context.Context) *firewall.AutoKnock {
	if s.Firewall == nil {
		return nil
	}
	var st model.Settings
	s.Store.View(func(x *model.State) { st = x.Settings })
	p, ok := s.Firewall.PlanAutoKnock(ctx, st.SSHPublicHost, st.SSHPublicPort)
	if !ok {
		return nil
	}
	return p
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// userRe: an account name as the script reports it (Windows names may hold
// spaces, DOMAIN\ is stripped by the script).
var userRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._ -]{0,63}$`)

// Redeem consumes code and creates the device, for the client at ip.
func (s *Service) Redeem(ctx context.Context, ip string, req RedeemRequest) (RedeemResult, error) {
	tok, ok := s.misses.reserve(ip)
	if !ok {
		return RedeemResult{}, apierr.New(429, apierr.CodeRateLimited, busyDetail)
	}
	code := strings.ToLower(strings.TrimSpace(req.Code))
	prov := ids.ValidProvisionCode(code) // a reusable provisioning code (ADR-0011)
	if !prov && !ids.ValidCode(code) {
		s.wrongCode(ip)
		return RedeemResult{}, apierr.NotFound(apierr.CodeEnrollInvalid, "This enrollment code is not valid. Ask for a new one.")
	}
	if !hostRe.MatchString(req.Hostname) {
		req.Hostname = "device"
	}
	switch req.OS {
	case "linux", "macos", "windows":
	default:
		req.OS = "unknown"
	}
	if len(req.OSVersion) > 128 {
		req.OSVersion = req.OSVersion[:128]
	}
	if len(req.ClientVersion) > 32 {
		req.ClientVersion = req.ClientVersion[:32]
	}
	switch req.InstallScope {
	case "system":
		req.InstallUser = ""
	case "user":
		if !userRe.MatchString(req.InstallUser) {
			req.InstallUser = ""
		}
	default:
		req.InstallScope, req.InstallUser = "", ""
	}
	var services []model.Service
	seen := map[string]bool{}
	for _, rs := range req.Services {
		if _, ok := model.DefaultRemotePort[rs.Kind]; !ok || seen[rs.Kind] || rs.RemotePort < 1 || rs.RemotePort > 65535 || model.ExtraIdentity(rs.RemotePort) || len(services) >= 8 {
			continue
		}
		seen[rs.Kind] = true
		services = append(services, model.Service{Kind: rs.Kind, RemotePort: rs.RemotePort})
	}
	if len(services) == 0 {
		services = []model.Service{{Kind: model.ServiceSSH, RemotePort: 22}}
	}

	h := s.hash(code)
	now := time.Now().UTC()
	// Plan the device's knock credential only for a code that can be redeemed
	// (a wrong code must not make the server seal secrets or ask the helper);
	// the transaction below checks the code again.
	var knock *firewall.AutoKnock
	if knockCapable(req.ClientVersion) && s.redeemable(h, req.OS, now) {
		knock = s.planKnock(ctx)
	}
	var res RedeemResult
	var dev *model.Device
	var wrongOS bool
	var warnings []string
	var inherited *model.Device // a quarantined machine this re-enrolls (ADR-0015)
	var hit bool                // the code exists: refund the reserved miss
	var replaced []string
	knocked := false
	var pc model.ProvisioningCode // the provisioning code used (prov), as it was after this enrollment
	var gone []replacedDevice     // devices this enrollment replaced (provisioning codes with Replace)
	var trimmed []replacedDevice  // devices this enrollment trimmed from the code's pool (KeepNewest)
	var err error
	if prov {
		// A provisioning code lives for months and is refunded like any code
		// that exists, so refusals (wrong OS, expired, used up, unknown) are
		// answered from a read lock: hammering it never takes the write lock.
		// The transaction below checks everything again.
		s.Store.View(func(x *model.State) {
			p := findProvision(x, h)
			if p == nil {
				err = apierr.NotFound(apierr.CodeEnrollInvalid, "This enrollment code is not valid. Ask for a new one.")
				return
			}
			hit, pc = true, *p
			wrongOS, err = claimProvision(x, p, req.OS, req.Hostname, now)
		})
	}
	update := s.Store.Update
	if pre := err; pre != nil { // refused already: no transaction
		update = func(func(*model.State) error) error { return pre }
	}
	err = update(func(x *model.State) error {
		var e *model.Enrollment
		var p *model.ProvisioningCode
		var name, groupID, enrID string
		if prov {
			if p = findProvision(x, h); p == nil {
				return apierr.NotFound(apierr.CodeEnrollInvalid, "This enrollment code is not valid. Ask for a new one.")
			}
			hit, pc = true, *p
			var err error
			if wrongOS, err = claimProvision(x, p, req.OS, req.Hostname, now); err != nil {
				return err // no use taken
			}
			name, groupID = req.Hostname, p.GroupID
		} else {
			for _, cand := range x.Enrollments {
				if hmac.Equal([]byte(cand.CodeHash), []byte(h)) {
					e = cand
					break
				}
			}
			if e == nil {
				return apierr.NotFound(apierr.CodeEnrollInvalid, "This enrollment code is not valid. Ask for a new one.")
			}
			hit = true
			switch e.State(now) {
			case "used":
				return apierr.New(410, apierr.CodeEnrollUsed, "This code was already used. Ask for a new one.")
			case "expired":
				return apierr.New(410, apierr.CodeEnrollExpired, "This code has expired. Ask for a new one.")
			}
			if e.Attended() { // not consumed: the ssh command can still use it
				return apierr.BadRequest(apierr.CodeEnrollWrongMethod, strings.TrimPrefix(attendedDetail, "RemoteHound: "))
			}
			if e.ExpectedOS != "" && req.OS != e.ExpectedOS {
				// Not consumed: the right machine can still use this code.
				wrongOS = true
				return apierr.BadRequest(apierr.CodeEnrollWrongOS, "This code is for a "+osLabel(e.ExpectedOS)+" machine, but this one reports "+
					osLabel(req.OS)+" (hostname "+req.Hostname+"). Run the command on the machine it was made for, or create a code for "+osLabel(req.OS)+".")
			}
			if err := groupGone(x, e.GroupID); err != nil {
				return err // not consumed
			}
			name, groupID, enrID = e.Name, e.GroupID, e.ID
			if name == "" {
				name = req.Hostname
			}
		}
		d, err := s.Devices.Create(ctx, name, groupID, req.PublicKey, req.OS, "", enrID)
		if err != nil {
			return err
		}
		for _, o := range x.Devices {
			if o.KeyFingerprint == d.KeyFingerprint {
				return apierr.BadRequest(apierr.CodeEnrollKeyInvalid, "This key already belongs to another device. Re-run the command: it generates a fresh key.")
			}
		}
		d.Hostname, d.OSVersion, d.ClientVersion, d.Services = req.Hostname, req.OSVersion, req.ClientVersion, services
		d.InstallScope, d.InstallUser = req.InstallScope, req.InstallUser
		device.NoteAddress(d, ip, now, true) // the enrollment address: never a "new address" alert
		x.Devices[d.ID] = d
		// Before replace removes the old entry: a re-enrolled quarantined
		// machine starts at risk.
		inherited = device.InheritPosture(x, d, now)
		if p != nil {
			// The code's task limit becomes the console's limit on the device:
			// it can lower what the device's root chose, never raise it.
			d.ProvisioningCodeID, d.ProvisioningLabel, d.TaskCap = p.ID, p.Label, p.TaskCap
			p.Uses++
			p.LastUsedAt, p.LastDeviceID, p.LastAddr = &now, d.ID, scriptIP(ip)
			p.Touch(now)
			online := func(string) bool { return true } // presence unknown: delete nothing
			if s.Tunnel != nil {
				online = s.Tunnel.Online
			}
			// Hostname replace first, then the pool trim (ADR-0011 addendum):
			// what replace removed is no longer in the pool.
			if p.Replace {
				gone = replaceOlder(x, d, online)
			}
			trimmed = trimPool(x, p, d, online, s.poolActive(now), now)
			pc = *p
		} else {
			e.UsedAt, e.DeviceID = now, d.ID
			e.Touch(now)
		}
		warnings = device.RedeemWarnings(d, x.Devices)
		dev = d

		st := x.Settings
		res = RedeemResult{DeviceID: d.ID, DeviceName: d.Name, SSHHost: st.SSHPublicHost, SSHPort: st.SSHPublicPort,
			KnownHostsLine: s.Tunnel.KnownHostsLine(st.SSHPublicHost, st.SSHPublicPort), Fingerprint: d.KeyFingerprint, ClientIP: scriptIP(ip)}
		for _, sv := range services {
			res.Forwards = append(res.Forwards, strconv.Itoa(sv.RemotePort)+":localhost:"+strconv.Itoa(sv.RemotePort))
		}
		// The plan must still match the host:port the watchdog dials
		// (settings may have changed since).
		if knock.For(st.SSHPublicHost, st.SSHPublicPort) {
			if replaced, knocked = knock.Apply(x, d.ID, d.Name, now); knocked {
				k := knock.Knock
				res.Knock = &k
			}
		}
		return nil
	})
	if hit {
		s.misses.refund(tok)
	} else if err != nil {
		s.wrongCode(ip)
	}
	if err != nil {
		detail := map[string]any{"reason": apierr.As(err).Code}
		if prov && hit { // a real provisioning code was refused: who is using it, and how?
			detail["provisioning_code"], detail["provisioning_label"], detail["hostname"] = pc.ID, pc.Label, req.Hostname
		}
		if wrongOS {
			detail["reported_os"], detail["hostname"] = req.OS, req.Hostname
		}
		s.Audit.Record(ctx, "enrollment.redeem", audit.Failure, "", detail)
		return RedeemResult{}, err
	}
	detail := map[string]any{"os": dev.OS, "hostname": dev.Hostname, "services": len(services), "install_scope": dev.InstallScope}
	if len(warnings) > 0 {
		detail["identity_warnings"] = warnings // e.g. NAME_OS_MISMATCH: run on the wrong machine?
	}
	if knocked {
		detail["auto_knock"] = knock.Knock.ID
	} else if knock != nil {
		detail["auto_knock"] = autoKnockSkipped(ctx, dev.ID)
	}
	if prov {
		detail["provisioning_code"], detail["provisioning_label"], detail["uses_left"] = pc.ID, pc.Label, pc.MaxUses-pc.Uses
		if len(gone) > 0 {
			gids, names := make([]string, len(gone)), make([]string, len(gone))
			for i, g := range gone {
				gids[i], names[i] = g.ID, g.Name
			}
			detail["replaced"], detail["replaced_names"] = gids, names
		}
		if len(trimmed) > 0 {
			tids, names := make([]string, len(trimmed)), make([]string, len(trimmed))
			for i, g := range trimmed {
				tids[i], names[i] = g.ID, g.Name
			}
			detail["trimmed"], detail["trimmed_names"], detail["keep_newest"] = tids, names, pc.KeepNewest
		}
	}
	// Each replaced device: removed by the system, not by whoever ran the code.
	for _, g := range gone {
		s.Devices.AfterRemoved(g.ID)
		s.Audit.Record(ctx, "device.delete", audit.Success, "device:"+g.ID, map[string]any{"by": "system",
			"reason": "replaced by " + dev.ID, "replaced_by": dev.ID, "name": g.Name, "provisioning_code": pc.ID})
	}
	for _, g := range trimmed {
		s.Devices.AfterRemoved(g.ID)
		s.Audit.Record(ctx, "device.delete", audit.Success, "device:"+g.ID, map[string]any{"by": "system",
			"reason": "pool: kept newest " + strconv.Itoa(pc.KeepNewest) + " of code " + pc.Label, "trimmed_by": dev.ID,
			"keep_newest": pc.KeepNewest, "name": g.Name, "provisioning_code": pc.ID})
	}
	s.Audit.Record(ctx, "enrollment.redeem", audit.Success, "device:"+dev.ID, detail)
	if inherited != nil {
		device.AuditInherited(ctx, s.Audit, dev.ID, inherited)
	}
	if knocked {
		knock.Record(ctx, s.Audit, dev.ID, replaced)
	}
	if s.OnEnrolled != nil {
		s.OnEnrolled(ctx, dev.ID, ip)
	}
	return res, nil
}

// Status reports whether the device's tunnel is up (stage 6 poll). The
// fingerprint must match so this cannot be used to enumerate device IDs.
func (s *Service) Status(deviceID, fingerprint string) (online bool, forwards []string, err error) {
	d := s.Devices.Device(deviceID)
	// An attended device has no key, hence an empty fingerprint: an empty
	// fingerprint must never match, or this would enumerate device IDs.
	if d == nil || d.KeyFingerprint == "" || !hmac.Equal([]byte(d.KeyFingerprint), []byte(fingerprint)) {
		return false, nil, apierr.NotFound(apierr.CodeDeviceNotFound, "Unknown device.")
	}
	for rp := range s.Tunnel.Forwarded(deviceID) {
		forwards = append(forwards, strconv.Itoa(rp)+":localhost:"+strconv.Itoa(rp))
	}
	sort.Strings(forwards)
	return s.Tunnel.Online(deviceID), forwards, nil
}

func osLabel(os string) string {
	switch os {
	case "macos":
		return "macOS"
	case "linux":
		return "Linux"
	case "windows":
		return "Windows"
	}
	return "an unknown OS"
}

// refusal is the audit outcome of err: denied for 403/404, else failure (a
// store write that did not land is not a refusal).
func refusal(err error) string {
	var e *apierr.Error
	if errors.As(err, &e) && (e.Status == http.StatusForbidden || e.Status == http.StatusNotFound) {
		return audit.Denied
	}
	return audit.Failure
}

// errCode is err's stable code, or store_write_failed when untyped.
func errCode(err error) string {
	var e *apierr.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return "store_write_failed"
}

// groupGone refuses a code whose group was deleted after it was made (as
// provisioning codes are): its device would land in no group, visible to
// admins only.
func groupGone(x *model.State, groupID string) error {
	if groupID == "" {
		return nil
	}
	if _, ok := x.Groups[groupID]; !ok {
		return apierr.New(410, apierr.CodeEnrollExpired, "This code's group no longer exists. Ask for a new one.")
	}
	return nil
}
