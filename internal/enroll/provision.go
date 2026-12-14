package enroll

// Provisioning codes (ADR-0011): reusable enrollment codes for build scripts
// that rebuild machines unattended (an Azure Virtual Desktop session host, a
// Linux server from CustomScript). An admin makes one for a group and one
// machine type, with a use limit (1–100), an expiry (≤ 365 days), the task
// level devices may reach (off or catalog, never custom) and whether a new
// enrollment replaces the old entry of the same machine.
//
// Contract:
//   - The code is "rhp_" + 32 symbols (ids.ProvisionCode, ~158 bits), shown
//     once, stored only as HMAC-SHA256(enroll key, code) like a one-time code.
//   - It goes through the same doors as a one-time code — GET /e/{code}
//     (or GET /e with the X-RemoteHound-Code header, so it stays out of URLs)
//     and POST /api/v1/enroll — with the same per-client and global wrong-code
//     limits. Never over SSH (ids.ValidCode refuses it).
//   - Each successful enrollment takes one use in the redeem transaction, so
//     two machines racing for the last use cannot both get it.
//   - Replace deletes only devices that are offline, active, in the code's
//     group, report the same machine (device.SameMachine: OS + hostname) and
//     were enrolled with this provisioning code or one since revoked (a
//     rotation). Never an online device, never across groups, never one a
//     person enrolled or another live code enrolled.
//   - Keep newest N (KeepNewest, off by default; ADR-0011 addendum): after
//     replace, the code's pool — active devices this same code enrolled into
//     its group and OS — is trimmed to the newest N by enrollment time. Only
//     offline devices not active (enrolled, tunnel up or down, or the server
//     starting) in the last PoolRecentGuard are
//     deleted, so the pool may exceed N for a while. Never another code's
//     devices (not even a revoked one's), never a disabled one.
//   - Admins only (authz.ProvisioningManage); create and revoke need step-up.
//   - Audit: provisioning.create, provisioning.revoke here; the enrollment is
//     enrollment.redeem (attrs provisioning_code, provisioning_label,
//     replaced, trimmed) and each replaced or trimmed device a device.delete
//     by the system.

import (
	"context"
	"crypto/hmac"
	"sort"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/device"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/posture"
)

// Limits of a provisioning code.
const (
	ProvisionMaxUses     = 100
	ProvisionDefaultUses = 10
	ProvisionMaxDays     = 365
	ProvisionDefaultDays = 90
	// ProvisionMaxKeep bounds KeepNewest (the pool size); 0 means off.
	ProvisionMaxKeep = 100
	// PoolRecentGuard: a pool member that was connected or enrolled this
	// recently is never trimmed, so a burst of enrollments with a leaked code
	// cannot wipe a real host that is only rebooting (ADR-0011 addendum).
	PoolRecentGuard = 15 * time.Minute
	// MaxProvisionCodes bounds how many may exist at once (each lookup of a
	// provisioning code compares against all of them).
	MaxProvisionCodes = 200
	// ProvisionHeader carries the code to GET /e, so it is not in a URL.
	ProvisionHeader = "X-RemoteHound-Code"
	// ProvisionEnvVar is the environment variable the documented build-script
	// commands read the code from (never echoed, never in argv).
	ProvisionEnvVar = "RH_PROVISION_CODE"
)

// ProvisionInput is what an admin chooses (validated by the HTTP layer).
type ProvisionInput struct {
	Label   string
	GroupID string // "" = the default group
	OS      string // macos | linux | windows
	MaxUses int
	TTLDays int
	TaskCap string // off | catalog
	Replace bool
	// KeepNewest: 0 = off, else the pool size (1–ProvisionMaxKeep).
	KeepNewest int
}

// ProvisionView is the API shape (the code itself is never included after creation).
type ProvisionView struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	GroupID  string `json:"group_id"`
	OS       string `json:"os"`
	CodeHint string `json:"code_hint"` // the creator only
	MaxUses  int    `json:"max_uses"`
	Uses     int    `json:"uses"`
	UsesLeft int    `json:"uses_left"`
	State    string `json:"state"` // open | used_up | expired
	// TaskCap: the console limit every device it enrolls gets (off | catalog).
	TaskCap       string     `json:"task_cap"`
	Replace       bool       `json:"replace"`
	KeepNewest    int        `json:"keep_newest"` // 0 = off
	ExpiresAt     time.Time  `json:"expires_at"`
	LastUsedAt    *time.Time `json:"last_used_at"`
	LastDeviceID  string     `json:"last_device_id"`
	LastAddr      string     `json:"last_addr"`
	CreatedBy     string     `json:"created_by"`
	CreatedByName string     `json:"created_by_name"`
	CreatedAt     time.Time  `json:"created_at"`
	// CommandUnattended: the build-script command that reads the code from
	// $RH_PROVISION_CODE and sends it in a header (no secret in it); "" when
	// the public URL in Settings fails its allow-list.
	CommandUnattended string `json:"command_unattended"`
}

// ProvisionCreated adds the code, shown once, and the command with it.
type ProvisionCreated struct {
	ProvisionView
	Code string `json:"code"`
	// Command: the ordinary one-liner with the code in the URL (for trying it
	// by hand; build scripts should use CommandUnattended).
	Command string `json:"command"`
}

// ProvisionCommands returns the one-liner with code in the URL and the
// unattended one that reads $RH_PROVISION_CODE (code may be "" for the
// latter only). Both are "" when a value fails its allow-list: they are
// pasted into a shell, so this fails closed. The task flag asks for the
// level the code allows; the device's root still decides (ADR-0007).
func ProvisionCommands(publicURL, code, os, taskCap string, allowHTTP bool) (withCode, unattended string) {
	if !validate.PublicURL(publicURL, allowHTTP) {
		return "", ""
	}
	host := strings.TrimRight(publicURL, "/")
	if os == "windows" {
		pre := ""
		if taskCap == model.TaskLevelCatalog {
			pre = "$env:RH_TASKS = 'catalog'; "
		}
		unattended = pre + "irm -Headers @{ '" + ProvisionHeader + "' = $env:" + ProvisionEnvVar + " } " + host + "/e | iex"
		if ids.ValidProvisionCode(code) {
			withCode = pre + "irm " + host + "/e/" + code + " | iex"
		}
		return withCode, unattended
	}
	if os != "linux" && os != "macos" {
		return "", ""
	}
	sh := "sh"
	if taskCap == model.TaskLevelCatalog {
		sh = "sh -s -- --tasks=catalog"
	}
	// printf is a shell builtin and curl reads the header from stdin (-H @-,
	// curl 7.55+): the code is in neither process's arguments nor the URL.
	unattended = `printf '` + ProvisionHeader + `: %s\n' "$` + ProvisionEnvVar + `" | curl -fsSL -H @- ` + host + "/e | " + sh
	if ids.ValidProvisionCode(code) {
		withCode = "curl -fsSL " + host + "/e/" + code + " | sudo " + sh
	}
	return withCode, unattended
}

func toProvisionView(p *model.ProvisioningCode, now time.Time, viewer string, st model.Settings, allowHTTP bool) ProvisionView {
	v := ProvisionView{ID: p.ID, Label: p.Label, GroupID: p.GroupID, OS: p.OS, MaxUses: p.MaxUses, Uses: p.Uses,
		State: p.State(now), TaskCap: p.TaskCap, Replace: p.Replace, KeepNewest: p.KeepNewest, ExpiresAt: p.ExpiresAt, LastUsedAt: p.LastUsedAt,
		LastDeviceID: p.LastDeviceID, LastAddr: p.LastAddr, CreatedBy: p.CreatedBy, CreatedAt: p.CreatedAt}
	if v.UsesLeft = p.MaxUses - p.Uses; v.UsesLeft < 0 {
		v.UsesLeft = 0
	}
	if viewer == p.CreatedBy {
		v.CodeHint = p.CodeHint
	}
	_, v.CommandUnattended = ProvisionCommands(st.PublicURL, "", p.OS, p.TaskCap, allowHTTP)
	return v
}

// provisionChecks are CreateProvision's checks against the state; it returns
// the group the code is for (the default group when in.GroupID is "").
func (s *Service) provisionChecks(x *model.State, a *authz.Actor, in ProvisionInput) (string, error) {
	if !authz.Can(a, authz.ProvisioningManage, authz.Any) {
		return "", apierr.Forbidden("Only an admin can manage provisioning codes.")
	}
	if !validate.PublicURL(x.Settings.PublicURL, s.AllowHTTP) {
		return "", errPublicURL
	}
	g := in.GroupID
	if g == "" {
		g = x.Settings.DefaultGroupID
	}
	if g != "" {
		if _, ok := x.Groups[g]; !ok {
			return "", apierr.BadRequest(apierr.CodeGroupNotFound, "That group does not exist.")
		}
	}
	if len(x.ProvisioningCodes) >= MaxProvisionCodes {
		return "", apierr.Conflict(apierr.CodeValidation, "There are already 200 provisioning codes. Revoke the ones you no longer use first.")
	}
	return g, nil
}

// CheckProvision makes CreateProvision's checks without issuing a code (the
// HTTP layer asks for step-up confirmation in between, ADR-0009).
func (s *Service) CheckProvision(a *authz.Actor, in ProvisionInput) error {
	var err error
	s.Store.View(func(x *model.State) { _, err = s.provisionChecks(x, a, in) })
	return err
}

// CreateProvision issues a provisioning code.
func (s *Service) CreateProvision(ctx context.Context, a *authz.Actor, in ProvisionInput) (ProvisionCreated, error) {
	now := time.Now().UTC()
	code := ids.ProvisionCode()
	if in.MaxUses == 0 {
		in.MaxUses = ProvisionDefaultUses
	}
	if in.TTLDays == 0 {
		in.TTLDays = ProvisionDefaultDays
	}
	if in.TaskCap != model.TaskLevelCatalog {
		in.TaskCap = model.TaskLevelOff // never custom (ADR-0011)
	}
	var out *model.ProvisioningCode
	var st model.Settings
	err := s.Store.Update(func(x *model.State) error {
		g, err := s.provisionChecks(x, a, in)
		if err != nil {
			return err
		}
		st = x.Settings
		p := &model.ProvisioningCode{Meta: model.Meta{ID: ids.New("prv"), CreatedAt: now, UpdatedAt: now, Version: 1},
			Label: in.Label, CodeHash: s.hash(code), CodeHint: code[len(code)-4:], GroupID: g, OS: in.OS,
			MaxUses: in.MaxUses, ExpiresAt: now.Add(time.Duration(in.TTLDays) * 24 * time.Hour), TaskCap: in.TaskCap,
			Replace: in.Replace, KeepNewest: in.KeepNewest, CreatedBy: a.UserID}
		x.ProvisioningCodes[p.ID] = p
		out = p
		return nil
	})
	if err != nil {
		s.Audit.Record(ctx, "provisioning.create", audit.Denied, "", map[string]any{"reason": apierr.As(err).Code})
		return ProvisionCreated{}, err
	}
	s.Audit.Record(ctx, "provisioning.create", audit.Success, "provisioning:"+out.ID, map[string]any{"label": out.Label,
		"group_id": out.GroupID, "os": out.OS, "max_uses": out.MaxUses, "ttl_days": in.TTLDays, "task_cap": out.TaskCap, "replace": out.Replace,
		"keep_newest": out.KeepNewest})
	res := ProvisionCreated{ProvisionView: toProvisionView(out, now, a.UserID, st, s.AllowHTTP), Code: code}
	res.Command, _ = ProvisionCommands(st.PublicURL, code, out.OS, out.TaskCap, s.AllowHTTP)
	return res, nil
}

// ListProvisions returns every provisioning code, newest first (admins only:
// the caller checked authz.ProvisioningManage).
func (s *Service) ListProvisions(a *authz.Actor) []ProvisionView {
	now := time.Now().UTC()
	var out []ProvisionView
	s.Store.View(func(x *model.State) {
		for _, p := range x.ProvisioningCodes {
			v := toProvisionView(p, now, a.UserID, x.Settings, s.AllowHTTP)
			v.CreatedByName = creatorName(a, x.Users, p.CreatedBy)
			out = append(out, v)
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// ProvisionExists reports whether id names a provisioning code (the HTTP
// layer answers 404 before asking for step-up).
func (s *Service) ProvisionExists(id string) bool {
	ok := false
	s.Store.View(func(x *model.State) { _, ok = x.ProvisioningCodes[id] })
	return ok
}

// RevokeProvision deletes a provisioning code: it stops working at once.
// Devices it enrolled stay (they keep its label).
func (s *Service) RevokeProvision(ctx context.Context, a *authz.Actor, id string) error {
	var p model.ProvisioningCode
	err := s.Store.Update(func(x *model.State) error {
		cur, ok := x.ProvisioningCodes[id]
		if !ok || !authz.Can(a, authz.ProvisioningManage, authz.Any) {
			return apierr.NotFound(apierr.CodeNotFound, "No provisioning code with that ID.")
		}
		p = *cur
		delete(x.ProvisioningCodes, id)
		return nil
	})
	if err != nil {
		return err
	}
	s.Audit.Record(ctx, "provisioning.revoke", audit.Success, "provisioning:"+id,
		map[string]any{"label": p.Label, "uses": p.Uses, "state": p.State(time.Now().UTC())})
	return nil
}

// findProvision returns the provisioning code whose hash is h, or nil.
func findProvision(x *model.State, h string) *model.ProvisioningCode {
	for _, p := range x.ProvisioningCodes {
		if hmac.Equal([]byte(p.CodeHash), []byte(h)) {
			return p
		}
	}
	return nil
}

// lookupProvision is Lookup for a provisioning code (script rendering): one
// reserved miss, refunded when the code exists. The state is open | used_up
// | expired | invalid | throttled.
func (s *Service) lookupProvision(code, ip string) string {
	tok, ok := s.misses.reserve(ip)
	if !ok {
		return "throttled"
	}
	h := s.hash(code)
	state := ""
	s.Store.View(func(x *model.State) {
		if p := findProvision(x, h); p != nil {
			state = p.State(time.Now().UTC())
		}
	})
	if state == "" {
		s.wrongCode(ip)
		return "invalid"
	}
	s.misses.refund(tok)
	return state
}

// claimProvision checks (inside the redeem transaction) that p may enroll a
// machine reporting osName now. It does not take the use: the caller does,
// once the device exists.
func claimProvision(x *model.State, p *model.ProvisioningCode, osName, hostname string, now time.Time) (wrongOS bool, err error) {
	switch p.State(now) {
	case model.ProvisionExpired:
		return false, apierr.New(410, apierr.CodeEnrollExpired, "This provisioning code has expired. Ask an admin for a new one.")
	case model.ProvisionUsedUp:
		return false, apierr.New(410, apierr.CodeEnrollUsed, "This provisioning code has reached its limit of enrollments. Ask an admin for a new one.")
	}
	if osName != p.OS {
		return true, apierr.BadRequest(apierr.CodeEnrollWrongOS, "This provisioning code is for "+osLabel(p.OS)+" machines, but this one reports "+
			osLabel(osName)+" (hostname "+hostname+"). Use a code made for "+osLabel(osName)+".")
	}
	if p.GroupID != "" {
		if _, ok := x.Groups[p.GroupID]; !ok { // the group was deleted after the code was made
			return false, apierr.New(410, apierr.CodeEnrollExpired, "This provisioning code's group no longer exists. Ask an admin for a new code.")
		}
	}
	return false, nil
}

// replacedDevice is one older entry a provisioned enrollment removed.
type replacedDevice struct{ ID, Name string }

// replaceOlder deletes, inside the redeem transaction, the devices the new
// device d replaces (see the contract at the top). online is live presence.
func replaceOlder(x *model.State, d *model.Device, online func(string) bool) []replacedDevice {
	var out []replacedDevice
	for id, o := range x.Devices {
		if id == d.ID || o.GroupID != d.GroupID || o.ProvisioningCodeID == "" || o.Status != model.DeviceActive ||
			!device.SameMachine(o, d) || online(id) || posture.AtRisk(x, id) {
			continue // a device at risk is never removed automatically: it would erase its quarantine (ADR-0015)
		}
		// Only this code's own devices, or those of a code since revoked (a
		// rotation): a leaked code cannot delete what another live code enrolled.
		if o.ProvisioningCodeID != d.ProvisioningCodeID && x.ProvisioningCodes[o.ProvisioningCodeID] != nil {
			continue
		}
		out = append(out, replacedDevice{ID: id, Name: o.Name})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	for _, r := range out {
		device.RemoveFromState(x, r.ID)
	}
	return out
}

// trimPool keeps, inside the redeem transaction and after replaceOlder, only
// the newest p.KeepNewest devices of code p's pool (see the contract at the
// top). The pool is the active devices enrolled with this same code (not a
// revoked one: a rotation's old entries are deleted by hand once) in its group
// and OS, ranked by enrollment time with the new device d first. Of those
// beyond the newest N, only the offline ones whose lastActive is at least
// PoolRecentGuard ago are deleted, so the pool may exceed N until the next
// enrollment with the code. A disabled device is outside the pool: neither
// counted nor deleted. online is live presence.
//
// lastActive is the latest time the device is known, or may have been, active
// (poolActive, plus what only the running server knows: see Service.poolActive).
func trimPool(x *model.State, p *model.ProvisioningCode, d *model.Device, online func(string) bool, lastActive func(*model.Device) time.Time, now time.Time) []replacedDevice {
	if p == nil || p.KeepNewest < 1 {
		return nil
	}
	var pool []*model.Device
	for id, o := range x.Devices {
		if id != d.ID && o.ProvisioningCodeID == p.ID && o.GroupID == d.GroupID && o.OS == d.OS && o.Status == model.DeviceActive {
			pool = append(pool, o)
		}
	}
	sort.Slice(pool, func(i, j int) bool {
		if !pool[i].CreatedAt.Equal(pool[j].CreatedAt) {
			return pool[i].CreatedAt.After(pool[j].CreatedAt)
		}
		return pool[i].ID > pool[j].ID
	})
	keep := p.KeepNewest - 1 // the new device d takes the first place
	if keep >= len(pool) {
		return nil
	}
	var out []replacedDevice
	for _, o := range pool[keep:] {
		if online(o.ID) || now.Sub(lastActive(o)) < PoolRecentGuard || posture.AtRisk(x, o.ID) {
			continue // a device at risk is never trimmed: it would erase its quarantine (ADR-0015)
		}
		out = append(out, replacedDevice{ID: o.ID, Name: o.Name})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	for _, r := range out {
		device.RemoveFromState(x, r.ID)
	}
	return out
}

// poolActive is the latest time the state shows o active: its enrollment or
// the last login or logout of its registered (agent) tunnel. Install and task
// logins do not count.
func poolActive(o *model.Device) time.Time {
	if o.LastSeenAt.After(o.CreatedAt) {
		return o.LastSeenAt
	}
	return o.CreatedAt
}

// poolActive adds what the running server knows to the state's poolActive:
// when the device's tunnel last dropped (the tunnel server records it before
// LastSeenAt is written), and the server's start — presence before it is
// unknown, and clients reconnect with up to ~7.5 minutes of backoff, so for
// PoolRecentGuard after a start every device counts as recently active. An
// unknown start (zero) counts as now: nothing is trimmed.
func (s *Service) poolActive(now time.Time) func(*model.Device) time.Time {
	started := s.StartedAt
	if started.IsZero() {
		started = now
	}
	return func(o *model.Device) time.Time {
		t := poolActive(o)
		if started.After(t) {
			t = started
		}
		if s.Tunnel != nil {
			if g := s.Tunnel.GoneAt(o.ID); g.After(t) {
				t = g
			}
		}
		return t
	}
}
