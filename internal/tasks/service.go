package tasks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // IANA zones for schedules, also in a distroless image

	"github.com/jchirayath/remotehound/internal/clientsign"
	"github.com/jchirayath/remotehound/internal/clientupdate"
	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/tunnel"
)

// Job names (CORE-10).
const (
	SchedulerJob = "task-scheduler"
	RetentionJob = "task-retention"
)

const (
	blobNS          = "task-output"
	maxOutput       = 256 << 10
	maxScript       = 64 << 10
	resendAfter     = 5 * time.Minute
	defaultOnceWin  = 24 * 60
	defaultRecurWin = 120
	maxTargets      = 500
)

// Sealer seals the user.add password (core/secrets).
type Sealer interface {
	Seal(plain, aad string) (string, error)
	Open(sealed, aad string) (string, error)
}

// Tunnel is what the scheduler needs from the tunnel server.
type Tunnel interface {
	NotifyTask(deviceID, runID string) bool
	Online(deviceID string) bool
}

// Service is device tasks. Safe for concurrent use.
type Service struct {
	Store   store.Store
	Audit   *audit.Log
	Secrets Sealer
	Blobs   *store.Blobs
	Tunnel  Tunnel
	// UpdateScript renders the client's install script in update mode for
	// client.update (nil: client.update is refused as not available).
	UpdateScript func() ([]byte, error)
	// Kick asks the scheduler job to run soon (jobs.RunNow); nil in tests.
	Kick func()
	// OnInventory receives the raw output of a system.inventory run that
	// finished done (ADR-0010: the health service parses and stores it).
	OnInventory func(deviceID, runID string, output []byte)
	// OnPosture receives the raw output of a security.posture run that
	// finished done (ADR-0015); a posture line in any other task's output is
	// never handed over.
	OnPosture func(deviceID, runID string, output []byte)
	// OnScan receives the raw output of a security.scan run that ran (done,
	// failed, timed_out or interrupted; ADR-0025), and of no other task.
	OnScan func(deviceID, runID string, output []byte)
	Now    func() time.Time

	tickMu sync.Mutex
	denyMu sync.Mutex
	denied map[string]time.Time // device -> last audited refused fetch
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) kick() {
	if s.Kick != nil {
		s.Kick()
	}
}

// Wake asks the scheduler to run soon (a device connected).
func (s *Service) Wake() { s.kick() }

// ---- eligibility --------------------------------------------------------------

// Eligible reports whether d can run task now (level, transport, OS), with
// the reason when it cannot. It does not look at presence: an offline but
// eligible device gets the run when it reconnects within the window. set
// decides whether a device at level catalog can take a signed client update
// (ADR-0013).
func Eligible(d *model.Device, def *Def, set *model.Settings) (bool, string) {
	switch {
	case d == nil:
		return false, "the device was deleted"
	case d.Status != model.DeviceActive:
		return false, "the device is disabled"
	case d.Transport == model.TransportManual || d.Transport == model.TransportAttended:
		return false, "typed connection: no task runner (install the client with the enroll command to run tasks)"
	case d.InstallScope == "user":
		return false, "installed for one user only: tasks need a system-wide (sudo) install"
	case d.InstallScope != "system":
		return false, "the install type is not reported as system-wide (re-run the enroll command with sudo to run tasks)"
	case d.OS == "":
		return false, "the device has not reported its operating system"
	case d.AgentProtocol < 2:
		return false, "the client is too old or has not connected since it was updated (agent v2 needed)"
	case def == nil:
		return false, "this task is no longer in the catalog"
	case !slices.Contains(def.OS, d.OS):
		return false, "this task does not run on " + d.OS
	}
	if why := ClientTooOld(d, def); why != "" {
		return false, why
	}
	eff := d.TaskEffective()
	switch {
	case eff == model.TaskLevelOff && d.TaskCap == model.TaskLevelOff && model.TaskLevelRank(d.TaskLevel) > 0:
		return false, "tasks are paused for this device in the console"
	case eff == model.TaskLevelOff:
		return false, "the device's task level is off (raise it on the device)"
	case def.Name == clientUpdateTask && eff == model.TaskLevelCatalog:
		if v, _, why := clientupdate.Offer(set, d); v == nil {
			return false, "at task level catalog the device takes only signed updates: " + why
		}
	case model.TaskLevelRank(eff) < model.TaskLevelRank(def.Level):
		if d.TaskCap != "" && model.TaskLevelRank(d.TaskLevel) >= model.TaskLevelRank(def.Level) {
			return false, "the console limits this device to " + eff + " tasks"
		}
		return false, "needs task level " + def.Level + " (the device is at " + eff + ")"
	}
	return true, ""
}

// ---- targets ------------------------------------------------------------------

// resolve returns the devices a target names now, limited to scope groups
// (nil = all) and, for previews, to what actor can see.
func resolve(st *model.State, t model.TaskTarget, scope []string, actor *authz.Actor) (devs []*model.Device, missing []string) {
	seen := map[string]bool{}
	add := func(d *model.Device) {
		if seen[d.ID] {
			return
		}
		if scope != nil && !slices.Contains(scope, d.GroupID) {
			return
		}
		if actor != nil && !authz.Can(actor, authz.TasksRead, authz.Resource{GroupID: d.GroupID}) {
			return
		}
		seen[d.ID] = true
		devs = append(devs, d)
	}
	byIDs := func(idsList []string) {
		for _, id := range idsList {
			if d, ok := st.Devices[id]; ok {
				add(d)
			} else {
				missing = append(missing, id)
			}
		}
	}
	switch {
	case len(t.DeviceIDs) > 0:
		byIDs(t.DeviceIDs)
	case t.SetID != "":
		if set, ok := st.TaskSets[t.SetID]; ok {
			byIDs(set.DeviceIDs)
		}
	case t.GroupID != "":
		for _, d := range st.Devices {
			if d.GroupID == t.GroupID {
				add(d)
			}
		}
	case t.Tag != "":
		for _, d := range st.Devices {
			if slices.Contains(d.Tags, t.Tag) {
				add(d)
			}
		}
	case t.All:
		for _, d := range st.Devices {
			add(d)
		}
	}
	sort.Slice(devs, func(i, j int) bool { return strings.ToLower(devs[i].Name) < strings.ToLower(devs[j].Name) })
	return devs, missing
}

// TargetLabel describes a target in a few words.
func TargetLabel(st *model.State, t model.TaskTarget) string {
	switch {
	case len(t.DeviceIDs) == 1:
		if d, ok := st.Devices[t.DeviceIDs[0]]; ok {
			return d.Name
		}
		return "1 device"
	case len(t.DeviceIDs) > 1:
		return strconv.Itoa(len(t.DeviceIDs)) + " devices"
	case t.SetID != "":
		if set, ok := st.TaskSets[t.SetID]; ok {
			return "set " + set.Name
		}
		return "a deleted set"
	case t.GroupID != "":
		if g, ok := st.Groups[t.GroupID]; ok {
			return "group " + g.Name
		}
		return "a deleted group"
	case t.Tag != "":
		return "tag " + t.Tag
	case t.All:
		return "all devices that can run it"
	}
	return ""
}

func validTarget(st *model.State, t model.TaskTarget) []apierr.FieldError {
	n := 0
	if t.All {
		// Only the server's own health schedule targets every device (ADR-0010).
		return []apierr.FieldError{{Pointer: "/target/all", Code: "INVALID", Detail: "Choose devices, a saved set, a group or a tag."}}
	}
	for _, set := range []bool{len(t.DeviceIDs) > 0, t.SetID != "", t.GroupID != "", t.Tag != ""} {
		if set {
			n++
		}
	}
	bad := func(code, detail string) []apierr.FieldError {
		return []apierr.FieldError{{Pointer: "/target", Code: code, Detail: detail}}
	}
	switch {
	case n == 0:
		return bad("REQUIRED", "Choose devices, a saved set, a group or a tag.")
	case n > 1:
		return bad("CONFLICT", "Choose exactly one of devices, saved set, group or tag.")
	case len(t.DeviceIDs) > maxTargets:
		return bad("TOO_MANY", "At most 500 devices; use a group or tag for more.")
	case t.SetID != "":
		if _, ok := st.TaskSets[t.SetID]; !ok {
			return bad("NOT_FOUND", "That saved set does not exist.")
		}
	case t.GroupID != "":
		if _, ok := st.Groups[t.GroupID]; !ok {
			return bad("NOT_FOUND", "That group does not exist.")
		}
	case t.Tag != "" && (len(t.Tag) > 32 || strings.TrimSpace(t.Tag) != t.Tag):
		return bad("INVALID", "A tag is at most 32 characters.")
	}
	return nil
}

// PreviewItem is one device in a preview.
type PreviewItem struct {
	DeviceID string `json:"device_id"`
	Name     string `json:"name"`
	Online   bool   `json:"online,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// Preview is who would get a task now.
type Preview struct {
	Eligible    []PreviewItem `json:"eligible"`
	NotEligible []PreviewItem `json:"not_eligible"`
}

// Preview resolves target for actor (only devices the actor can see).
func (s *Service) Preview(a *authz.Actor, task, scriptID string, t model.TaskTarget) (Preview, error) {
	def := Lookup(task)
	if def == nil {
		return Preview{}, apierr.Validation([]apierr.FieldError{{Pointer: "/task", Code: "UNKNOWN", Detail: "Not a catalog task."}})
	}
	out := Preview{Eligible: []PreviewItem{}, NotEligible: []PreviewItem{}}
	var verr []apierr.FieldError
	var devs []*model.Device
	s.Store.View(func(st *model.State) {
		if verr = validTarget(st, t); verr != nil {
			return
		}
		devs, _ = resolve(st, t, scopeFor(a), a)
		for _, d := range devs {
			if ok, why := Eligible(d, def, &st.Settings); ok {
				out.Eligible = append(out.Eligible, PreviewItem{DeviceID: d.ID, Name: d.Name})
			} else {
				out.NotEligible = append(out.NotEligible, PreviewItem{DeviceID: d.ID, Name: d.Name, Reason: why})
			}
		}
	})
	if verr != nil {
		return Preview{}, apierr.Validation(verr)
	}
	for i := range out.Eligible {
		if s.Tunnel != nil {
			out.Eligible[i].Online = s.Tunnel.Online(out.Eligible[i].DeviceID)
		}
	}
	return out, nil
}

// scopeFor: an operator's schedules only reach their own groups.
func scopeFor(a *authz.Actor) []string {
	if a == nil || a.IsAdmin() {
		return nil
	}
	return append([]string{}, a.GroupIDs...)
}

// ---- schedules -------------------------------------------------------------------

// ScheduleInput is a validated-on-create request (handlers decode into it).
type ScheduleInput struct {
	Name           string            `json:"name"`
	Task           string            `json:"task"`
	Params         map[string]string `json:"params"`
	Secret         string            `json:"secret"`
	ScriptID       string            `json:"script_id"`
	ScriptVersion  int               `json:"script_version"`
	Target         model.TaskTarget  `json:"target"`
	When           model.TaskWhen    `json:"when"`
	Concurrency    int               `json:"concurrency"`
	StopFailurePct int               `json:"stop_failure_pct"`
}

var todRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):([0-5][0-9])$`)

// CanRun reports whether a may run task at all (before targets): admins
// always; operators only catalog-level tasks, and only when Settings allow
// (never user.add, which takes a password, nor logs.errors, whose output is
// for admins only).
func CanRun(a *authz.Actor, def *Def, operatorsRun bool) bool {
	if authz.Can(a, authz.TasksRun, authz.Any) {
		return true
	}
	return operatorsRun && def != nil && def.Level == model.TaskLevelCatalog && def.Name != "script" && !def.HasSecret() && !def.AdminOutput &&
		authz.Can(a, authz.TasksRead, authz.Any) && authz.Can(a, authz.DeviceConnect, authz.Any)
}

func validWhen(w *model.TaskWhen, now time.Time, def *Def) []apierr.FieldError {
	var fe []apierr.FieldError
	add := func(p, code, d string) {
		fe = append(fe, apierr.FieldError{Pointer: "/when/" + p, Code: code, Detail: d})
	}
	if w.Kind == "" {
		w.Kind = "once"
	}
	w.EveryHours = 0 // "every" is for server schedules only (ADR-0015)
	if w.Timezone == "" {
		w.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(w.Timezone); err != nil || len(w.Timezone) > 64 {
		add("timezone", "INVALID", "An IANA time zone, e.g. Europe/London or UTC.")
	}
	switch w.Kind {
	case "once":
		if w.WindowMinutes == 0 {
			w.WindowMinutes = defaultOnceWin
		}
		if w.At != nil && w.At.Before(now.Add(-time.Minute)) {
			add("at", "PAST", "Choose a time in the future (or leave it empty for now).")
		}
		w.TimeOfDay, w.Weekday = "", 0
	case "daily", "weekly":
		if !def.Recurring {
			add("kind", "NOT_RECURRING", def.Title+" can only run once (it carries a one-time password).")
		}
		if w.WindowMinutes == 0 {
			w.WindowMinutes = defaultRecurWin
		}
		if !todRe.MatchString(w.TimeOfDay) {
			add("time_of_day", "INVALID", "A time like 03:30.")
		}
		if w.Kind == "weekly" && (w.Weekday < 0 || w.Weekday > 6) {
			add("weekday", "INVALID", "0 (Sunday) to 6 (Saturday).")
		}
		if w.Kind == "daily" {
			w.Weekday = 0
		}
		w.At = nil
	default:
		add("kind", "INVALID", "once, daily or weekly.")
	}
	if w.WindowMinutes < 15 || w.WindowMinutes > 10080 {
		add("window_minutes", "OUT_OF_RANGE", "15 minutes to 7 days.")
	}
	return fe
}

// nextOccurrence is the first daily/weekly time strictly after `after`.
func nextOccurrence(w model.TaskWhen, after time.Time) *time.Time {
	if w.Kind == "every" { // server schedules only (ADR-0015)
		if w.EveryHours < 1 {
			return nil
		}
		t := after.Add(time.Duration(w.EveryHours) * time.Hour).UTC()
		return &t
	}
	loc, err := time.LoadLocation(w.Timezone)
	if err != nil {
		loc = time.UTC
	}
	m := todRe.FindStringSubmatch(w.TimeOfDay)
	if m == nil {
		return nil
	}
	hh, _ := strconv.Atoi(m[1])
	mm, _ := strconv.Atoi(m[2])
	t := after.In(loc)
	for i := 0; i < 9; i++ {
		day := t.AddDate(0, 0, i)
		c := time.Date(day.Year(), day.Month(), day.Day(), hh, mm, 0, 0, loc)
		if c.After(after) && (w.Kind == "daily" || int(c.Weekday()) == w.Weekday) {
			u := c.UTC()
			return &u
		}
	}
	return nil
}

// NeedsConfirmation reports whether running def is a dangerous action that
// needs passkey step-up (ADR-0009): every task that can change a device.
// Read-only catalog tasks (system.inventory, logs.errors) only read facts
// and are exempt, so health collection and log summaries stay one click.
func NeedsConfirmation(def *Def) bool { return def == nil || !def.ReadOnly }

// prepare runs CreateSchedule's checks that need no state and builds the
// schedule (unsealed). A nil error with field errors means "keep checking".
func (s *Service) prepare(a *authz.Actor, in ScheduleInput, operatorsRun bool) (*Def, *model.TaskSchedule, []apierr.FieldError, error) {
	def := Lookup(in.Task)
	if def == nil {
		return nil, nil, nil, apierr.Validation([]apierr.FieldError{{Pointer: "/task", Code: "UNKNOWN", Detail: "Not a catalog task."}})
	}
	if !CanRun(a, def, operatorsRun) {
		return nil, nil, nil, apierr.Forbidden("Your role cannot run this task. Ask an admin.")
	}
	now := s.now()
	params, fe := def.Validate(in.Params, in.Secret)
	if in.Secret != "" && !def.HasSecret() {
		fe = append(fe, apierr.FieldError{Pointer: "/secret", Code: "UNKNOWN", Detail: "This task takes no password."})
	}
	if v, given := in.Params[toolsParam]; given && v == "" && def.Name == ScanTask {
		params[toolsParam] = "" // asked for no tools, which is not the same as not saying (scan.go)
	}
	fe = append(fe, validWhen(&in.When, now, def)...)
	if in.Concurrency < 0 || in.Concurrency > 1000 {
		fe = append(fe, apierr.FieldError{Pointer: "/concurrency", Code: "OUT_OF_RANGE", Detail: "0 (no limit) to 1000."})
	}
	if in.StopFailurePct < 0 || in.StopFailurePct > 100 {
		fe = append(fe, apierr.FieldError{Pointer: "/stop_failure_pct", Code: "OUT_OF_RANGE", Detail: "0 (never) to 100."})
	}
	name := strings.TrimSpace(in.Name)
	if len([]rune(name)) > 80 {
		fe = append(fe, apierr.FieldError{Pointer: "/name", Code: "TOO_LONG", Detail: "At most 80 characters."})
	}
	if def.Name == "script" && in.ScriptID == "" {
		fe = append(fe, apierr.FieldError{Pointer: "/script_id", Code: "REQUIRED", Detail: "Choose a script."})
	}
	if def.Name != "script" && in.ScriptID != "" {
		fe = append(fe, apierr.FieldError{Pointer: "/script_id", Code: "UNKNOWN", Detail: "Only custom scripts take a script."})
	}
	sch := &model.TaskSchedule{Meta: model.Meta{ID: ids.New("tsk"), CreatedAt: now, UpdatedAt: now, Version: 1}, Name: name, Task: def.Name, Params: params,
		ScriptID: in.ScriptID, ScriptVersion: in.ScriptVersion, Target: in.Target, When: in.When, Concurrency: in.Concurrency,
		StopFailurePct: in.StopFailurePct, ScopeGroups: scopeFor(a), CreatedBy: a.UserID}
	if len(sch.Target.DeviceIDs) > 0 {
		sch.Target.DeviceIDs = slices.Compact(slices.Sorted(slices.Values(sch.Target.DeviceIDs)))
	}
	switch in.When.Kind {
	case "once":
		at := now
		if in.When.At != nil && in.When.At.After(now) {
			at = in.When.At.UTC()
		}
		sch.NextRunAt = &at
	default:
		sch.NextRunAt = nextOccurrence(in.When, now)
	}
	return def, sch, fe, nil
}

// checkState finishes the checks against the state (target, script, the
// scope of an operator); it may fill sch.ScriptVersion with the latest version.
func checkState(st *model.State, sch *model.TaskSchedule, fe []apierr.FieldError) error {
	var fe2 []apierr.FieldError
	fe2 = append(fe2, fe...)
	fe2 = append(fe2, validTarget(st, sch.Target)...)
	if sch.ScriptID != "" {
		sc, ok := st.TaskScripts[sch.ScriptID]
		if !ok || len(sc.Versions) == 0 {
			return apierr.NotFound(apierr.CodeTaskNotFound, "No script with that ID.")
		}
		if sch.ScriptVersion == 0 {
			sch.ScriptVersion = sc.Versions[len(sc.Versions)-1].Version
		} else if sch.ScriptVersion < 1 || sch.ScriptVersion > len(sc.Versions) {
			fe2 = append(fe2, apierr.FieldError{Pointer: "/script_version", Code: "NOT_FOUND", Detail: "That version does not exist."})
		}
	}
	if len(fe2) > 0 {
		return apierr.Validation(fe2)
	}
	sch.Params = scanParams(sch.Task, sch.Params, &st.Settings)
	// Operators: every device the target names must be one they can see.
	if scope := sch.ScopeGroups; scope != nil {
		devs, missing := resolve(st, sch.Target, nil, nil)
		if len(missing) > 0 {
			return apierr.Validation([]apierr.FieldError{{Pointer: "/target", Code: "NOT_FOUND", Detail: "Some devices do not exist (or you cannot see them)."}})
		}
		for _, d := range devs {
			if !slices.Contains(scope, d.GroupID) {
				return apierr.Validation([]apierr.FieldError{{Pointer: "/target", Code: "NOT_FOUND", Detail: "Some devices do not exist (or you cannot see them)."}})
			}
		}
		if sch.Target.GroupID != "" && !slices.Contains(scope, sch.Target.GroupID) {
			return apierr.Validation([]apierr.FieldError{{Pointer: "/target", Code: "NOT_FOUND", Detail: "That group does not exist."}})
		}
	}
	return nil
}

// CheckSchedule runs every check CreateSchedule makes, stores nothing, and
// returns the task: the HTTP layer asks for step-up confirmation between
// this and CreateSchedule, so a request that would be refused is refused
// before anyone is asked for a passkey.
func (s *Service) CheckSchedule(a *authz.Actor, in ScheduleInput, operatorsRun bool) (*Def, error) {
	def, sch, fe, err := s.prepare(a, in, operatorsRun)
	if err != nil {
		return nil, err
	}
	s.Store.View(func(st *model.State) { err = checkState(st, sch, fe) })
	return def, err
}

// CreateSchedule validates and stores a schedule; a "now" schedule gets its
// runs before this returns (and the online devices their `task` line).
func (s *Service) CreateSchedule(ctx context.Context, a *authz.Actor, in ScheduleInput, operatorsRun bool) (*model.TaskSchedule, error) {
	_, sch, fe, err := s.prepare(a, in, operatorsRun)
	if err != nil {
		return nil, err
	}
	now := s.now()
	sealed := ""
	if in.Secret != "" && len(fe) == 0 {
		if sealed, err = s.Secrets.Seal(in.Secret, "task/"+sch.ID); err != nil {
			return nil, apierr.Internal(err)
		}
	}
	sch.SealedSecret = sealed
	err = s.Store.Update(func(st *model.State) error {
		if err := checkState(st, sch, fe); err != nil {
			return err
		}
		st.TaskSchedules[sch.ID] = sch
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.Audit.Record(ctx, "task.create", audit.Success, "task:"+sch.ID, map[string]any{"task": sch.Task, "params": sch.Params,
		"has_secret": sealed != "", "script_id": sch.ScriptID, "script_version": sch.ScriptVersion, "target": TargetDesc(sch.Target), "when": sch.When.Kind,
		"concurrency": sch.Concurrency, "stop_failure_pct": sch.StopFailurePct})
	if !sch.NextRunAt.After(now) {
		s.Tick(ctx) // runs now, before we answer
	}
	var out *model.TaskSchedule
	s.Store.View(func(st *model.State) {
		if v, ok := st.TaskSchedules[sch.ID]; ok {
			cp := *v
			out = &cp
		}
	})
	return out, nil
}

// TargetDesc is an audit-friendly description of a target.
func TargetDesc(t model.TaskTarget) map[string]any {
	out := map[string]any{}
	if len(t.DeviceIDs) > 0 {
		out["device_ids"] = t.DeviceIDs
	}
	if t.SetID != "" {
		out["set_id"] = t.SetID
	}
	if t.GroupID != "" {
		out["group_id"] = t.GroupID
	}
	if t.All {
		out["all"] = true
	}
	if t.Tag != "" {
		out["tag"] = t.Tag
	}
	return out
}

// ScheduleVisible: admins see all; others only schedules whose target lies
// entirely inside their groups (other schedules are 404).
func ScheduleVisible(st *model.State, a *authz.Actor, sch *model.TaskSchedule) bool {
	if sch.System != "" || sch.Target.All {
		return a.IsAdmin() && authz.Can(a, authz.TasksRead, authz.Any) // fleet-wide: admins only
	}
	if a.IsAdmin() {
		return authz.Can(a, authz.TasksRead, authz.Any)
	}
	if !authz.Can(a, authz.TasksRead, authz.Any) {
		return false
	}
	if sch.Target.GroupID != "" {
		return authz.SeesGroup(a, sch.Target.GroupID)
	}
	devs, _ := resolve(st, sch.Target, sch.ScopeGroups, nil)
	if len(devs) == 0 && len(sch.ScopeGroups) > 0 {
		// An operator's schedule whose devices are gone: visible to someone
		// who shares all of its scope groups.
		for _, g := range sch.ScopeGroups {
			if !authz.SeesGroup(a, g) {
				return false
			}
		}
		return true
	}
	if len(devs) == 0 {
		return false
	}
	for _, d := range devs {
		if !authz.SeesGroup(a, d.GroupID) {
			return false
		}
	}
	return true
}

// Done reports whether a schedule is over: no more occurrences and no run
// still waiting or on a device.
func Done(st *model.State, sch *model.TaskSchedule) bool {
	if !sch.Finished {
		return false
	}
	for _, r := range st.TaskRuns {
		if r.ScheduleID == sch.ID && !model.RunFinal(r.Status) {
			return false
		}
	}
	return true
}

// RunVisible: tasks.read on the run's device group (404 otherwise).
func RunVisible(st *model.State, a *authz.Actor, r *model.TaskRun) bool {
	g := r.GroupID
	if d, ok := st.Devices[r.DeviceID]; ok {
		g = d.GroupID
	}
	return authz.Can(a, authz.TasksRead, authz.Resource{GroupID: g})
}

// scheduleGate finds a schedule the actor may run tasks for.
func scheduleGate(st *model.State, a *authz.Actor, id string, operatorsRun bool) (*model.TaskSchedule, error) {
	sch, ok := st.TaskSchedules[id]
	if !ok || !ScheduleVisible(st, a, sch) {
		return nil, apierr.NotFound(apierr.CodeTaskNotFound, "No task schedule with that ID (or you cannot see it).")
	}
	if !CanRun(a, Lookup(sch.Task), operatorsRun) {
		return nil, apierr.Forbidden("Your role cannot change this task. Ask an admin.")
	}
	if sch.System == model.SystemClientUpdate {
		return nil, apierr.Conflict(apierr.CodeTaskRunState, "This schedule belongs to an automatic client update: pause or resume it in Settings, Client updates.")
	}
	if sch.System != "" {
		return nil, apierr.Conflict(apierr.CodeTaskRunState, "This schedule is kept by Settings (collect device health daily): turn that off there instead.")
	}
	return sch, nil
}

// mutateSchedule runs f on a schedule the actor may run tasks for.
func (s *Service) mutateSchedule(a *authz.Actor, id string, operatorsRun bool, f func(st *model.State, sch *model.TaskSchedule) error) (*model.TaskSchedule, error) {
	var out *model.TaskSchedule
	err := s.Store.Update(func(st *model.State) error {
		sch, err := scheduleGate(st, a, id, operatorsRun)
		if err != nil {
			return err
		}
		if err := f(st, sch); err != nil {
			return err
		}
		sch.Touch(s.now())
		cp := *sch
		out = &cp
		return nil
	})
	return out, err
}

// Pause stops new runs being sent (runs on devices finish).
func (s *Service) Pause(ctx context.Context, a *authz.Actor, id string, operatorsRun bool) (*model.TaskSchedule, error) {
	out, err := s.mutateSchedule(a, id, operatorsRun, func(st *model.State, sch *model.TaskSchedule) error {
		if Done(st, sch) {
			return apierr.Conflict(apierr.CodeTaskRunState, "This task has finished.")
		}
		sch.Paused, sch.PausedReason = true, "paused by "+a.Email
		return nil
	})
	if err == nil {
		s.Audit.Record(ctx, "task.pause", audit.Success, "task:"+id, nil)
	}
	return out, err
}

// CheckResume makes Resume's checks without changing anything and returns
// the schedule's task (the HTTP layer asks for step-up in between).
func (s *Service) CheckResume(a *authz.Actor, id string, operatorsRun bool) (*Def, error) {
	var def *Def
	var err error
	s.Store.View(func(st *model.State) {
		var sch *model.TaskSchedule
		if sch, err = scheduleGate(st, a, id, operatorsRun); err == nil {
			if Done(st, sch) {
				err = apierr.Conflict(apierr.CodeTaskRunState, "This task has finished.")
			}
			def = Lookup(sch.Task)
		}
	})
	return def, err
}

// Resume undoes Pause (also a stop-on-failure-rate pause).
func (s *Service) Resume(ctx context.Context, a *authz.Actor, id string, operatorsRun bool) (*model.TaskSchedule, error) {
	out, err := s.mutateSchedule(a, id, operatorsRun, func(st *model.State, sch *model.TaskSchedule) error {
		if Done(st, sch) {
			return apierr.Conflict(apierr.CodeTaskRunState, "This task has finished.")
		}
		sch.Paused, sch.PausedReason = false, ""
		if sch.When.Kind != "once" && sch.NextRunAt != nil && sch.NextRunAt.Before(s.now()) {
			sch.NextRunAt = nextOccurrence(sch.When, s.now()) // skipped occurrences are not caught up
		}
		return nil
	})
	if err == nil {
		s.Audit.Record(ctx, "task.resume", audit.Success, "task:"+id, nil)
		s.kick()
	}
	return out, err
}

// Stop ends a schedule: no more occurrences, pending runs canceled.
func (s *Service) Stop(ctx context.Context, a *authz.Actor, id string, operatorsRun bool) error {
	canceled := 0
	_, err := s.mutateSchedule(a, id, operatorsRun, func(st *model.State, sch *model.TaskSchedule) error {
		now := s.now()
		sch.Finished, sch.Paused, sch.NextRunAt, sch.SealedSecret = true, false, nil, ""
		for _, r := range st.TaskRuns {
			if r.ScheduleID == id && (r.Status == model.RunPending || r.Status == model.RunSent) {
				r.Status, r.Reason, r.FinishedAt, r.SealedSecret = model.RunCanceled, "the task was stopped", &now, ""
				r.Touch(now)
				canceled++
			}
		}
		return nil
	})
	if err == nil {
		s.Audit.Record(ctx, "task.delete", audit.Success, "task:"+id, map[string]any{"cancelled_runs": canceled})
	}
	return err
}

// ---- runs ---------------------------------------------------------------------------

// runGate finds a run the actor may change.
func runGate(st *model.State, a *authz.Actor, id string, operatorsRun bool) (*model.TaskRun, error) {
	r, ok := st.TaskRuns[id]
	if !ok || !RunVisible(st, a, r) {
		return nil, apierr.NotFound(apierr.CodeTaskNotFound, "No task run with that ID (or you cannot see it).")
	}
	if !CanRun(a, Lookup(r.Task), operatorsRun) {
		return nil, apierr.Forbidden("Your role cannot change task runs. Ask an admin.")
	}
	// Runs of the server's own schedule (ADR-0010) inherit its authorization,
	// not the actor's: only admins may retry or cancel them.
	if sch, ok := st.TaskSchedules[r.ScheduleID]; ok && sch.System != "" && !a.IsAdmin() {
		return nil, apierr.Forbidden("Only admins can change runs of the daily health collection.")
	}
	return r, nil
}

func (s *Service) mutateRun(a *authz.Actor, id string, operatorsRun bool, f func(st *model.State, r *model.TaskRun) error) error {
	return s.Store.Update(func(st *model.State) error {
		r, err := runGate(st, a, id, operatorsRun)
		if err != nil {
			return err
		}
		return f(st, r)
	})
}

// Cancel cancels a run the device has not fetched yet.
func (s *Service) Cancel(ctx context.Context, a *authz.Actor, id string, operatorsRun bool) (*model.TaskRun, error) {
	var out model.TaskRun
	err := s.mutateRun(a, id, operatorsRun, func(_ *model.State, r *model.TaskRun) error {
		if r.Status != model.RunPending && r.Status != model.RunSent {
			return apierr.Conflict(apierr.CodeTaskRunState, "Only runs the device has not fetched yet can be canceled (this one is "+r.Status+").")
		}
		now := s.now()
		r.Status, r.Reason, r.FinishedAt, r.SealedSecret = model.RunCanceled, "canceled by "+a.Email, &now, ""
		r.Touch(now)
		out = *r
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.Audit.Record(ctx, "task.cancel", audit.Success, "task_run:"+id, map[string]any{"device_id": out.DeviceID, "task": out.Task})
	return &out, nil
}

// Retryable reports whether a finished run may be retried.
func Retryable(status string) bool {
	switch status {
	case model.RunFailed, model.RunTimedOut, model.RunInterrupted, model.RunExpired, model.RunMissed, model.RunCanceled, model.RunRefused, model.RunSkipped:
		return true
	}
	return false
}

// retryCheck is what makes a run retryable: its task and device.
func retryCheck(st *model.State, r *model.TaskRun) (*Def, *model.Device, error) {
	if !Retryable(r.Status) {
		return nil, nil, apierr.Conflict(apierr.CodeTaskRunState, "Only finished runs that did not succeed can be retried (this one is "+r.Status+").")
	}
	def := Lookup(r.Task)
	if def == nil {
		return nil, nil, apierr.Conflict(apierr.CodeTaskRunState, "This task is no longer in the catalog.")
	}
	if def.HasSecret() {
		return nil, nil, apierr.Conflict(apierr.CodeTaskRunState, "Its password was delivered once and is gone: run the task again with a new password.")
	}
	d := st.Devices[r.DeviceID]
	if d == nil {
		return nil, nil, apierr.Conflict(apierr.CodeTaskRunState, "The device was deleted.")
	}
	return def, d, nil
}

// CheckRetry makes Retry's checks without changing anything and returns the
// run's task (the HTTP layer asks for step-up in between).
func (s *Service) CheckRetry(a *authz.Actor, id string, operatorsRun bool) (*Def, error) {
	var def *Def
	var err error
	s.Store.View(func(st *model.State) {
		var r *model.TaskRun
		if r, err = runGate(st, a, id, operatorsRun); err == nil {
			def, _, err = retryCheck(st, r)
		}
	})
	return def, err
}

// Retry makes a new run of the same task on the same device.
func (s *Service) Retry(ctx context.Context, a *authz.Actor, id string, operatorsRun bool) (*model.TaskRun, error) {
	var out model.TaskRun
	err := s.mutateRun(a, id, operatorsRun, func(st *model.State, r *model.TaskRun) error {
		def, d, err := retryCheck(st, r)
		if err != nil {
			return err
		}
		now := s.now()
		win := defaultOnceWin
		if sch, ok := st.TaskSchedules[r.ScheduleID]; ok && sch.When.Kind == "once" {
			win = sch.When.WindowMinutes
		}
		nr := &model.TaskRun{Meta: model.Meta{ID: ids.New("run"), CreatedAt: now, UpdatedAt: now, Version: 1}, ScheduleID: r.ScheduleID,
			DeviceID: d.ID, GroupID: d.GroupID, Task: r.Task, Params: scanParams(r.Task, r.Params, &st.Settings), ScriptID: r.ScriptID, ScriptVersion: r.ScriptVersion,
			Status: model.RunPending, Occurrence: now, Deadline: now.Add(time.Duration(win) * time.Minute), RetryOf: r.ID}
		if ok, why := Eligible(d, def, &st.Settings); !ok {
			nr.Status, nr.Reason, nr.FinishedAt = model.RunNotEligible, why, &now
		}
		st.TaskRuns[nr.ID] = nr
		out = *nr
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.Audit.Record(ctx, "task.retry", audit.Success, "task_run:"+out.ID, map[string]any{"retry_of": id, "device_id": out.DeviceID, "task": out.Task})
	s.kick()
	return &out, nil
}

// Output returns a run's stored output.
func (s *Service) Output(runID string) string {
	if s.Blobs == nil {
		return ""
	}
	b, err := s.Blobs.Get(blobNS, runID)
	if err != nil {
		logx.L().Warn("Task output unreadable", logx.Event("task.output"), logx.Err(err), slog.String("app.task.run_id", runID))
	}
	return string(b)
}

// ---- the scheduler ---------------------------------------------------------------------

// Tick materializes due occurrences, ends runs whose window passed, applies
// stop-on-failure-rate, and sends `task` lines to online devices (within each
// schedule's concurrency cap). Job task-scheduler, every 30 s; also after a
// device connects, a result arrives, or a "now" schedule is created.
func (s *Service) Tick(ctx context.Context) error {
	s.tickMu.Lock()
	defer s.tickMu.Unlock()
	now := s.now()
	var created []string
	var sealErr error
	var evs []auditLater // recorded only once the change is stored (a failed write would repeat them every tick)
	// The idle check (most ticks): a read-only pass under the read lock. With
	// nothing to do, no copy of the state is made and no write lock taken; the
	// Update below would have returned ErrNoChange anyway.
	busy := false
	s.Store.View(func(st *model.State) { busy = tickHasWork(st, now) })
	if !busy {
		s.dispatch(ctx, now)
		return nil
	}
	err := s.Store.Update(func(st *model.State) error {
		evs = nil
		changed := s.revalidateLocked(st, now, &evs)
		for _, sch := range st.TaskSchedules {
			if !occurrenceDue(sch, now) {
				continue
			}
			scope, _, _ := creatorScope(st, sch) // revalidateLocked paused it if not allowed
			changed = true
			occ := *sch.NextRunAt
			deadline := occ.Add(time.Duration(sch.When.WindowMinutes) * time.Minute)
			if sch.When.Kind == "once" {
				sch.NextRunAt, sch.Finished = nil, true
			} else {
				sch.NextRunAt = nextOccurrence(sch.When, now)
			}
			t := occ
			sch.LastRunAt = &t
			sch.Touch(now)
			if deadline.Before(now) {
				if sch.Finished {
					sch.SealedSecret = "" // a one-time task that will never run keeps no password
				}
				continue // the whole window passed (server down, or paused): nothing to run
			}
			def := Lookup(sch.Task)
			devs, missing := resolve(st, sch.Target, scope, nil)
			secret := ""
			if sch.SealedSecret != "" {
				var err error
				if secret, err = s.Secrets.Open(sch.SealedSecret, "task/"+sch.ID); err != nil {
					sealErr = err
				}
				sch.SealedSecret = "" // one occurrence only
			}
			mk := func(devID, groupID string) *model.TaskRun {
				r := &model.TaskRun{Meta: model.Meta{ID: ids.New("run"), CreatedAt: now, UpdatedAt: now, Version: 1}, ScheduleID: sch.ID,
					DeviceID: devID, GroupID: groupID, Task: sch.Task, Params: scanParams(sch.Task, sch.Params, &st.Settings), ScriptID: sch.ScriptID, ScriptVersion: sch.ScriptVersion,
					Status: model.RunPending, Occurrence: occ, Deadline: deadline}
				st.TaskRuns[r.ID] = r
				return r
			}
			for _, d := range devs {
				if sch.Target.All {
					if ok, _ := Eligible(d, def, &st.Settings); !ok {
						continue // fleet-wide: no run for devices that cannot take it (the Health view says why)
					}
				}
				r := mk(d.ID, d.GroupID)
				if ok, why := Eligible(d, def, &st.Settings); !ok {
					r.Status, r.Reason, r.FinishedAt = model.RunNotEligible, why, &now
					continue
				}
				if def.HasSecret() {
					if secret == "" {
						r.Status, r.Reason, r.FinishedAt = model.RunCanceled, "the password could not be read", &now
						continue
					}
					sealed, err := s.Secrets.Seal(secret, runAAD(r.ID))
					if err != nil {
						sealErr = err
						r.Status, r.Reason, r.FinishedAt = model.RunCanceled, "the password could not be sealed", &now
						continue
					}
					r.SealedSecret = sealed
				}
				created = append(created, r.ID)
			}
			for _, id := range missing {
				r := mk(id, "")
				r.Status, r.Reason, r.FinishedAt = model.RunNotEligible, "the device was deleted", &now
			}
		}
		// Windows that passed.
		for _, r := range st.TaskRuns {
			if windowPassed(r, now) {
				r.Status, r.FinishedAt, r.SealedSecret = model.RunMissed, &now, ""
				r.Reason = "the device did not take it within the window"
				r.Touch(now)
				changed = true
			}
		}
		if s.stopOnFailureLocked(st, now, &evs) {
			changed = true
		}
		if !changed {
			return store.ErrNoChange // nothing to write: the state file is not rewritten every 30 s
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, e := range evs { // the system's doing, not whoever's request ran this tick
		s.Audit.Record(context.Background(), e.event, audit.Success, e.resource, e.attrs)
	}
	if sealErr != nil {
		logx.L().ErrorContext(ctx, "Task password could not be unsealed or sealed", logx.Event("task.secret"), logx.Err(sealErr))
	}
	if len(created) > 0 {
		metrics.Default.Add("remotehound_task_runs_created_total", "Device task runs created (ADR-0007).", float64(len(created)))
	}
	s.dispatch(ctx, now)
	return nil
}

// auditLater is a success audit event decided inside a store transaction and
// recorded after it was stored.
type auditLater struct {
	event, resource string
	attrs           map[string]any
}

// occurrenceDue: the schedule has an occurrence to take now.
func occurrenceDue(sch *model.TaskSchedule, now time.Time) bool {
	return !sch.Finished && !sch.Paused && sch.NextRunAt != nil && !sch.NextRunAt.After(now)
}

// windowPassed: a waiting run whose window ended (Tick marks it missed).
func windowPassed(r *model.TaskRun, now time.Time) bool {
	return (r.Status == model.RunPending || r.Status == model.RunSent) && now.After(r.Deadline)
}

// tickHasWork reports, without changing st, whether Tick's transaction would
// change anything: a revalidation (revalidatePlan), a due occurrence, a
// window that passed, or a stop on failure rate (stopOnFailurePlan). It uses
// the same predicates as the transaction, so the two cannot disagree; when it
// is false the transaction would end in ErrNoChange.
func tickHasWork(st *model.State, now time.Time) bool {
	if p := revalidatePlan(st, now); len(p.pause) > 0 || len(p.end) > 0 {
		return true
	}
	for _, sch := range st.TaskSchedules {
		if occurrenceDue(sch, now) {
			return true
		}
	}
	for _, r := range st.TaskRuns {
		if windowPassed(r, now) {
			return true
		}
	}
	return len(stopOnFailurePlan(st)) > 0
}

// stopOnFailureLocked pauses a schedule whose latest occurrence fails more
// than its threshold, judged once two runs finished (or the only one did).
func (s *Service) stopOnFailureLocked(st *model.State, now time.Time, evs *[]auditLater) (changed bool) {
	for _, p := range stopOnFailurePlan(st) {
		sch := st.TaskSchedules[p.id]
		sch.Paused = true
		sch.PausedReason = fmt.Sprintf("stopped automatically: %d of %d finished runs failed (over %d%%)", p.failed, p.finished, sch.StopFailurePct)
		sch.Touch(now)
		*evs = append(*evs, auditLater{"task.pause", "task:" + p.id, map[string]any{"reason": "failure_rate", "failed": p.failed, "finished": p.finished}})
		changed = true
	}
	return changed
}

// failureStop is a schedule stopOnFailureLocked pauses.
type failureStop struct {
	id               string
	failed, finished int
}

// stopOnFailurePlan decides, without changing st, which schedules
// stopOnFailureLocked pauses.
func stopOnFailurePlan(st *model.State) []failureStop {
	type agg struct{ total, finished, failed int }
	latest := map[string]time.Time{}
	for _, r := range st.TaskRuns {
		if r.Occurrence.After(latest[r.ScheduleID]) {
			latest[r.ScheduleID] = r.Occurrence
		}
	}
	counts := map[string]*agg{}
	for _, r := range st.TaskRuns {
		if !r.Occurrence.Equal(latest[r.ScheduleID]) || r.RetryOf != "" {
			continue
		}
		switch r.Status {
		case model.RunNotEligible, model.RunCanceled, model.RunMissed:
			continue // never ran: not part of the rate
		}
		a := counts[r.ScheduleID]
		if a == nil {
			a = &agg{}
			counts[r.ScheduleID] = a
		}
		a.total++
		switch r.Status {
		case model.RunFailed, model.RunTimedOut, model.RunInterrupted, model.RunRefused:
			a.finished++
			a.failed++
		case model.RunDone, model.RunSkipped:
			a.finished++
		}
	}
	var stops []failureStop
	for id, a := range counts {
		sch, ok := st.TaskSchedules[id]
		if !ok || sch.StopFailurePct == 0 || sch.Paused || a.finished == 0 {
			continue
		}
		if a.finished >= min(2, a.total) && a.failed*100 > sch.StopFailurePct*a.finished {
			stops = append(stops, failureStop{id, a.failed, a.finished})
		}
	}
	return stops
}

// runAAD is the seal label of a run's password (AAD), apart from every other
// subsystem's labels.
func runAAD(runID string) string { return "task-run/" + runID }

// lostAfter: a fetched run with no result this long after its time limit is
// reported interrupted (the device was wiped, deleted, or never reported).
const lostAfter = 6 * time.Hour

// creatorScope re-checks, at every occurrence, dispatch and fetch, that the
// user who made the schedule may still run it, and returns the groups it may
// reach now (nil = all, an admin's). An operator's schedule reaches only the
// groups they are still in, and only while Settings let operators run tasks.
func creatorScope(st *model.State, sch *model.TaskSchedule) ([]string, bool, string) {
	if sch.System != "" {
		// The server's own schedule (ADR-0010): allowed only for the read-only
		// inventory and only while its Setting is on, whoever turned it on.
		if sch.System == model.SystemHealth && sch.Task == InventoryTask && st.Settings.HealthCollect {
			return nil, true, ""
		}
		if sch.System == model.SystemPosture && sch.Task == PostureTask && st.Settings.PostureCollect {
			return nil, true, ""
		}
		if sch.System == model.SystemClientUpdate && sch.Task == clientUpdateTask && st.Settings.ClientUpdatesAuto && st.Settings.ClientUpdatesOffer {
			return nil, true, ""
		}
		if sch.System == model.SystemPosture {
			return nil, false, "device posture checks are off (Settings)"
		}
		if sch.System == model.SystemClientUpdate {
			return nil, false, "automatic client updates are off (Settings, Client updates)"
		}
		return nil, false, "device health collection is off (Settings)"
	}
	u, found := st.Users[sch.CreatedBy]
	switch {
	case !found:
		return nil, false, "the user who created it was deleted"
	case u.Disabled:
		return nil, false, "the user who created it is disabled"
	}
	a := &authz.Actor{UserID: u.ID, Email: u.Email, Role: u.Role, GroupIDs: u.GroupIDs}
	admin := authz.Can(a, authz.TasksRun, authz.Any)
	if sch.ScopeGroups == nil {
		if !admin {
			return nil, false, "the admin who created it is no longer an admin"
		}
		return nil, true, ""
	}
	if !CanRun(a, Lookup(sch.Task), st.Settings.TasksOperatorsRun) {
		if !st.Settings.TasksOperatorsRun {
			return nil, false, "operators may no longer run tasks (Settings)"
		}
		return nil, false, "the user who created it may no longer run this task"
	}
	if admin {
		return sch.ScopeGroups, true, ""
	}
	var scope []string
	for _, g := range sch.ScopeGroups {
		if slices.Contains(u.GroupIDs, g) {
			scope = append(scope, g)
		}
	}
	if len(scope) == 0 {
		return nil, false, "the user who created it is no longer in any of its groups"
	}
	return scope, true, ""
}

// systemTask is the one task a server schedule may run.
func systemTask(system string) string {
	switch system {
	case model.SystemHealth:
		return InventoryTask
	case model.SystemPosture:
		return PostureTask
	case model.SystemClientUpdate:
		return clientUpdateTask
	}
	return ""
}

// RolloutAllows reports whether the run of an automatic client update
// (ADR-0023) may go to its device now: its rollout runs, the device is at task
// level catalog (so what it gets is signed: at custom it would get this
// server's own client, which no rollout sends), and the version the device is
// offered now is the rollout's.
func RolloutAllows(st *model.State, sch *model.TaskSchedule, deviceID string) (bool, string) {
	ro := st.Rollout(sch.Rollout)
	d := st.Devices[deviceID]
	switch {
	case ro == nil:
		return false, "its automatic client update rollout was removed"
	case ro.Phase == model.RolloutEnded:
		return false, "its automatic client update rollout ended: " + ro.EndReason
	case ro.Paused:
		return false, "its automatic client update rollout is paused"
	case d == nil:
		return false, "the device was deleted"
	case d.TaskEffective() != model.TaskLevelCatalog:
		return false, "automatic client updates go only to devices at task level catalog (signed versions only)"
	}
	if v, _, why := clientupdate.Offer(&st.Settings, d); v == nil {
		return false, why
	} else if v.ManifestSHA256 != ro.ManifestSHA256 {
		return false, fmt.Sprintf("the device is now offered client v%d, not v%d", v.Version, ro.Version)
	}
	return true, ""
}

// RolloutSchedule is the server's own schedule for one wave of a rollout
// (ADR-0023): client.update once, now, on these devices, within window. The
// caller stores it; Tick then makes the runs, and every check of a run made
// by hand applies to them too (Eligible, the signed offer, RolloutAllows).
func RolloutSchedule(now time.Time, ro *model.ClientRollout, name string, deviceIDs []string, window time.Duration) *model.TaskSchedule {
	at := now
	return &model.TaskSchedule{Meta: model.Meta{ID: ids.New("tsk"), CreatedAt: now, UpdatedAt: now, Version: 1},
		Name: name, Task: clientUpdateTask, Params: map[string]string{}, Target: model.TaskTarget{DeviceIDs: slices.Sorted(slices.Values(deviceIDs))},
		When: model.TaskWhen{Kind: "once", At: &at, WindowMinutes: int(window / time.Minute)}, NextRunAt: &at,
		CreatedBy: "system", System: model.SystemClientUpdate, Rollout: ro.ID}
}

// runAllowed: the run's schedule may still reach the run's device now.
func runAllowed(st *model.State, r *model.TaskRun) (bool, string) {
	sch, ok := st.TaskSchedules[r.ScheduleID]
	if !ok {
		return false, "its task was deleted"
	}
	if sch.System != "" && (r.Task != systemTask(sch.System) || len(r.Params) != 0 || r.ScriptID != "") {
		return false, "a server schedule runs only its own read-only task"
	}
	scope, ok, why := creatorScope(st, sch)
	if !ok {
		return false, why
	}
	if sch.System == model.SystemClientUpdate {
		return RolloutAllows(st, sch, r.DeviceID)
	}
	if scope == nil {
		return true, ""
	}
	if d, ok := st.Devices[r.DeviceID]; !ok || !slices.Contains(scope, d.GroupID) {
		return false, "the device is no longer in a group of the user who created the task"
	}
	return true, ""
}

// revalidateLocked pauses schedules whose creator may no longer run them,
// ends waiting runs whose device left the creator's groups or was deleted,
// and gives up on fetched runs that never reported. Audited.
func (s *Service) revalidateLocked(st *model.State, now time.Time, evs *[]auditLater) (changed bool) {
	p := revalidatePlan(st, now)
	for _, ps := range p.pause {
		sch := st.TaskSchedules[ps.id]
		sch.Paused, sch.PausedReason = true, "paused automatically: "+ps.why
		sch.Touch(now)
		*evs = append(*evs, auditLater{"task.schedule_paused", "task:" + ps.id, map[string]any{"reason": ps.why}})
		changed = true
	}
	for _, e := range p.end {
		r := st.TaskRuns[e.id]
		r.Status, r.Reason, r.FinishedAt, r.SealedSecret = e.status, e.why, &now, ""
		r.Touch(now)
		*evs = append(*evs, auditLater{"task.run_ended", "task_run:" + r.ID, map[string]any{"device_id": r.DeviceID, "status": e.status, "reason": e.why}})
		changed = true
	}
	return changed
}

// schedulePause and runEnd are what revalidateLocked changes.
type schedulePause struct{ id, why string }
type runEnd struct{ id, status, why string }

type revalidation struct {
	pause []schedulePause
	end   []runEnd
}

// revalidatePlan decides, without changing st, what revalidateLocked
// changes. A schedule it pauses counts as paused for the runs after it, as
// when the pauses are applied first.
func revalidatePlan(st *model.State, now time.Time) revalidation {
	var p revalidation
	pausing := map[string]bool{}
	for _, sch := range st.TaskSchedules {
		if sch.Paused || Done(st, sch) {
			continue
		}
		if _, ok, why := creatorScope(st, sch); !ok {
			p.pause = append(p.pause, schedulePause{sch.ID, why})
			pausing[sch.ID] = true
		}
	}
	for _, r := range st.TaskRuns {
		switch r.Status {
		case model.RunPending, model.RunSent:
			if _, ok := st.Devices[r.DeviceID]; !ok {
				p.end = append(p.end, runEnd{r.ID, model.RunCanceled, "the device was deleted"})
				continue
			}
			sch := st.TaskSchedules[r.ScheduleID]
			if sch != nil && (sch.Paused || pausing[sch.ID]) {
				continue // a paused schedule sends nothing; resume re-checks
			}
			if ok, why := runAllowed(st, r); !ok {
				p.end = append(p.end, runEnd{r.ID, model.RunNotEligible, why})
			}
		case model.RunRunning:
			timeout := RunTimeout(r.Task, r.Params)
			if r.FetchedAt != nil && now.After(r.FetchedAt.Add(time.Duration(timeout)*time.Second+lostAfter)) {
				p.end = append(p.end, runEnd{r.ID, model.RunInterrupted, "no result from the device within the task's time limit plus 6 hours"})
			}
		}
	}
	return p
}

// dispatch sends `task` lines: pending runs of unpaused schedules (within
// concurrency), and sent runs not fetched for resendAfter. The state is
// marked only for lines that went out.
func (s *Service) dispatch(ctx context.Context, now time.Time) {
	if s.Tunnel == nil {
		return
	}
	type cand struct{ run, dev string }
	var send []cand
	s.Store.View(func(st *model.State) {
		active := map[string]int{}
		var pend []*model.TaskRun
		for _, r := range st.TaskRuns {
			switch r.Status {
			case model.RunSent, model.RunRunning:
				active[r.ScheduleID]++
				if r.Status == model.RunSent && r.SentAt != nil && now.Sub(*r.SentAt) >= resendAfter {
					if ok, _ := runAllowed(st, r); ok {
						send = append(send, cand{r.ID, r.DeviceID})
					}
				}
			case model.RunPending:
				pend = append(pend, r)
			}
		}
		sort.Slice(pend, func(i, j int) bool {
			if !pend[i].CreatedAt.Equal(pend[j].CreatedAt) {
				return pend[i].CreatedAt.Before(pend[j].CreatedAt)
			}
			return pend[i].ID < pend[j].ID
		})
		for _, r := range pend {
			sch := st.TaskSchedules[r.ScheduleID]
			if sch != nil && sch.Paused {
				continue
			}
			if sch != nil && sch.Concurrency > 0 && active[r.ScheduleID] >= sch.Concurrency {
				continue
			}
			d := st.Devices[r.DeviceID]
			if ok, _ := Eligible(d, Lookup(r.Task), &st.Settings); !ok || !s.Tunnel.Online(r.DeviceID) {
				continue
			}
			if ok, _ := runAllowed(st, r); !ok {
				continue // the next tick ends it (revalidateLocked)
			}
			active[r.ScheduleID]++
			send = append(send, cand{r.ID, r.DeviceID})
		}
	})
	var sent []string
	for _, c := range send {
		if s.Tunnel.NotifyTask(c.dev, c.run) {
			sent = append(sent, c.run)
		}
	}
	if len(sent) == 0 {
		return
	}
	_ = s.Store.Update(func(st *model.State) error {
		for _, id := range sent {
			if r, ok := st.TaskRuns[id]; ok && (r.Status == model.RunPending || r.Status == model.RunSent) {
				t := now
				r.Status, r.SentAt = model.RunSent, &t
				r.Touch(now)
			}
		}
		return nil
	})
	logx.L().InfoContext(ctx, "Task runs sent to devices", logx.Event("task.dispatch"), slog.Int("app.task.runs", len(sent)))
}

// Purge deletes finished runs (and their output) older than the retention
// setting, and finished schedules with no runs left. Job task-retention.
func (s *Service) Purge(ctx context.Context) error {
	now := s.now()
	var gone []string
	schedules := 0
	err := s.Store.Update(func(st *model.State) error {
		gone, schedules = nil, 0
		days := st.Settings.TaskOutputRetentionDays
		if days <= 0 {
			days = 90
		}
		cut := now.AddDate(0, 0, -days)
		used := map[string]bool{}
		for id, r := range st.TaskRuns {
			if model.RunFinal(r.Status) && r.FinishedAt != nil && r.FinishedAt.Before(cut) {
				delete(st.TaskRuns, id)
				gone = append(gone, id)
				continue
			}
			used[r.ScheduleID] = true
		}
		for id, sch := range st.TaskSchedules {
			if sch.Finished && !used[id] && sch.UpdatedAt.Before(cut) {
				delete(st.TaskSchedules, id)
				schedules++
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Output files: those of the runs just deleted, and any left by an earlier
	// purge that failed half-way (no run of that ID exists any more). One that
	// cannot be deleted does not stop the rest; it is tried again next run.
	var firstErr error
	failed, orphans := 0, 0
	if s.Blobs != nil {
		del := map[string]bool{}
		for _, id := range gone {
			del[id] = true
		}
		if names, err := s.Blobs.List(blobNS); err == nil {
			s.Store.View(func(st *model.State) {
				for _, id := range names {
					if _, ok := st.TaskRuns[id]; !ok && !del[id] {
						del[id] = true
						orphans++
					}
				}
			})
		}
		for id := range del {
			if err := s.Blobs.Delete(blobNS, id); err != nil {
				failed++
				if firstErr == nil {
					firstErr = err
				}
			}
		}
	}
	if len(gone) > 0 || schedules > 0 || orphans > 0 || failed > 0 {
		outcome := audit.Success
		if failed > 0 {
			outcome = audit.Failure
		}
		s.Audit.Record(ctx, "task.retention", outcome, "tasks", map[string]any{"runs_deleted": len(gone), "schedules_deleted": schedules,
			"orphan_outputs_deleted": orphans, "outputs_failed": failed})
	}
	return firstErr
}

// ---- the broker (tunnel.Tasks) ------------------------------------------------------------

// payload is what `task-fetch v1` answers (CLIENT_PROTOCOL §12.4).
type payload struct {
	RunID          string            `json:"run_id"`
	Task           string            `json:"task"`
	Params         map[string]string `json:"params"`
	DeadlineUnix   int64             `json:"deadline_unix"`
	Deadline       string            `json:"deadline"`
	TimeoutSeconds int               `json:"timeout_seconds"`
	SecretB64      string            `json:"secret_b64"`
	ScriptB64      string            `json:"script_b64"`
	ScriptSHA256   string            `json:"script_sha256"`
	// Only for client.signed (protocol §12.12).
	ManifestB64     string `json:"manifest_b64,omitempty"`
	SignatureRSAB64 string `json:"signature_rsa_b64,omitempty"`
	SignatureSSHB64 string `json:"signature_ssh_b64,omitempty"`
}

// clientUpdateTask is the one task the console has for updating the client. At
// level custom the device gets this server's own client; at catalog it gets a
// signed version, as signedUpdateTask (ADR-0013).
const (
	clientUpdateTask = "client.update"
	signedUpdateTask = "client.signed"
)

// Fetch implements tunnel.Tasks: only this device's run that is waiting
// (pending or sent, deadline not passed, device still eligible).
func (s *Service) Fetch(deviceID, runID string) ([]byte, error) {
	now := s.now()
	var p payload
	var task string
	var internal error
	// A cheap read first: a device (or a stolen key) asking for runs it may
	// not have costs no transaction, and its refusals are audited at most
	// once a minute. What an update sends is prepared before the transaction
	// (the store's lock is not re-entrant, and a signed file is read from disk).
	var update []byte
	var signed *clientsign.File
	var offered *model.SignedClient
	var set model.Settings
	isUpdate, candidate := false, false
	s.Store.View(func(st *model.State) {
		r, ok := st.TaskRuns[runID]
		candidate = ok && r.DeviceID == deviceID && (r.Status == model.RunPending || r.Status == model.RunSent) && !now.After(r.Deadline)
		isUpdate = candidate && r.Task == clientUpdateTask
		if d := st.Devices[deviceID]; isUpdate && d != nil && d.TaskEffective() == model.TaskLevelCatalog {
			set = st.Settings
			offered, _, _ = clientupdate.Offer(&set, d)
		}
	})
	if !candidate {
		s.deniedFetch(deviceID, runID)
		return nil, tunnel.ErrTaskNotFound
	}
	scopeDenied := false
	if offered != nil {
		var err error
		if signed, err = clientupdate.Load(&set, s.Blobs, offered); err != nil {
			s.endUnsendable(deviceID, runID, offered, err)
			s.deniedFetch(deviceID, runID)
			return nil, tunnel.ErrTaskNotFound
		}
	} else if isUpdate && s.UpdateScript != nil {
		var err error
		if update, err = s.UpdateScript(); err != nil {
			internal = err
		}
	}
	err := s.Store.Update(func(st *model.State) error {
		r, ok := st.TaskRuns[runID]
		if !ok || r.DeviceID != deviceID || (r.Status != model.RunPending && r.Status != model.RunSent) || now.After(r.Deadline) {
			return tunnel.ErrTaskNotFound
		}
		def := Lookup(r.Task)
		if def == nil {
			return tunnel.ErrTaskNotFound
		}
		if ok, _ := Eligible(st.Devices[deviceID], def, &st.Settings); !ok {
			return tunnel.ErrTaskNotFound
		}
		if sch, ok := st.TaskSchedules[r.ScheduleID]; ok && sch.Paused {
			return tunnel.ErrTaskNotFound
		}
		if ok, why := runAllowed(st, r); !ok {
			r.Status, r.Reason, r.FinishedAt, r.SealedSecret = model.RunNotEligible, why, &now, ""
			r.Touch(now)
			scopeDenied = true
			return nil // commit the refusal; the device gets not-found
		}
		p = payload{RunID: r.ID, Task: r.Task, Params: r.Params, DeadlineUnix: r.Deadline.Unix(), Deadline: r.Deadline.Format(time.RFC3339),
			TimeoutSeconds: RunTimeout(r.Task, r.Params)}
		if r.Task == ScanTask {
			p.Params = scanPayload(r.Params, st.Devices[deviceID].OS, &st.Settings)
		}
		if p.Params == nil {
			p.Params = map[string]string{}
		}
		switch {
		case def.HasSecret():
			if r.SealedSecret == "" {
				return tunnel.ErrTaskNotFound
			}
			secret, err := s.Secrets.Open(r.SealedSecret, runAAD(r.ID))
			if err != nil {
				internal = err
				return err
			}
			p.SecretB64 = base64.StdEncoding.EncodeToString([]byte(secret))
		case r.Task == "script":
			sc, ok := st.TaskScripts[r.ScriptID]
			if !ok || r.ScriptVersion < 1 || r.ScriptVersion > len(sc.Versions) {
				return tunnel.ErrTaskNotFound
			}
			v := sc.Versions[r.ScriptVersion-1]
			p.ScriptB64, p.ScriptSHA256 = base64.StdEncoding.EncodeToString([]byte(v.Body)), v.SHA256
		case r.Task == clientUpdateTask && st.Devices[deviceID].TaskEffective() == model.TaskLevelCatalog:
			v, _, _ := clientupdate.Offer(&st.Settings, st.Devices[deviceID])
			if signed == nil || v == nil || v.ManifestSHA256 != offered.ManifestSHA256 { // changed since it was read
				return tunnel.ErrTaskNotFound
			}
			p.Task = signedUpdateTask
			if offered.OS == "windows" { // its own manifest and script (ADR-0024); .NET checks the RSA signature only
				if signed.Windows == nil {
					return tunnel.ErrTaskNotFound
				}
				p.ManifestB64 = base64.StdEncoding.EncodeToString([]byte(signed.Windows.Manifest))
				p.SignatureRSAB64 = base64.StdEncoding.EncodeToString(signed.Windows.SignatureRSA)
				p.ScriptB64 = base64.StdEncoding.EncodeToString(signed.Windows.Script)
				break
			}
			p.ManifestB64 = base64.StdEncoding.EncodeToString([]byte(signed.Manifest))
			p.SignatureRSAB64 = base64.StdEncoding.EncodeToString(signed.SignatureRSA)
			p.SignatureSSHB64 = base64.StdEncoding.EncodeToString([]byte(signed.SignatureSSH))
			p.ScriptB64 = base64.StdEncoding.EncodeToString(signed.Script)
		case r.Task == clientUpdateTask:
			if len(update) == 0 {
				return tunnel.ErrTaskNotFound
			}
			sum := sha256.Sum256(update)
			p.ScriptB64, p.ScriptSHA256 = base64.StdEncoding.EncodeToString(update), hex.EncodeToString(sum[:])
		}
		t := now
		task = r.Task
		r.Status, r.FetchedAt, r.SealedSecret = model.RunRunning, &t, "" // the password is delivered once
		r.Touch(now)
		return nil
	})
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID})
	if scopeDenied {
		s.Audit.Record(ctx, "task.run_ended", audit.Success, "task_run:"+runID, map[string]any{"device_id": deviceID, "status": model.RunNotEligible, "reason": "out of the creator's scope at fetch"})
		return nil, tunnel.ErrTaskNotFound
	}
	if err != nil {
		if internal != nil {
			logx.L().ErrorContext(ctx, "Task payload could not be built", logx.Event("task.fetch"), logx.Err(internal))
		}
		s.deniedFetch(deviceID, runID)
		return nil, tunnel.ErrTaskNotFound
	}
	meta := map[string]any{"device_id": deviceID, "task": task}
	if p.Task == signedUpdateTask {
		meta["client_version"], meta["manifest"], meta["key_id"] = offered.Version, clientupdate.AuditHash(offered), offered.KeyID
	}
	if p.Task == ScanTask { // what may be installed on the device
		meta["level"], meta["tools"] = p.Params["level"], p.Params[toolsParam]
	}
	s.Audit.Record(ctx, "task.run_fetch", audit.Success, "task_run:"+runID, meta)
	return json.Marshal(p)
}

// endUnsendable ends the run of a signed update whose file is missing or
// damaged: asking again would not help, and the reason belongs on the screen.
func (s *Service) endUnsendable(deviceID, runID string, v *model.SignedClient, cause error) {
	ctx, now, ended := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID}), s.now(), false
	reason := fmt.Sprintf("the file of signed client v%d is missing or damaged on the server: remove that version in Settings, Client updates, and upload it again", v.Version)
	err := s.Store.Update(func(st *model.State) error {
		r, ok := st.TaskRuns[runID]
		if !ok || r.DeviceID != deviceID || (r.Status != model.RunPending && r.Status != model.RunSent) {
			return nil
		}
		if o, _, _ := clientupdate.Offer(&st.Settings, st.Devices[deviceID]); o == nil || o.ManifestSHA256 != v.ManifestSHA256 {
			return nil // the version was removed meanwhile: the next fetch decides
		}
		r.Status, r.Reason, r.FinishedAt = model.RunFailed, reason, &now
		r.Touch(now)
		ended = true
		return nil
	})
	if err != nil {
		cause = errors.Join(cause, err)
	}
	logx.L().ErrorContext(ctx, "Signed client version could not be read", logx.Event("task.fetch"), logx.Err(cause))
	if ended {
		s.Audit.Record(ctx, "task.run_ended", audit.Failure, "task_run:"+runID, map[string]any{"device_id": deviceID, "status": model.RunFailed, "reason": reason})
	}
}

// deniedFetch audits a refused fetch at most once per device per minute.
func (s *Service) deniedFetch(deviceID, runID string) {
	now := s.now()
	s.denyMu.Lock()
	if s.denied == nil || len(s.denied) > 4096 {
		s.denied = map[string]time.Time{}
	}
	last, seen := s.denied[deviceID]
	if seen && now.Sub(last) < time.Minute {
		s.denyMu.Unlock()
		return
	}
	s.denied[deviceID] = now
	s.denyMu.Unlock()
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID})
	s.Audit.Record(ctx, "task.run_fetch", audit.Denied, "task_run:"+safeRunID(runID), map[string]any{"device_id": deviceID})
}

var runIDRe = regexp.MustCompile(`^run_[a-z0-9]{6,40}$`)

func safeRunID(id string) string {
	if runIDRe.MatchString(id) {
		return id
	}
	return "invalid"
}

// boundOutput keeps at most the last max bytes of raw (bounding the redaction
// work; only the end is stored anyway). It also drops the line the cut went
// through: half a "token=…" line would no longer look like a secret.
func boundOutput(raw []byte, max int) ([]byte, bool) {
	if len(raw) <= max {
		return raw, false
	}
	raw = raw[len(raw)-max:]
	if i := bytes.IndexByte(raw, '\n'); i >= 0 {
		return raw[i+1:], true
	}
	return nil, true
}

// Result implements tunnel.Tasks: stores the result once (a repeat for a
// final run is acknowledged and ignored).
func (s *Service) Result(deviceID, runID string, res tunnel.TaskResult) error {
	now := s.now()
	// A security scan's report is never stored as output (scan.go). The run's
	// task comes from the server's own record, whatever status was sent;
	// OnScan below still gets the original bytes.
	isScan := false
	s.Store.View(func(st *model.State) {
		r, ok := st.TaskRuns[runID]
		isScan = ok && r.DeviceID == deviceID && r.Task == ScanTask
	})
	keep := res.Output
	if isScan {
		keep = storedScanOutput(keep)
	}
	// RedactText, not Redact: Redact is for log fields (first 8 KiB, one line),
	// which dropped the result lines a task prints last.
	raw, cut := boundOutput(keep, 2*maxOutput)
	res.Truncated = res.Truncated || cut
	out := logx.RedactText(strings.ToValidUTF8(string(raw), "?"))
	if len(out) > maxOutput {
		out, res.Truncated = out[len(out)-maxOutput:], true
	}
	var known, dup bool
	s.Store.View(func(st *model.State) {
		r, ok := st.TaskRuns[runID]
		known = ok && r.DeviceID == deviceID
		dup = known && model.RunFinal(r.Status)
	})
	if !known {
		return tunnel.ErrTaskNotFound
	}
	if dup {
		return nil
	}
	if s.Blobs != nil && out != "" {
		if err := s.Blobs.Put(blobNS, runID, []byte(out)); err != nil {
			return err
		}
	}
	var r0 model.TaskRun
	stored := false
	uerr := s.Store.Update(func(st *model.State) error {
		r, ok := st.TaskRuns[runID]
		if !ok || r.DeviceID != deviceID {
			return tunnel.ErrTaskNotFound
		}
		if model.RunFinal(r.Status) {
			return nil
		}
		code := res.Exit
		t := now
		r.Status, r.ExitCode, r.FinishedAt, r.SealedSecret = res.Status, &code, &t, ""
		r.HasOutput, r.Truncated = out != "", res.Truncated
		if res.Status == model.RunSkipped || res.Status == model.RunRefused {
			r.Reason = firstLine(out)
		}
		r.Touch(now)
		r0, stored = *r, true
		return nil
	})
	if uerr != nil {
		return uerr
	}
	if !stored {
		return nil
	}
	outcome := audit.Success
	switch res.Status {
	case model.RunFailed, model.RunTimedOut, model.RunInterrupted, model.RunRefused, model.RunExpired:
		outcome = audit.Failure
	}
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID})
	s.Audit.Record(ctx, "task.run_result", outcome, "task_run:"+runID, map[string]any{"device_id": deviceID, "task": r0.Task,
		"schedule_id": r0.ScheduleID, "status": res.Status, "exit": res.Exit, "truncated": res.Truncated})
	metrics.Default.Inc("remotehound_task_results_total", "Device task results by status (ADR-0007).", "status", res.Status)
	s.kick() // a concurrency slot is free
	if r0.Task == InventoryTask && res.Status == model.RunDone && s.OnInventory != nil {
		s.OnInventory(deviceID, runID, res.Output)
	}
	if r0.Task == PostureTask && res.Status == model.RunDone && s.OnPosture != nil {
		s.OnPosture(deviceID, runID, res.Output)
	}
	// A scan that was stopped prints its report too, and the malware in it is
	// as real: every status of a run that ran counts.
	ran := res.Status == model.RunDone || res.Status == model.RunFailed || res.Status == model.RunTimedOut || res.Status == model.RunInterrupted
	if r0.Task == ScanTask && ran && s.OnScan != nil {
		s.OnScan(deviceID, runID, res.Output)
	}
	return nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// ---- device level ---------------------------------------------------------------------

// SetCap sets the console's limit on a device's level ("" none, catalog, off).
func (s *Service) SetCap(ctx context.Context, a *authz.Actor, deviceID, cap string) error {
	if cap != "" && cap != model.TaskLevelCatalog && cap != model.TaskLevelOff {
		return apierr.Validation([]apierr.FieldError{{Pointer: "/cap", Code: "INVALID", Detail: "'' (no limit), catalog or off. The console cannot raise a device's level."}})
	}
	var from string
	err := s.Store.Update(func(st *model.State) error {
		d, ok := st.Devices[deviceID]
		if !ok || !authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: d.GroupID}) {
			return apierr.NotFound(apierr.CodeDeviceNotFound, "No device with that ID (or you cannot see it).")
		}
		if !authz.Can(a, authz.DeviceUpdate, authz.Resource{GroupID: d.GroupID}) {
			return apierr.Forbidden("Your role cannot do that on this device.")
		}
		from = d.TaskCap
		before := d.TaskEffective()
		// Lifting or loosening the console's limit is an admin's call: an
		// operator may only make it stricter ("" > catalog > off).
		if !authz.Can(a, authz.TasksRun, authz.Any) && capRank(cap) >= capRank(from) && cap != from {
			return apierr.Forbidden("Only an admin can lift or loosen this device's task limit; you can make it stricter.")
		}
		d.TaskCap = cap
		d.Touch(s.now())
		// Lowering it cancels what the device may no longer take.
		now := s.now()
		for _, r := range st.TaskRuns {
			if r.DeviceID != deviceID || (r.Status != model.RunPending && r.Status != model.RunSent) {
				continue
			}
			ok, why := Eligible(d, Lookup(r.Task), &st.Settings)
			if ok && r.Task == clientUpdateTask && d.TaskEffective() != before { // it would now send another client
				ok, why = false, "the console limits this device to "+d.TaskEffective()+" tasks since this update was started"
			}
			if !ok {
				r.Status, r.Reason, r.FinishedAt, r.SealedSecret = model.RunNotEligible, why, &now, ""
				r.Touch(now)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.Audit.Record(ctx, "device.task_cap", audit.Success, "device:"+deviceID, map[string]any{"from": from, "to": cap})
	return nil
}

func capRank(c string) int {
	switch c {
	case model.TaskLevelOff:
		return 0
	case model.TaskLevelCatalog:
		return 1
	}
	return 2
}

// ---- scripts and sets --------------------------------------------------------------------

func scriptVersion(body, by string, n int, now time.Time) (model.TaskScriptVersion, []apierr.FieldError) {
	if strings.TrimSpace(body) == "" {
		return model.TaskScriptVersion{}, []apierr.FieldError{{Pointer: "/body", Code: "REQUIRED", Detail: "The script is empty."}}
	}
	if len(body) > maxScript {
		return model.TaskScriptVersion{}, []apierr.FieldError{{Pointer: "/body", Code: "TOO_LONG", Detail: "At most 64 KiB."}}
	}
	if strings.ContainsRune(body, 0) || !utf8Valid(body) {
		return model.TaskScriptVersion{}, []apierr.FieldError{{Pointer: "/body", Code: "INVALID", Detail: "Plain UTF-8 text without NUL bytes."}}
	}
	sum := sha256.Sum256([]byte(body))
	return model.TaskScriptVersion{Version: n, Body: body, SHA256: hex.EncodeToString(sum[:]), Idempotent: IdempotentScript(body), CreatedAt: now, CreatedBy: by}, nil
}

func utf8Valid(s string) bool { return strings.ToValidUTF8(s, "�") == s }

// CreateScript stores a new script at version 1.
func (s *Service) CreateScript(ctx context.Context, a *authz.Actor, name, desc, body string) (*model.TaskScript, error) {
	now := s.now()
	v, err := checkScript(a, name, desc, body, now)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	sc := &model.TaskScript{Meta: model.Meta{ID: ids.New("scr"), CreatedAt: now, UpdatedAt: now, Version: 1}, Name: name, Description: desc,
		Versions: []model.TaskScriptVersion{v}, CreatedBy: a.UserID}
	if err := s.Store.Update(func(st *model.State) error { st.TaskScripts[sc.ID] = sc; return nil }); err != nil {
		return nil, err
	}
	s.Audit.Record(ctx, "task.script_create", audit.Success, "task_script:"+sc.ID, map[string]any{"name": name, "version": 1, "sha256": v.SHA256})
	return sc, nil
}

// AddScriptVersion appends a version.
// checkScript validates a new script and returns its first version.
func checkScript(a *authz.Actor, name, desc, body string, now time.Time) (model.TaskScriptVersion, error) {
	var fe []apierr.FieldError
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 80 {
		fe = append(fe, apierr.FieldError{Pointer: "/name", Code: "REQUIRED", Detail: "A name of at most 80 characters."})
	}
	if len([]rune(desc)) > 500 {
		fe = append(fe, apierr.FieldError{Pointer: "/description", Code: "TOO_LONG", Detail: "At most 500 characters."})
	}
	v, vfe := scriptVersion(body, a.Email, 1, now)
	fe = append(fe, vfe...)
	if len(fe) > 0 {
		return v, apierr.Validation(fe)
	}
	return v, nil
}

// CheckScript makes CreateScript's checks without storing anything (the
// HTTP layer asks for step-up in between).
func (s *Service) CheckScript(a *authz.Actor, name, desc, body string) error {
	_, err := checkScript(a, name, desc, body, s.now())
	return err
}

// CheckScriptVersion makes AddScriptVersion's checks without storing anything.
func (s *Service) CheckScriptVersion(a *authz.Actor, id, body string) error {
	var err error
	s.Store.View(func(st *model.State) {
		sc, ok := st.TaskScripts[id]
		if !ok {
			err = apierr.NotFound(apierr.CodeTaskNotFound, "No script with that ID.")
			return
		}
		if _, fe := scriptVersion(body, a.Email, len(sc.Versions)+1, s.now()); fe != nil {
			err = apierr.Validation(fe)
		}
	})
	return err
}

func (s *Service) AddScriptVersion(ctx context.Context, a *authz.Actor, id, body string) (*model.TaskScript, error) {
	now := s.now()
	var out model.TaskScript
	var v model.TaskScriptVersion
	err := s.Store.Update(func(st *model.State) error {
		sc, ok := st.TaskScripts[id]
		if !ok {
			return apierr.NotFound(apierr.CodeTaskNotFound, "No script with that ID.")
		}
		var fe []apierr.FieldError
		if v, fe = scriptVersion(body, a.Email, len(sc.Versions)+1, now); fe != nil {
			return apierr.Validation(fe)
		}
		sc.Versions = append(sc.Versions, v)
		sc.Touch(now)
		out = *sc
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.Audit.Record(ctx, "task.script_version", audit.Success, "task_script:"+id, map[string]any{"version": v.Version, "sha256": v.SHA256})
	return &out, nil
}

// DeleteScript removes a script no unfinished schedule uses.
func (s *Service) DeleteScript(ctx context.Context, id string) error {
	err := s.Store.Update(func(st *model.State) error {
		if _, ok := st.TaskScripts[id]; !ok {
			return apierr.NotFound(apierr.CodeTaskNotFound, "No script with that ID.")
		}
		for _, sch := range st.TaskSchedules {
			if sch.ScriptID == id && !sch.Finished {
				return apierr.Conflict(apierr.CodeTaskRunState, "A task that is not finished uses this script: stop it first ("+sch.ID+").")
			}
		}
		for _, r := range st.TaskRuns {
			if r.ScriptID == id && !model.RunFinal(r.Status) {
				return apierr.Conflict(apierr.CodeTaskRunState, "A run of this script has not finished yet.")
			}
		}
		delete(st.TaskScripts, id)
		return nil
	})
	if err == nil {
		s.Audit.Record(ctx, "task.script_delete", audit.Success, "task_script:"+id, nil)
	}
	return err
}

// CreateSet saves a named device list (devices the actor can see only).
func (s *Service) CreateSet(ctx context.Context, a *authz.Actor, name string, devIDs []string) (*model.TaskSet, error) {
	now := s.now()
	name = strings.TrimSpace(name)
	var fe []apierr.FieldError
	if name == "" || len([]rune(name)) > 80 {
		fe = append(fe, apierr.FieldError{Pointer: "/name", Code: "REQUIRED", Detail: "A name of at most 80 characters."})
	}
	if len(devIDs) == 0 || len(devIDs) > maxTargets {
		fe = append(fe, apierr.FieldError{Pointer: "/device_ids", Code: "INVALID", Detail: "1 to 500 devices."})
	}
	if len(fe) > 0 {
		return nil, apierr.Validation(fe)
	}
	set := &model.TaskSet{Meta: model.Meta{ID: ids.New("set"), CreatedAt: now, UpdatedAt: now, Version: 1}, Name: name,
		DeviceIDs: slices.Compact(slices.Sorted(slices.Values(devIDs))), CreatedBy: a.UserID}
	err := s.Store.Update(func(st *model.State) error {
		for _, id := range set.DeviceIDs {
			d, ok := st.Devices[id]
			if !ok || !authz.Can(a, authz.TasksRead, authz.Resource{GroupID: d.GroupID}) {
				return apierr.Validation([]apierr.FieldError{{Pointer: "/device_ids", Code: "NOT_FOUND", Detail: "Some devices do not exist (or you cannot see them)."}})
			}
		}
		st.TaskSets[set.ID] = set
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.Audit.Record(ctx, "task.set_create", audit.Success, "task_set:"+set.ID, map[string]any{"name": name, "devices": len(set.DeviceIDs)})
	return set, nil
}

// DeleteSet removes a saved set (schedules naming it then resolve to nothing).
// Like the list, a set exists for a only when a is an admin or can see one of
// its devices (404 otherwise); deleting it takes tasks.run on every one of its
// devices (403 otherwise: a set naming a device you may not run tasks on is
// not yours to remove).
func (s *Service) DeleteSet(ctx context.Context, a *authz.Actor, id string) error {
	err := s.Store.Update(func(st *model.State) error {
		set, ok := st.TaskSets[id]
		if !ok {
			return apierr.NotFound(apierr.CodeTaskNotFound, "No saved set with that ID.")
		}
		if !a.IsAdmin() {
			var groups []string
			for _, did := range set.DeviceIDs {
				if d, ok := st.Devices[did]; ok {
					groups = append(groups, d.GroupID)
				}
			}
			seen, deletable := setAccess(groups, func(action string, r authz.Resource) bool { return authz.Can(a, action, r) })
			if !seen {
				return apierr.NotFound(apierr.CodeTaskNotFound, "No saved set with that ID.")
			}
			if !deletable {
				return apierr.Forbidden("Deleting a saved set takes permission to run tasks on every device in it. Ask an admin.")
			}
		}
		delete(st.TaskSets, id)
		return nil
	})
	if err == nil {
		s.Audit.Record(ctx, "task.set_delete", audit.Success, "task_set:"+id, nil)
	}
	return err
}

// setAccess decides DeleteSet over the groups of a set's devices that still
// exist: seen when can(tasks.read) on one of them, deletable when it is seen
// and can(tasks.run) on every one of them.
func setAccess(groups []string, can func(action string, r authz.Resource) bool) (seen, deletable bool) {
	all := true
	for _, g := range groups {
		r := authz.Resource{GroupID: g}
		seen = seen || can(authz.TasksRead, r)
		all = all && can(authz.TasksRun, r)
	}
	return seen, seen && all
}

var _ tunnel.Tasks = (*Service)(nil)

// ---- the health collection schedule (ADR-0010) ------------------------------------------

// Health collection: daily at 04:00 UTC, and a device offline then gets it
// when it reconnects within 20 hours.
const (
	healthTime   = "04:00"
	healthWindow = 20 * 60
)

// EnsureHealthSchedule keeps the server's daily system.inventory schedule in
// line with Settings (read in the same transaction, so concurrent toggles
// cannot leave one behind): on = one live schedule targeting every device
// that can run it (the first occurrence now); off = no live one (pending runs
// canceled). byUserID is who changed the Setting (shown, not used for
// authorization). Audited when it creates or stops one.
func (s *Service) EnsureHealthSchedule(ctx context.Context, byUserID string) error {
	return s.ensureSystemSchedule(ctx, byUserID, systemSpec{system: model.SystemHealth, task: InventoryTask,
		name: "Collect device health (daily)", off: "device health collection was turned off",
		want: func(set *model.Settings) (bool, model.TaskWhen) {
			return set.HealthCollect, model.TaskWhen{Kind: "daily", TimeOfDay: healthTime, Timezone: "UTC", WindowMinutes: healthWindow}
		}})
}

// EnsurePostureSchedule keeps the server's security.posture schedule
// (ADR-0015) in line with Settings, like EnsureHealthSchedule: every
// PostureIntervalHours (1, 6 or 24) while PostureCollect is on. A changed
// interval updates the live schedule's timing.
func (s *Service) EnsurePostureSchedule(ctx context.Context, byUserID string) error {
	return s.ensureSystemSchedule(ctx, byUserID, systemSpec{system: model.SystemPosture, task: PostureTask,
		name: "Check device security posture", off: "device posture checks were turned off",
		want: func(set *model.Settings) (bool, model.TaskWhen) {
			h := set.PostureIntervalHours
			if h != 1 && h != 24 {
				h = 6
			}
			// A device offline at an occurrence gets it when it reconnects
			// before the next one.
			return set.PostureCollect, model.TaskWhen{Kind: "every", EveryHours: h, Timezone: "UTC", WindowMinutes: h*60 - 10}
		}})
}

type systemSpec struct {
	system, task, name, off string
	want                    func(*model.Settings) (bool, model.TaskWhen)
}

func (s *Service) ensureSystemSchedule(ctx context.Context, byUserID string, spec systemSpec) error {
	now := s.now()
	var created, stopped string
	var when model.TaskWhen
	canceled := 0
	err := s.Store.Update(func(st *model.State) error {
		on, w := spec.want(&st.Settings)
		when = w
		var live []*model.TaskSchedule
		for _, sch := range st.TaskSchedules {
			if sch.System == spec.system && !sch.Finished {
				live = append(live, sch)
			}
		}
		sort.Slice(live, func(i, j int) bool { return live[i].CreatedAt.Before(live[j].CreatedAt) })
		keep := 0
		if on {
			keep = 1
		}
		changed := false
		for i, sch := range live {
			if i < keep {
				if sch.Paused { // paused by an older rule check: the Setting is on again
					sch.Paused, sch.PausedReason = false, ""
					sch.NextRunAt = nextOccurrence(sch.When, now)
					sch.Touch(now)
					changed = true
				}
				if sch.When != w { // the interval changed
					sch.When = w
					sch.NextRunAt = nextOccurrence(w, now)
					sch.Touch(now)
					changed = true
				}
				continue
			}
			sch.Finished, sch.Paused, sch.NextRunAt = true, false, nil
			sch.Touch(now)
			stopped = sch.ID
			for _, r := range st.TaskRuns {
				if r.ScheduleID == sch.ID && (r.Status == model.RunPending || r.Status == model.RunSent) {
					r.Status, r.Reason, r.FinishedAt = model.RunCanceled, spec.off, &now
					r.Touch(now)
					canceled++
				}
			}
		}
		if on && len(live) == 0 {
			first := now
			sch := &model.TaskSchedule{Meta: model.Meta{ID: ids.New("tsk"), CreatedAt: now, UpdatedAt: now, Version: 1},
				Name: spec.name, Task: spec.task, Params: map[string]string{}, Target: model.TaskTarget{All: true},
				When: w, NextRunAt: &first, CreatedBy: byUserID, System: spec.system}
			st.TaskSchedules[sch.ID] = sch
			created = sch.ID
		}
		if created == "" && stopped == "" && !changed {
			return store.ErrNoChange
		}
		return nil
	})
	if err != nil {
		return err
	}
	if created != "" {
		s.Audit.Record(ctx, "task.create", audit.Success, "task:"+created, map[string]any{"task": spec.task, "system": spec.system,
			"target": map[string]any{"all": true}, "when": when.Kind})
		_ = s.Tick(ctx) // the first occurrence now, like a "now" schedule
	}
	if stopped != "" {
		s.Audit.Record(ctx, "task.delete", audit.Success, "task:"+stopped, map[string]any{"system": spec.system, "cancelled_runs": canceled})
	}
	return nil
}
