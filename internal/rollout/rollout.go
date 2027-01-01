// Package rollout starts signed client updates by itself, in stages
// (ADR-0023): when Settings offer a signed version newer than a device's
// client and "Update clients automatically" is on, the canary devices get it
// first; once each stayed connected on it for the soak time, the rest get it a
// batch at a time, the next batch only after the previous one finished. Any
// update that fails or is rolled back pauses the rollout until an admin
// resumes it.
//
// It never sends anything itself: each wave is a server schedule of the task
// client.update (model.SystemClientUpdate), so every check of the tasks
// service applies (tasks.Eligible, clientupdate.Offer and Load at the fetch,
// tasks.RolloutAllows), and only devices at task level catalog, which accept
// only a signed version newer than theirs, are ever part of one.
//
// The state is model.State.ClientRollouts: the job (JobName) is idempotent,
// and a restart continues where it stopped. Ticks with nothing to do read the
// state under the read lock and write nothing.
package rollout

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/internal/clientupdate"
	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/tasks"
)

// JobName is the job that advances rollouts (CORE-10).
const JobName = "client-rollout"

// Interval is how often the job runs.
const Interval = time.Minute

// RunWindow is how long a device has to take its update. One that stays
// offline misses it and is tried again later: that is not a failure.
const RunWindow = 24 * time.Hour

// SystemActor is how the audit log and the status name the rollout's own doing.
const SystemActor = "system"

// Tunnel tells which devices are connected now.
type Tunnel interface {
	Online(deviceID string) bool
}

// Service advances rollouts. Safe for concurrent use.
type Service struct {
	Store  store.Store
	Audit  *audit.Log
	Tunnel Tunnel
	// Tasks makes the runs of a new wave at once (nil: the scheduler job does).
	Tasks *tasks.Service
	Now   func() time.Time

	mu sync.Mutex
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) online(id string) bool { return s.Tunnel != nil && s.Tunnel.Online(id) }

// event is an audit record decided in a transaction, recorded once it is stored.
type event struct {
	name, resource, outcome string
	attrs                   map[string]any
}

// plan is what one tick changes.
type plan struct {
	rollouts  []*model.ClientRollout // the whole new list
	schedules []*model.TaskSchedule  // new waves
	finish    map[string]string      // live wave schedules to end -> why (pending runs canceled)
	pause     map[string]bool        // live wave schedules to pause (true) or resume (false)
	events    []event
}

func (p *plan) empty(st *model.State) bool {
	return len(p.schedules) == 0 && len(p.finish) == 0 && len(p.pause) == 0 && len(p.events) == 0 &&
		reflect.DeepEqual(p.rollouts, st.ClientRollouts)
}

// Tick advances every rollout one step. Job client-rollout.
func (s *Service) Tick(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	idle := true
	s.Store.View(func(st *model.State) { idle = decide(st, now, s.online).empty(st) })
	if idle {
		return nil // the usual tick: no copy of the state, no write
	}
	var p *plan
	err := s.Store.Update(func(st *model.State) error {
		p = nil
		q := decide(st, now, s.online)
		if q.empty(st) {
			return store.ErrNoChange // changed meanwhile: nothing left to do
		}
		apply(st, q, now)
		p = q
		return nil
	})
	if err != nil || p == nil {
		return err
	}
	s.record(p.events)
	if len(p.schedules) > 0 && s.Tasks != nil {
		return s.Tasks.Tick(ctx) // the runs now, and the `task` lines to online devices
	}
	return nil
}

func (s *Service) record(evs []event) {
	for _, e := range evs { // the system's doing, not whoever's request ran this tick
		if s.Audit != nil {
			s.Audit.Record(context.Background(), e.name, e.outcome, e.resource, e.attrs)
		}
	}
}

func apply(st *model.State, p *plan, now time.Time) {
	st.ClientRollouts = p.rollouts
	for _, sch := range p.schedules {
		st.TaskSchedules[sch.ID] = sch
	}
	for id, why := range p.finish {
		sch := st.TaskSchedules[id]
		if sch == nil {
			continue
		}
		sch.Finished, sch.Paused, sch.NextRunAt = true, false, nil
		sch.Touch(now)
		for _, r := range st.TaskRuns {
			if r.ScheduleID == id && (r.Status == model.RunPending || r.Status == model.RunSent) {
				r.Status, r.Reason, r.FinishedAt = model.RunCanceled, why, &now
				r.Touch(now)
			}
		}
	}
	for id, paused := range p.pause {
		if sch := st.TaskSchedules[id]; sch != nil {
			sch.Paused, sch.PausedReason = paused, ""
			if paused {
				sch.PausedReason = "its automatic client update rollout is paused"
			}
			sch.Touch(now)
		}
	}
}

// RolloutID is the ID of the rollout of a signed version.
func RolloutID(manifestSHA256 string) string {
	return "rol_" + manifestSHA256[:min(16, len(manifestSHA256))]
}

// Candidate is where a device stands with automatic updates.
type Candidate struct {
	Device *model.Device
	Offer  *model.SignedClient // nil: no update for it (Reason says why)
	Reason string
}

// Candidates are the devices client.update can ever run on, sorted by name,
// with the version a rollout would send each (nil and why not).
func Candidates(st *model.State) []Candidate {
	def := tasks.Lookup("client.update")
	var out []Candidate
	for _, d := range st.Devices {
		if d.Transport != model.TransportScript || d.InstallScope != "system" || def == nil || !slices.Contains(def.OS, d.OS) {
			continue
		}
		c := Candidate{Device: d}
		o, state, why := clientupdate.Offer(&st.Settings, d)
		switch ok, reason := tasks.Eligible(d, def, &st.Settings); {
		case o == nil && state == clientupdate.Current:
			c.Reason = "already current: " + why
		case o == nil:
			c.Reason = why
		case !ok:
			c.Reason = reason
		case d.TaskEffective() != model.TaskLevelCatalog:
			c.Reason = "at task level custom the device would get this server's own client, which is never sent automatically"
		default:
			c.Offer = o
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Device.Name), strings.ToLower(out[j].Device.Name)
		return a < b || (a == b && out[i].Device.ID < out[j].Device.ID)
	})
	return out
}

// offered reports whether the settings still send the version with this
// manifest: the macOS/Linux part of a signed file or its Windows part (ADR-0024).
func offered(set *model.Settings, manifest string) bool {
	for _, v := range clientupdate.Versions(set) {
		for _, o := range []*model.SignedClient{&v, v.ForWindows()} {
			if o != nil && o.ManifestSHA256 == manifest && clientupdate.KindOffered(set, o.Kind) && slices.Contains(clientupdate.KeyIDs(set), o.KeyID) {
				return true
			}
		}
	}
	return false
}

func cloneRollouts(in []*model.ClientRollout) []*model.ClientRollout {
	if in == nil {
		return nil
	}
	out := make([]*model.ClientRollout, len(in))
	for i, r := range in {
		cp := *r
		cp.OS = slices.Clone(r.OS)
		cp.Devices = slices.Clone(r.Devices)
		out[i] = &cp
	}
	return out
}

// latestRun is the newest run of a wave on a device (a retry from Tasks
// counts: the rollout follows it).
func latestRun(st *model.State, scheduleID, deviceID string) *model.TaskRun {
	var best *model.TaskRun
	for _, r := range st.TaskRuns {
		if r.ScheduleID == scheduleID && r.DeviceID == deviceID && (best == nil || r.CreatedAt.After(best.CreatedAt) ||
			(r.CreatedAt.Equal(best.CreatedAt) && r.ID > best.ID)) {
			best = r
		}
	}
	return best
}

func failedStatus(s string) bool {
	switch s {
	case model.RunFailed, model.RunTimedOut, model.RunInterrupted, model.RunRefused, model.RunExpired:
		return true
	}
	return false
}

func deviceName(st *model.State, id string) string {
	if d := st.Devices[id]; d != nil {
		return d.Name
	}
	return id
}

func ptr(t time.Time) *time.Time { return &t }

// decide works out what a tick changes, without changing st.
func decide(st *model.State, now time.Time, online func(string) bool) *plan {
	p := &plan{rollouts: cloneRollouts(st.ClientRollouts), finish: map[string]string{}, pause: map[string]bool{}}
	set := &st.Settings
	// Live wave schedules per rollout.
	live := map[string][]*model.TaskSchedule{}
	for _, sch := range st.TaskSchedules {
		if sch.System == model.SystemClientUpdate && !tasks.Done(st, sch) { // a once schedule is Finished as soon as its runs are made
			live[sch.Rollout] = append(live[sch.Rollout], sch)
		}
	}
	for _, l := range live {
		sort.Slice(l, func(i, j int) bool { return l[i].ID < l[j].ID })
	}

	// Each device's entry follows its run, whatever the settings.
	for _, ro := range p.rollouts {
		syncDevices(st, ro, p, now)
	}

	if !set.ClientUpdatesAuto || !set.ClientUpdatesOffer {
		// Off: nothing new starts and waiting runs are canceled. Rollouts keep
		// their state, and go on from there once it is on again.
		for _, ro := range p.rollouts {
			stopWaves(st, ro, live[ro.ID], "automatic client updates were turned off", p)
		}
		p.rollouts = prune(p.rollouts)
		return p
	}

	// What each device would get now, by version (manifest).
	cands := Candidates(st)
	wants := map[string][]*model.Device{}
	versions := map[string]model.SignedClient{}
	wanted := map[string]string{} // device -> manifest
	for _, c := range cands {
		if c.Offer != nil {
			wants[c.Offer.ManifestSHA256] = append(wants[c.Offer.ManifestSHA256], c.Device)
			versions[c.Offer.ManifestSHA256] = *c.Offer
			wanted[c.Device.ID] = c.Offer.ManifestSHA256
		}
	}

	// A rollout ends when its version is no longer offered, or when a device
	// it updated (or is updating) is now offered a newer one: one rollout per
	// line at a time, and the newer one starts below.
	supersededBy := func(ro *model.ClientRollout) *model.SignedClient {
		for _, e := range ro.Devices {
			if m, ok := wanted[e.DeviceID]; ok && m != ro.ManifestSHA256 && versions[m].Version > ro.Version {
				v := versions[m]
				return &v
			}
		}
		return nil
	}
	for _, ro := range p.rollouts {
		if ro.Phase == model.RolloutEnded {
			continue
		}
		why, by := "", ""
		if v := supersededBy(ro); v != nil {
			why, by = fmt.Sprintf("client v%d replaced it", v.Version), RolloutID(v.ManifestSHA256)
		} else if !offered(set, ro.ManifestSHA256) {
			why = fmt.Sprintf("client v%d is no longer offered (Settings, Client updates)", ro.Version)
		}
		if why == "" {
			continue
		}
		// A pause outlives the end: if this version is offered again the
		// rollout comes back still paused, and only an admin's Resume clears it.
		ro.Phase, ro.EndedAt, ro.EndReason = model.RolloutEnded, ptr(now), why
		stopWaves(st, ro, live[ro.ID], "its automatic client update rollout ended: "+why, p)
		attrs := map[string]any{"rollout_id": ro.ID, "client_version": ro.Version, "reason": why}
		if by != "" {
			attrs["superseded_by"] = by
		}
		p.events = append(p.events, event{"client_update.rollout_end", "client_rollout:" + ro.ID, audit.Success, attrs})
	}

	// New versions get a rollout; one that ended comes back if its version is
	// wanted again (and nothing newer replaced it).
	ms := make([]string, 0, len(wants))
	for m := range wants {
		ms = append(ms, m)
	}
	sort.Strings(ms)
	for _, m := range ms {
		v := versions[m]
		id := RolloutID(m)
		ro := findRollout(p.rollouts, id)
		if ro != nil && (ro.Phase != model.RolloutEnded || supersededBy(ro) != nil) {
			continue
		}
		var oses []string
		for _, d := range wants[m] {
			if !slices.Contains(oses, d.OS) {
				oses = append(oses, d.OS)
			}
		}
		sort.Strings(oses)
		if ro == nil {
			ro = &model.ClientRollout{ID: id, Version: v.Version, Kind: v.Kind, ManifestSHA256: m, SignedClientID: v.ID, KeyID: v.KeyID, Devices: []model.RolloutDevice{}}
			p.rollouts = append(p.rollouts, ro)
		}
		ro.OS = mergeOS(ro.OS, oses)
		// A revived rollout starts over: canaries and soak run again, so
		// nothing finished before it ended counts. Failed entries stay so the
		// status still says why it paused and Resume retries them; entries
		// still updating stay so their result is seen (a failure pauses it).
		// A device that went back to an older client while the rollout was
		// ended is a failure too (CLIENT_PROTOCOL §12.12).
		for i := range ro.Devices {
			e := &ro.Devices[i]
			d := st.Devices[e.DeviceID]
			if e.Status != model.RolloutUpdated || d == nil {
				continue
			}
			if have, err := strconv.Atoi(d.ClientVersion); err == nil && have < ro.Version {
				e.Status, e.Reason = model.RolloutFailed, fmt.Sprintf("back on client v%d after the update (rolled back)", have)
			}
		}
		ro.Devices = slices.DeleteFunc(ro.Devices, func(e model.RolloutDevice) bool {
			return e.Status != model.RolloutFailed && e.Status != model.RolloutUpdating
		})
		ro.Phase, ro.StartedAt, ro.SoakFrom, ro.Batch, ro.EndedAt, ro.EndReason, ro.DoneAt = model.RolloutCanary, now, nil, 0, nil, "", nil
		p.events = append(p.events, event{"client_update.rollout_start", "client_rollout:" + ro.ID, audit.Success, map[string]any{
			"rollout_id": ro.ID, "client_version": v.Version, "manifest": clientupdate.AuditHash(&v), "key_id": v.KeyID, "os": strings.Join(ro.OS, ",")}})
		// An update that failed after the rollout ended paused nothing then;
		// it does now.
		if i := slices.IndexFunc(ro.Devices, func(e model.RolloutDevice) bool { return e.Status == model.RolloutFailed }); i >= 0 {
			e := ro.Devices[i]
			status := "failed"
			if strings.Contains(e.Reason, "rolled back") {
				status = "rolled_back"
			}
			failLocked(ro, fmt.Sprintf("the update to client v%d %s on %s", ro.Version, strings.ReplaceAll(status, "_", " "), deviceName(st, e.DeviceID)),
				map[string]any{"device_id": e.DeviceID, "status": status}, now, p)
		}
	}

	for _, ro := range p.rollouts {
		if ro.Phase == model.RolloutEnded {
			continue
		}
		advance(st, ro, wants[ro.ManifestSHA256], live[ro.ID], now, online, p)
	}
	p.rollouts = prune(p.rollouts)
	return p
}

func findRollout(rs []*model.ClientRollout, id string) *model.ClientRollout {
	for _, r := range rs {
		if r.ID == id {
			return r
		}
	}
	return nil
}

func mergeOS(a, b []string) []string {
	out := slices.Clone(a)
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// syncDevices brings each updating device's entry in line with its run.
// Missed, not eligible and canceled-by-the-rollout runs are not failures: the
// entry goes, and the device is tried again when it can take the update.
func syncDevices(st *model.State, ro *model.ClientRollout, p *plan, now time.Time) {
	keep := ro.Devices[:0:0]
	for _, e := range ro.Devices {
		if e.Status != model.RolloutUpdating {
			keep = append(keep, e)
			continue
		}
		r := latestRun(st, e.ScheduleID, e.DeviceID)
		if st.Devices[e.DeviceID] == nil {
			continue // deleted: not part of it any more
		}
		if sch, ok := st.TaskSchedules[e.ScheduleID]; !ok || r == nil {
			if !ok || sch.Finished {
				// Its wave is gone, or finished without a run for it (its
				// whole window passed first, the server was down): try again.
				continue
			}
			keep = append(keep, e) // the scheduler has not made the run yet
			continue
		}
		switch {
		case !model.RunFinal(r.Status):
			keep = append(keep, e)
		case r.Status == model.RunDone:
			e.Status, e.Reason, e.FinishedAt = model.RolloutUpdated, "", r.FinishedAt
			if e.FinishedAt == nil {
				e.FinishedAt = ptr(now)
			}
			keep = append(keep, e)
		case failedStatus(r.Status):
			e.Status, e.FinishedAt = model.RolloutFailed, r.FinishedAt
			e.Reason = r.Status
			if r.Reason != "" {
				e.Reason += ": " + r.Reason
			}
			keep = append(keep, e)
			failLocked(ro, fmt.Sprintf("the update to client v%d %s on %s", ro.Version, strings.ReplaceAll(r.Status, "_", " "), deviceName(st, e.DeviceID)),
				map[string]any{"device_id": e.DeviceID, "status": r.Status, "run_id": r.ID}, now, p)
		case r.Status == model.RunSkipped:
			e.Status, e.Reason, e.FinishedAt = model.RolloutSkipped, "the device skipped it: "+r.Reason, r.FinishedAt
			keep = append(keep, e)
		case r.Status == model.RunCanceled && !strings.HasPrefix(r.Reason, "its automatic client update") && !strings.HasPrefix(r.Reason, "automatic client updates"):
			e.Status, e.Reason, e.FinishedAt = model.RolloutSkipped, r.Reason, r.FinishedAt
			keep = append(keep, e)
		default:
			// missed, not eligible, or canceled by the rollout itself: wait.
		}
	}
	ro.Devices = keep
	if ro.Phase != model.RolloutEnded && ro.Phase != model.RolloutDone {
		// A device that got the version and is back on an older one went back
		// (CLIENT_PROTOCOL §12.12) after its run reported done. An ended
		// rollout checks this when it comes back.
		for i := range ro.Devices {
			e := &ro.Devices[i]
			d := st.Devices[e.DeviceID]
			if e.Status != model.RolloutUpdated || d == nil {
				continue
			}
			if have, err := strconv.Atoi(d.ClientVersion); err == nil && have < ro.Version {
				e.Status, e.Reason = model.RolloutFailed, fmt.Sprintf("back on client v%d after the update (rolled back)", have)
				failLocked(ro, fmt.Sprintf("%s went back to client v%d after the update to v%d", d.Name, have, ro.Version),
					map[string]any{"device_id": d.ID, "status": "rolled_back"}, now, p)
			}
		}
	}
}

func pauseLocked(ro *model.ClientRollout, why string, now time.Time) {
	ro.Paused, ro.PausedReason, ro.PausedAt, ro.PausedBy = true, why, ptr(now), SystemActor
}

// failLocked pauses the rollout for a failed update and tells the admins
// (client_update.rollout_pause by system). A pause by an admin is taken over,
// so the reason says what failed and the email goes out; one the system
// already made is kept (one email per pause). An ended rollout pauses when it
// comes back.
func failLocked(ro *model.ClientRollout, why string, attrs map[string]any, now time.Time, p *plan) {
	if ro.Phase == model.RolloutEnded || (ro.Paused && ro.PausedBy == SystemActor) {
		return
	}
	pauseLocked(ro, why, now)
	ev := map[string]any{"rollout_id": ro.ID, "client_version": ro.Version, "by": SystemActor, "reason": ro.PausedReason}
	for k, v := range attrs {
		ev[k] = v
	}
	p.events = append(p.events, event{"client_update.rollout_pause", "client_rollout:" + ro.ID, audit.Success, ev})
}

// stopWaves ends the rollout's live waves (pending runs canceled) and lets its
// devices that had not taken the update yet wait.
func stopWaves(st *model.State, ro *model.ClientRollout, waves []*model.TaskSchedule, why string, p *plan) {
	for _, sch := range waves {
		waiting := false
		for _, r := range st.TaskRuns {
			if r.ScheduleID == sch.ID && (r.Status == model.RunPending || r.Status == model.RunSent) {
				waiting = true
				break
			}
		}
		if sch.Finished && !waiting {
			continue // only runs already on a device are left: they finish
		}
		p.finish[sch.ID] = why
		keep := ro.Devices[:0:0]
		for _, e := range ro.Devices {
			if e.Status == model.RolloutUpdating && e.ScheduleID == sch.ID {
				if r := latestRun(st, sch.ID, e.DeviceID); r == nil || r.Status == model.RunPending || r.Status == model.RunSent {
					continue
				}
			}
			keep = append(keep, e)
		}
		ro.Devices = keep
		p.events = append(p.events, event{"task.delete", "task:" + sch.ID, audit.Success, map[string]any{"system": model.SystemClientUpdate, "rollout_id": ro.ID, "reason": why}})
	}
}

// advance moves one rollout through its phases.
func advance(st *model.State, ro *model.ClientRollout, want []*model.Device, waves []*model.TaskSchedule, now time.Time, online func(string) bool, p *plan) {
	set := &st.Settings
	// A paused rollout's waves are paused too, so their runs wait; Resume
	// lets them go on.
	for _, sch := range waves {
		if sch.Paused != ro.Paused {
			p.pause[sch.ID] = ro.Paused
		}
	}
	if ro.Paused {
		return
	}
	entry := map[string]int{}
	for i, e := range ro.Devices {
		entry[e.DeviceID] = i
	}
	updating := func(batch int, canary bool) bool {
		for _, e := range ro.Devices {
			if e.Status == model.RolloutUpdating && e.Canary == canary && (canary || e.Batch == batch) {
				return true
			}
		}
		return false
	}
	switch ro.Phase {
	case model.RolloutCanary:
		var need []string
		for _, d := range want {
			if _, ok := entry[d.ID]; !ok && slices.Contains(set.ClientUpdatesCanaries, d.ID) {
				need = append(need, d.ID)
			}
		}
		// Canaries already on this version (updated by hand) count as updated.
		for _, id := range set.ClientUpdatesCanaries {
			d := st.Devices[id]
			if _, ok := entry[id]; ok || d == nil || !slices.Contains(ro.OS, d.OS) || d.ClientVersion != strconv.Itoa(ro.Version) {
				continue
			}
			ro.Devices = append(ro.Devices, model.RolloutDevice{DeviceID: id, Canary: true, Status: model.RolloutUpdated, Reason: "was already on this version", FinishedAt: ptr(now)})
			entry[id] = len(ro.Devices) - 1
		}
		if len(need) > 0 {
			startWave(ro, need, true, 0, fmt.Sprintf("Update the RemoteHound client to v%d (canaries)", ro.Version), now, p)
			return
		}
		if updating(0, true) {
			return
		}
		var last *time.Time
		for _, e := range ro.Devices {
			if e.Canary && e.Status == model.RolloutUpdated && st.Devices[e.DeviceID] != nil && (last == nil || e.FinishedAt.After(*last)) {
				last = e.FinishedAt
			}
		}
		if last == nil {
			return // no canary takes this version yet: the status says so
		}
		ro.Phase, ro.SoakFrom = model.RolloutSoak, ptr(last.UTC())
		p.events = append(p.events, event{"client_update.rollout_soak", "client_rollout:" + ro.ID, audit.Success, map[string]any{
			"rollout_id": ro.ID, "client_version": ro.Version, "soak_until": SoakUntil(ro, set).Format(time.RFC3339)}})
	case model.RolloutSoak:
		if now.Before(SoakUntil(ro, set)) {
			return
		}
		proven := 0
		for _, e := range ro.Devices {
			d := st.Devices[e.DeviceID]
			if !e.Canary || e.Status != model.RolloutUpdated || d == nil {
				continue
			}
			if !online(d.ID) || d.Status != model.DeviceActive {
				return // waits for it to connect again: the status says so
			}
			proven++
		}
		if proven == 0 { // every canary was deleted: start over with the ones in Settings
			ro.Phase, ro.SoakFrom = model.RolloutCanary, nil
			return
		}
		ro.Phase = model.RolloutBatches
		fallthrough
	case model.RolloutBatches, model.RolloutDone:
		// Any device still updating holds the next batch, also one kept from
		// before the rollout ended and came back.
		if slices.ContainsFunc(ro.Devices, func(e model.RolloutDevice) bool { return e.Status == model.RolloutUpdating }) {
			return
		}
		var next []string
		waiting := 0
		for _, d := range want {
			if _, ok := entry[d.ID]; ok {
				continue
			}
			waiting++
			if online(d.ID) && len(next) < set.ClientBatch() {
				next = append(next, d.ID)
			}
		}
		switch {
		case len(next) > 0:
			if ro.Phase == model.RolloutDone {
				ro.Phase, ro.DoneAt = model.RolloutBatches, nil // a device that needs it appeared
			}
			ro.Batch++
			startWave(ro, next, false, ro.Batch, fmt.Sprintf("Update the RemoteHound client to v%d (batch %d)", ro.Version, ro.Batch), now, p)
		case waiting == 0 && ro.Phase != model.RolloutDone:
			ro.Phase, ro.DoneAt = model.RolloutDone, ptr(now)
			c := Count(st, ro)
			p.events = append(p.events, event{"client_update.rollout_done", "client_rollout:" + ro.ID, audit.Success, map[string]any{
				"rollout_id": ro.ID, "client_version": ro.Version, "done": c.Done, "failed": c.Failed, "skipped": c.Skipped, "batches": ro.Batch}})
		}
	}
}

func startWave(ro *model.ClientRollout, ids []string, canary bool, batch int, name string, now time.Time, p *plan) {
	sch := tasks.RolloutSchedule(now, ro, name, ids, RunWindow)
	p.schedules = append(p.schedules, sch)
	for _, id := range ids {
		ro.Devices = append(ro.Devices, model.RolloutDevice{DeviceID: id, Canary: canary, Batch: batch, ScheduleID: sch.ID, Status: model.RolloutUpdating})
	}
	p.events = append(p.events,
		event{"task.create", "task:" + sch.ID, audit.Success, map[string]any{"task": sch.Task, "system": model.SystemClientUpdate, "rollout_id": ro.ID,
			"target": tasks.TargetDesc(sch.Target), "when": sch.When.Kind}},
		event{"client_update.rollout_wave", "client_rollout:" + ro.ID, audit.Success, map[string]any{
			"rollout_id": ro.ID, "client_version": ro.Version, "canary": canary, "batch": batch, "devices": len(ids), "schedule_id": sch.ID}})
}

// SoakUntil is when the canaries' soak ends.
func SoakUntil(ro *model.ClientRollout, set *model.Settings) time.Time {
	if ro.SoakFrom == nil {
		return time.Time{}
	}
	return ro.SoakFrom.Add(time.Duration(set.ClientSoak()) * time.Hour)
}

// prune keeps at most model.RolloutsKept rollouts, dropping the oldest that
// are finished.
func prune(rs []*model.ClientRollout) []*model.ClientRollout {
	for len(rs) > model.RolloutsKept {
		drop := -1
		for i, r := range rs {
			if r.Phase == model.RolloutEnded || r.Phase == model.RolloutDone {
				drop = i
				break
			}
		}
		if drop < 0 {
			break
		}
		rs = slices.Delete(rs, drop, drop+1)
	}
	return rs
}

// Counts are a rollout's devices by state.
type Counts struct {
	Done     int `json:"done"`
	Updating int `json:"updating"`
	Waiting  int `json:"waiting"`
	Skipped  int `json:"skipped"`
	Failed   int `json:"failed"`
}

// Count counts a rollout's devices: its entries, the devices that still wait
// for it, and the devices of its systems it skips (already current, or not
// eligible).
func Count(st *model.State, ro *model.ClientRollout) Counts {
	var c Counts
	in := map[string]bool{}
	for _, e := range ro.Devices {
		in[e.DeviceID] = true
		switch e.Status {
		case model.RolloutUpdated:
			c.Done++
		case model.RolloutUpdating:
			c.Updating++
		case model.RolloutFailed:
			c.Failed++
		case model.RolloutSkipped:
			c.Skipped++
		}
	}
	if ro.Phase == model.RolloutEnded {
		return c
	}
	for _, cand := range Candidates(st) {
		if in[cand.Device.ID] || !slices.Contains(ro.OS, cand.Device.OS) {
			continue
		}
		switch {
		case cand.Offer != nil && cand.Offer.ManifestSHA256 == ro.ManifestSHA256:
			c.Waiting++
		case cand.Offer == nil:
			c.Skipped++
		}
	}
	return c
}

// ---- admin actions ----------------------------------------------------------

func gate(st *model.State, a *authz.Actor, id string) (*model.ClientRollout, error) {
	ro := st.Rollout(id)
	// Rollouts are fleet-wide: an admin's (who sees every group).
	if ro == nil || !authz.Can(a, authz.SettingsWrite, authz.Any) || !a.IsAdmin() {
		return nil, apierr.NotFound(apierr.CodeNotFound, "No client update rollout with that ID.")
	}
	return ro, nil
}

// Check makes Pause's (resume false) or Resume's checks and changes nothing:
// the HTTP layer asks for step-up confirmation in between.
func (s *Service) Check(a *authz.Actor, id string, resume bool) error {
	var err error
	s.Store.View(func(st *model.State) {
		var ro *model.ClientRollout
		if ro, err = gate(st, a, id); err == nil {
			err = actionState(ro, resume)
		}
	})
	return err
}

func actionState(ro *model.ClientRollout, resume bool) error {
	switch {
	case ro.Phase == model.RolloutEnded:
		return apierr.Conflict(apierr.CodeClientUpdateState, "This rollout has ended: "+ro.EndReason+".")
	case resume && !ro.Paused:
		return apierr.Conflict(apierr.CodeClientUpdateState, "This rollout is not paused.")
	case !resume && ro.Paused:
		return apierr.Conflict(apierr.CodeClientUpdateState, "This rollout is already paused.")
	case !resume && ro.Phase == model.RolloutDone:
		return apierr.Conflict(apierr.CodeClientUpdateState, "This rollout is done: there is nothing left to pause.")
	}
	return nil
}

// Pause stops a rollout from starting more updates; updates already on a
// device finish. Audited client_update.rollout_pause with by=admin.
func (s *Service) Pause(ctx context.Context, a *authz.Actor, id string) error {
	return s.act(ctx, a, id, false)
}

// Resume lets a paused rollout go on. Devices whose update failed are tried
// again first. Audited client_update.rollout_resume.
func (s *Service) Resume(ctx context.Context, a *authz.Actor, id string) error {
	return s.act(ctx, a, id, true)
}

func (s *Service) act(ctx context.Context, a *authz.Actor, id string, resume bool) error {
	s.mu.Lock()
	now := s.now()
	var was string
	var retried int
	var version int
	restarted := false
	err := s.Store.Update(func(st *model.State) error {
		cur, err := gate(st, a, id)
		if err != nil {
			return err
		}
		if err := actionState(cur, resume); err != nil {
			return err
		}
		// Changed on a copy, so a refused write leaves the state as it was.
		rs := cloneRollouts(st.ClientRollouts)
		ro := findRollout(rs, id)
		version = ro.Version
		if resume {
			was = ro.PausedReason
			ro.Paused, ro.PausedReason, ro.PausedAt, ro.PausedBy = false, "", nil, ""
			keep := ro.Devices[:0:0]
			canary := false
			for _, e := range ro.Devices {
				if e.Status == model.RolloutFailed {
					retried++
					canary = canary || e.Canary
					continue
				}
				keep = append(keep, e)
			}
			ro.Devices = keep
			// A canary that failed has not proven the version: it is sent the
			// update again, and the soak starts over once it is done.
			if canary && ro.Phase != model.RolloutCanary {
				ro.Phase, ro.SoakFrom, ro.DoneAt = model.RolloutCanary, nil, nil
				restarted = true
			}
		} else {
			ro.Paused, ro.PausedReason, ro.PausedAt, ro.PausedBy = true, "paused by "+a.Email, ptr(now), a.Email
		}
		st.ClientRollouts = rs
		for _, sch := range st.TaskSchedules {
			if sch.System == model.SystemClientUpdate && sch.Rollout == id && !tasks.Done(st, sch) {
				sch.Paused, sch.PausedReason = !resume, ""
				if !resume {
					sch.PausedReason = "its automatic client update rollout is paused"
				}
				sch.Touch(now)
			}
		}
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if resume {
		s.Audit.Record(ctx, "client_update.rollout_resume", audit.Success, "client_rollout:"+id, map[string]any{
			"rollout_id": id, "client_version": version, "paused_reason": was, "retried": retried, "canaries_again": restarted})
		if err := s.Tick(ctx); err != nil {
			logx.L().ErrorContext(ctx, "Client update rollout not advanced after resume", logx.Event("client_update.rollout"), logx.Err(err))
		}
		return nil
	}
	s.Audit.Record(ctx, "client_update.rollout_pause", audit.Success, "client_rollout:"+id, map[string]any{
		"rollout_id": id, "client_version": version, "by": "admin", "reason": "paused by " + a.Email})
	return nil
}
