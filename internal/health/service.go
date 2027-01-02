package health

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sort"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/tasks"
)

// JobName is the evaluation job (CORE-10).
const JobName = "health-evaluate"

// notifyQuiet: a device's rule goes to the notifier at most once a day.
const notifyQuiet = 24 * time.Hour

// Presence is what the service needs from the tunnel server.
type Presence interface {
	Online(deviceID string) bool
}

// Service is device health. Safe for concurrent use.
type Service struct {
	Store  store.Store
	Audit  *audit.Log
	Tunnel Presence // nil: every device offline
	Tasks  *tasks.Service
	Now    func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) online(id string) bool { return s.Tunnel != nil && s.Tunnel.Online(id) }

// Ingest stores a system.inventory result (tasks.Service.OnInventory). An
// output with no valid inventory line is logged and audited as a failure;
// nothing is stored.
func (s *Service) Ingest(deviceID, runID string, output []byte) {
	now := s.now()
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID})
	inv, err := Parse(output, runID, now)
	if err != nil {
		logx.L().WarnContext(ctx, "Device inventory refused", logx.Event("health.inventory"), logx.Err(err), slog.String("app.task.run_id", runID))
		s.Audit.Record(ctx, "device.inventory", audit.Failure, "device:"+deviceID, map[string]any{"run_id": runID, "reason": err.Error()})
		metrics.Default.Inc("remotehound_health_inventories_total", "Device inventories received (ADR-0010) by result.", "result", "refused")
		return
	}
	err = s.Store.Update(func(st *model.State) error {
		if _, ok := st.Devices[deviceID]; !ok {
			return errGone
		}
		h := st.DeviceHealth[deviceID]
		if h == nil {
			h = &model.DeviceHealth{DeviceID: deviceID}
			st.DeviceHealth[deviceID] = h
		}
		Record(h, *inv)
		return nil
	})
	if err != nil {
		return
	}
	s.Audit.Record(ctx, "device.inventory", audit.Success, "device:"+deviceID, map[string]any{"run_id": runID, "dropped": inv.Dropped, "probe_errors": inv.ProbeErrors})
	metrics.Default.Inc("remotehound_health_inventories_total", "Device inventories received (ADR-0010) by result.", "result", "stored")
}

var errGone = errors.New("device gone")

// DeviceReport is GET /devices/{id}/health: the report, the latest inventory
// facts and the history (newest first).
type DeviceReport struct {
	DeviceID string            `json:"device_id"`
	Report                     // embedded: status, issues, inventory state
	Latest   *model.Inventory  `json:"latest"`
	History  []model.Inventory `json:"history"`
}

// Device answers for one device the actor may read (404 otherwise, also
// across groups).
func (s *Service) Device(a *authz.Actor, id string) (DeviceReport, error) {
	var out DeviceReport
	found := false
	online := s.online(id)
	now := s.now()
	s.Store.View(func(st *model.State) {
		d, ok := st.Devices[id]
		if !ok || !authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: d.GroupID}) {
			return
		}
		found = true
		h := st.DeviceHealth[id]
		out = DeviceReport{DeviceID: id, Report: Evaluate(Input{Device: d, Health: h, Settings: st.Settings, Online: online, Now: now, CollectSince: CollectSince(st), Posture: st.DevicePosture[id], Scan: st.DeviceScans[id]}),
			History: []model.Inventory{}}
		if h != nil {
			if h.Latest != nil {
				l := *h.Latest
				out.Latest = &l
			}
			out.History = append(out.History, h.History...)
		}
	})
	if !found {
		return DeviceReport{}, apierr.NotFound(apierr.CodeDeviceNotFound, "No device with that ID (or you cannot see it).")
	}
	return out, nil
}

// TopIssue is one rule across the fleet.
type TopIssue struct {
	Rule    string `json:"rule"`
	Level   string `json:"level"` // the worst level seen for it
	Title   string `json:"title"` // an example title
	Devices int    `json:"devices"`
}

// Summary is GET /health/summary over the devices the actor can see.
type Summary struct {
	Devices        int            `json:"devices"`
	ByStatus       map[string]int `json:"by_status"`
	Inventory      map[string]int `json:"inventory"`
	TopIssues      []TopIssue     `json:"top_issues"`
	CollectEnabled bool           `json:"collect_enabled"`
	EvaluatedAt    time.Time      `json:"evaluated_at"`
}

// Summary counts active devices the actor can read by status, and the rules
// that hit most devices (worst first), at most five.
func (s *Service) Summary(a *authz.Actor) Summary {
	now := s.now()
	out := Summary{ByStatus: map[string]int{OK: 0, Info: 0, Warning: 0, Critical: 0},
		Inventory: map[string]int{InvFresh: 0, InvStale: 0, InvNone: 0, InvTasksOff: 0}, TopIssues: []TopIssue{}, EvaluatedAt: now}
	var ins []Input
	s.Store.View(func(st *model.State) {
		since := CollectSince(st)
		out.CollectEnabled = since != nil
		for _, d := range st.Devices {
			if d.Status != model.DeviceActive || !authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: d.GroupID}) {
				continue
			}
			ins = append(ins, Input{Device: d, Health: st.DeviceHealth[d.ID], Settings: st.Settings, Now: now, CollectSince: since, Posture: st.DevicePosture[d.ID], Scan: st.DeviceScans[d.ID]})
		}
		// Evaluate inside the read lock: the records are shared, not copies.
		top := map[string]*TopIssue{}
		for i := range ins {
			ins[i].Online = s.online(ins[i].Device.ID)
			r := Evaluate(ins[i])
			out.Devices++
			out.ByStatus[r.Status]++
			out.Inventory[r.Inventory]++
			for _, is := range r.Issues {
				t := top[is.Rule]
				if t == nil {
					t = &TopIssue{Rule: is.Rule, Level: is.Level, Title: is.Title}
					top[is.Rule] = t
				}
				t.Devices++
				if Rank(is.Level) > Rank(t.Level) {
					t.Level, t.Title = is.Level, is.Title
				}
			}
		}
		for _, t := range top {
			out.TopIssues = append(out.TopIssues, *t)
		}
	})
	sort.Slice(out.TopIssues, func(i, j int) bool {
		a, b := out.TopIssues[i], out.TopIssues[j]
		if Rank(a.Level) != Rank(b.Level) {
			return Rank(a.Level) > Rank(b.Level)
		}
		if a.Devices != b.Devices {
			return a.Devices > b.Devices
		}
		return a.Rule < b.Rule
	})
	if len(out.TopIssues) > 5 {
		out.TopIssues = out.TopIssues[:5]
	}
	return out
}

// SyncCollect applies the "collect health daily" Setting to the schedule
// (called after Settings changed it, and by the job; the Setting is read in
// the schedule's own transaction).
func (s *Service) SyncCollect(ctx context.Context, byUserID string) error {
	if s.Tasks == nil {
		return nil
	}
	return s.Tasks.EnsureHealthSchedule(ctx, byUserID)
}

// Evaluate is the job (every 15 minutes): keeps the collection schedule in
// line with Settings, drops records of deleted devices, and audits each
// device that newly entered critical on a rule (device.health_critical, at
// most once per device per rule per day) — the notifier turns those into
// the health digest.
func (s *Service) Evaluate(ctx context.Context) error {
	if err := s.SyncCollect(ctx, ""); err != nil {
		return err
	}
	now := s.now()
	type alert struct{ device, rule, level, title, reason string }
	var alerts []alert
	online := map[string]bool{}
	var ids []string
	s.Store.View(func(st *model.State) {
		for id := range st.Devices {
			ids = append(ids, id)
		}
	})
	for _, id := range ids {
		online[id] = s.online(id)
	}
	err := s.Store.Update(func(st *model.State) error {
		changed := false
		for id := range st.DeviceHealth {
			if _, ok := st.Devices[id]; !ok {
				delete(st.DeviceHealth, id)
				changed = true
			}
		}
		since := CollectSince(st)
		for id, d := range st.Devices {
			h := st.DeviceHealth[id]
			r := Evaluate(Input{Device: d, Health: h, Settings: st.Settings, Online: online[id], Now: now, CollectSince: since, Posture: st.DevicePosture[id], Scan: st.DeviceScans[id]})
			var crit []string
			for _, is := range r.Issues {
				if is.Level == Critical {
					crit = append(crit, is.Rule)
				}
			}
			slices.Sort(crit)
			if h == nil {
				if len(crit) == 0 {
					continue
				}
				h = &model.DeviceHealth{DeviceID: id}
				st.DeviceHealth[id] = h
			}
			for _, is := range r.Issues {
				if is.Level != Critical || slices.Contains(h.Critical, is.Rule) {
					continue
				}
				if t, ok := h.Notified[is.Rule]; ok && now.Sub(t) < notifyQuiet {
					continue
				}
				if h.Notified == nil {
					h.Notified = map[string]time.Time{}
				}
				h.Notified[is.Rule] = now
				alerts = append(alerts, alert{id, is.Rule, is.Level, is.Title, is.Reason})
				changed = true
			}
			for rule, t := range h.Notified {
				if now.Sub(t) > 2*notifyQuiet {
					delete(h.Notified, rule)
					changed = true
				}
			}
			if !slices.Equal(h.Critical, crit) {
				h.Critical = crit
				changed = true
			}
		}
		if !changed {
			return store.ErrNoChange
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, a := range alerts {
		actx := logx.WithScope(ctx, logx.Scope{DeviceID: a.device})
		s.Audit.Record(actx, "device.health_critical", audit.Success, "device:"+a.device, map[string]any{"device_id": a.device, "rule": a.rule, "title": a.title, "reason": a.reason})
	}
	if len(alerts) > 0 {
		metrics.Default.Add("remotehound_health_critical_total", "Devices that newly entered critical on a health rule (ADR-0010).", float64(len(alerts)))
	}
	return nil
}
