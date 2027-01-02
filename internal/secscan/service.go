package secscan

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

// JobName is the job that drops reports of deleted devices (CORE-10).
const JobName = "scan-retention"

// Service keeps security scan reports. Safe for concurrent use.
type Service struct {
	Store store.Store
	Audit *audit.Log
	Now   func() time.Time
	// OnMalware receives the confirmed detections of a report
	// (posture.Service.IngestScan, which applies the quarantine policy).
	OnMalware func(deviceID, runID string, threats []model.PostureThreat)
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

var errGone = errors.New("device gone")

// Ingest stores the report of a security.scan run that ran
// (tasks.Service.OnScan: never the output of another task). One that failed,
// timed out or was interrupted may still have reported: its findings count,
// its report never does as complete. A report that is refused as a whole is
// remembered, so the older result does not look current. The audit record
// and the logs hold counts only: findings name people, addresses and files.
func (s *Service) Ingest(deviceID, runID string, output []byte) {
	now := s.now()
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID})
	os, level, status, known := "", 0, "", false
	s.Store.View(func(st *model.State) {
		d, r := st.Devices[deviceID], st.TaskRuns[runID]
		if d == nil || r == nil {
			return
		}
		os, known = d.OS, true
		level, _ = strconv.Atoi(r.Params["level"])
		if r.Status != model.RunDone {
			status = r.Status
		}
	})
	if !known {
		return
	}
	rep, err := Parse(output, runID, os, level, now)
	if err != nil {
		logx.L().WarnContext(ctx, "Security scan report refused", logx.Event("device.scan"), logx.Err(err), slog.String("app.task.run_id", runID))
		s.Audit.Record(ctx, "device.scan", audit.Failure, "device:"+deviceID, map[string]any{"run_id": runID, "level": level, "run_status": status, "reason": err.Error()})
		countReport("refused")
		s.refused(ctx, deviceID, model.ScanRefusal{RunID: runID, At: now, Level: level, RunStatus: status, Reason: refusals[err]})
		return
	}
	rep.RunStatus = status
	threats := Threats(rep) // all of them, before the report is cut to what is stored
	var total, open Counts
	var expired int
	err = s.Store.Update(func(st *model.State) error {
		sc := record(st, deviceID)
		if sc == nil {
			return errGone
		}
		add(sc, rep)
		sum := StatusOf(sc, now)
		total, open, expired = sum.Counts, sum.NotRechecked, sum.Expired
		return nil
	})
	if errors.Is(err, errGone) {
		return
	}
	// Malware counts even when the report could not be stored.
	if len(threats) > 0 && s.OnMalware != nil {
		s.OnMalware(deviceID, runID, threats)
	}
	if err != nil {
		logx.L().ErrorContext(ctx, "Security scan report not stored", logx.Event("device.scan"), logx.Err(err), slog.String("app.task.run_id", runID))
		s.Audit.Record(ctx, "device.scan", audit.Failure, "device:"+deviceID, map[string]any{"run_id": runID, "level": level, "reason": "the report could not be stored"})
		countReport("error")
		return
	}
	c := CountsOf(rep)
	s.Audit.Record(ctx, "device.scan", audit.Success, "device:"+deviceID, map[string]any{"run_id": runID, "level": level, "complete": Complete(rep),
		"critical": c.Critical, "high": c.High, "medium": c.Medium, "low": c.Low, "info": c.Info,
		"areas_not_covered": Uncovered(rep), "dropped": len(rep.Dropped), "capped": rep.Capped, "run_status": status,
		"current": total.total(), "not_rechecked": open.total(), "expired": expired})
	countReport("stored")
	logx.L().InfoContext(ctx, "Security scan report stored", logx.Event("device.scan"), slog.String("app.task.run_id", runID),
		slog.Int("app.scan.level", level), slog.Int("app.scan.findings", c.total()), slog.Int("app.scan.dropped", len(rep.Dropped)))
}

// record is deviceID's scan record, made when missing; nil: no such device.
func record(st *model.State, deviceID string) *model.DeviceScan {
	if _, ok := st.Devices[deviceID]; !ok {
		return nil
	}
	sc := st.DeviceScans[deviceID]
	if sc == nil {
		sc = &model.DeviceScan{DeviceID: deviceID}
		st.DeviceScans[deviceID] = sc
	}
	return sc
}

func (s *Service) refused(ctx context.Context, deviceID string, r model.ScanRefusal) {
	err := s.Store.Update(func(st *model.State) error {
		sc := record(st, deviceID)
		if sc == nil {
			return errGone
		}
		sc.Refused = &r
		return nil
	})
	if err != nil && !errors.Is(err, errGone) {
		logx.L().ErrorContext(ctx, "Security scan refusal not stored", logx.Event("device.scan"), logx.Err(err), slog.String("app.task.run_id", r.RunID))
	}
}

func countReport(result string) {
	metrics.Default.Inc("remotehound_scan_reports_total", "Security scan reports received (ADR-0025) by result.", "result", result)
}

// FindingView is a finding with what the server knows about its check.
type FindingView struct {
	ID       string     `json:"id"`
	Area     string     `json:"area"`
	Severity string     `json:"severity"`
	Title    string     `json:"title"`
	Why      string     `json:"why"`
	Fix      string     `json:"fix"`
	Subject  string     `json:"subject"`
	Count    int        `json:"count,omitempty"`
	LastAt   *time.Time `json:"last_at,omitempty"`
	Status   string     `json:"status"` // new | existing | not_rechecked | resolved
	SeenAt   time.Time  `json:"seen_at"`
}

// CoverView is how one area went.
type CoverView struct {
	Area   string `json:"area"`
	Title  string `json:"title"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	Note   bool   `json:"note"` // a normal limit (notes): not a gap
}

// ReportView is the latest report.
type ReportView struct {
	RunID       string           `json:"run_id"`
	CollectedAt time.Time        `json:"collected_at"`
	StartedAt   *time.Time       `json:"started_at,omitempty"`
	Level       int              `json:"level"`
	RunStatus   string           `json:"run_status,omitempty"`
	WindowDays  int              `json:"window_days,omitempty"`
	Baseline    string           `json:"baseline,omitempty"`
	Findings    []FindingView    `json:"findings"`
	Coverage    []CoverView      `json:"coverage"`
	Tools       []model.ScanTool `json:"tools"`
	LynisIndex  *int             `json:"lynis_index,omitempty"`
	Files       *int64           `json:"files,omitempty"`
	Capped      bool             `json:"capped"`
	Ended       bool             `json:"ended"`
	Dropped     []string         `json:"dropped"`
}

// Summary is one report in the history.
type Summary struct {
	RunID       string    `json:"run_id"`
	CollectedAt time.Time `json:"collected_at"`
	Level       int       `json:"level"`
	State       string    `json:"state"` // ok | findings | incomplete
	Complete    bool      `json:"complete"`
	NotChecked  []string  `json:"not_checked,omitempty"` // areas skipped with a note
	Counts      Counts    `json:"counts"`
}

// View is GET /devices/{id}/scan.
type View struct {
	DeviceID   string             `json:"device_id"`
	State      string             `json:"state"` // none | ok | findings | incomplete
	Complete   bool               `json:"complete"`
	CheckedAt  *time.Time         `json:"checked_at,omitempty"`
	Level      int                `json:"level"`
	Counts     Counts             `json:"counts"`
	Findings   []FindingView      `json:"findings"` // current ones (current.go)
	Expired    int                `json:"expired"`
	ComparedAt *time.Time         `json:"compared_at,omitempty"`
	Refused    *model.ScanRefusal `json:"refused,omitempty"`
	Latest     *ReportView        `json:"latest"`
	Resolved   []FindingView      `json:"resolved"`
	History    []Summary          `json:"history"`
}

// Device answers for one device: 404 when the actor cannot see it (also in
// another group), 403 when they can but may not read scans.
func (s *Service) Device(a *authz.Actor, id string) (View, error) {
	var out View
	var err error
	s.Store.View(func(st *model.State) {
		d, ok := st.Devices[id]
		switch {
		case !ok || !authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: d.GroupID}):
			err = apierr.NotFound(apierr.CodeDeviceNotFound, "No device with that ID (or you cannot see it).")
		case !authz.Can(a, authz.DeviceScan, authz.Resource{GroupID: d.GroupID}):
			err = apierr.Forbidden("Only admins can see a device's security scan: findings name people, addresses and files.")
		default:
			out = viewOf(id, st.DeviceScans[id], s.now())
		}
	})
	return out, err
}

func viewOf(id string, sc *model.DeviceScan, now time.Time) View {
	v := View{DeviceID: id, State: "none", Findings: []FindingView{}, Resolved: []FindingView{}, History: []Summary{}}
	if sc == nil {
		return v
	}
	if sc.Refused != nil {
		r := *sc.Refused
		v.Refused = &r
	}
	if len(sc.Reports) == 0 {
		return v
	}
	for i := range sc.Reports {
		r := &sc.Reports[i]
		v.History = append(v.History, Summary{RunID: r.RunID, CollectedAt: r.CollectedAt, Level: r.Level, State: stateOf(r), Complete: Complete(r), NotChecked: notChecked(r), Counts: CountsOf(r)})
	}
	rep, st := &sc.Reports[0], StatusOf(sc, now)
	at := rep.CollectedAt
	v.CheckedAt, v.Level, v.Counts, v.Expired = &at, rep.Level, st.Counts, st.Expired
	v.Complete = st.Complete && sc.Refused == nil
	switch {
	case v.Counts.total() > 0:
		v.State = "findings"
	case !v.Complete:
		v.State = "incomplete"
	default:
		v.State = "ok"
	}
	if len(sc.Reports) > 1 {
		t := sc.Reports[1].CollectedAt
		v.ComparedAt = &t
	}
	v.Latest = &ReportView{RunID: rep.RunID, CollectedAt: at, StartedAt: rep.StartedAt, Level: rep.Level, RunStatus: rep.RunStatus, WindowDays: rep.WindowDays, Baseline: rep.Baseline,
		Findings: []FindingView{}, Coverage: []CoverView{}, Tools: append([]model.ScanTool{}, rep.Tools...),
		LynisIndex: rep.LynisIndex, Files: rep.Files, Capped: rep.Capped, Ended: rep.Ended, Dropped: append([]string{}, rep.Dropped...)}
	for _, c := range rep.Coverage {
		if a := areaOf(c.Area); a != nil {
			v.Latest.Coverage = append(v.Latest.Coverage, CoverView{Area: c.Area, Title: a.Title, Status: c.Status, Reason: c.Reason, Note: isNote(c)})
		}
	}
	for _, o := range current(sc, now) {
		status, latest := "not_rechecked", hasFinding(rep.Findings, &o.ScanFinding)
		switch {
		case latest && o.New:
			status = "new"
		case latest:
			status = "existing"
		}
		if f, ok := findingView(&o, status); ok {
			v.Findings = append(v.Findings, f)
			if latest {
				v.Latest.Findings = append(v.Latest.Findings, f)
			}
		}
	}
	for i := range sc.Resolved {
		if f, ok := findingView(&sc.Resolved[i], "resolved"); ok {
			v.Resolved = append(v.Resolved, f)
		}
	}
	return v
}

// findingView is false for a check a later release dropped.
func findingView(o *model.ScanOpen, status string) (FindingView, bool) {
	c := checkByID[o.ID]
	if c == nil {
		return FindingView{}, false
	}
	return FindingView{ID: o.ID, Area: c.Area, Severity: severityOf(&o.ScanFinding), Title: c.Title, Why: c.Why, Fix: c.Fix,
		Subject: o.Subject, Count: o.Count, LastAt: o.LastAt, Status: status, SeenAt: o.SeenAt}, true
}

// ToolView is an approved tool and whether Settings allows it.
type ToolView struct {
	Tool
	Allowed bool `json:"allowed"`
}

// CatalogView is GET /security-scan/catalog.
type CatalogView struct {
	DefaultLevel int        `json:"default_level"`
	Levels       []Level    `json:"levels"`
	Tools        []ToolView `json:"tools"`
}

// Catalog is the levels and the approved tools under set.
func Catalog(set *model.Settings) CatalogView {
	v := CatalogView{DefaultLevel: DefaultLevel(set), Levels: Levels}
	allowed := map[string]bool{}
	for _, id := range Allowed(set) {
		allowed[id] = true
	}
	for _, t := range Tools {
		v.Tools = append(v.Tools, ToolView{Tool: t, Allowed: allowed[t.ID]})
	}
	return v
}

// Prune drops the reports of deleted devices (the job; deleting a device
// already takes them with it).
func (s *Service) Prune(context.Context) error {
	err := s.Store.Update(func(st *model.State) error {
		changed := false
		for id := range st.DeviceScans {
			if _, ok := st.Devices[id]; !ok {
				delete(st.DeviceScans, id)
				changed = true
			}
		}
		if !changed {
			return store.ErrNoChange
		}
		return nil
	})
	if errors.Is(err, store.ErrNoChange) {
		return nil
	}
	return err
}
