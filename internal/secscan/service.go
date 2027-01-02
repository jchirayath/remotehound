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

// Ingest stores the report of a finished security.scan run
// (tasks.Service.OnScan: never the output of another task). The audit record
// and the logs hold counts only: findings name people, addresses and files.
func (s *Service) Ingest(deviceID, runID string, output []byte) {
	now := s.now()
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID})
	os, level, known := "", 0, false
	s.Store.View(func(st *model.State) {
		d, r := st.Devices[deviceID], st.TaskRuns[runID]
		if d == nil || r == nil {
			return
		}
		os, known = d.OS, true
		level, _ = strconv.Atoi(r.Params["level"])
	})
	if !known {
		return
	}
	rep, err := Parse(output, runID, os, level, now)
	if err != nil {
		logx.L().WarnContext(ctx, "Security scan report refused", logx.Event("device.scan"), logx.Err(err), slog.String("app.task.run_id", runID))
		s.Audit.Record(ctx, "device.scan", audit.Failure, "device:"+deviceID, map[string]any{"run_id": runID, "level": level, "reason": err.Error()})
		countReport("refused")
		return
	}
	err = s.Store.Update(func(st *model.State) error {
		if _, ok := st.Devices[deviceID]; !ok {
			return errGone
		}
		sc := st.DeviceScans[deviceID]
		if sc == nil {
			sc = &model.DeviceScan{DeviceID: deviceID}
			st.DeviceScans[deviceID] = sc
		}
		sc.Reports = append([]model.ScanReport{*rep}, sc.Reports...)
		if len(sc.Reports) > model.ScanHistoryMax {
			sc.Reports = sc.Reports[:model.ScanHistoryMax]
		}
		return nil
	})
	if errors.Is(err, errGone) {
		return
	}
	// Malware counts even when the report could not be stored.
	if ts := Threats(rep); len(ts) > 0 && s.OnMalware != nil {
		s.OnMalware(deviceID, runID, ts)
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
		"areas_not_covered": Uncovered(rep), "dropped": len(rep.Dropped)})
	countReport("stored")
	logx.L().InfoContext(ctx, "Security scan report stored", logx.Event("device.scan"), slog.String("app.task.run_id", runID),
		slog.Int("app.scan.level", level), slog.Int("app.scan.findings", c.total()), slog.Int("app.scan.dropped", len(rep.Dropped)))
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
	Status   string     `json:"status"` // new | existing | resolved
}

// CoverView is how one area went.
type CoverView struct {
	Area   string `json:"area"`
	Title  string `json:"title"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// ReportView is the latest report.
type ReportView struct {
	RunID       string           `json:"run_id"`
	CollectedAt time.Time        `json:"collected_at"`
	StartedAt   *time.Time       `json:"started_at,omitempty"`
	Level       int              `json:"level"`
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
	Counts      Counts    `json:"counts"`
}

// View is GET /devices/{id}/scan.
type View struct {
	DeviceID   string        `json:"device_id"`
	State      string        `json:"state"` // none | ok | findings | incomplete
	Complete   bool          `json:"complete"`
	CheckedAt  *time.Time    `json:"checked_at,omitempty"`
	Level      int           `json:"level"`
	Counts     Counts        `json:"counts"`
	ComparedAt *time.Time    `json:"compared_at,omitempty"`
	Latest     *ReportView   `json:"latest"`
	Resolved   []FindingView `json:"resolved"`
	History    []Summary     `json:"history"`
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
			out = viewOf(id, st.DeviceScans[id])
		}
	})
	return out, err
}

func viewOf(id string, sc *model.DeviceScan) View {
	v := View{DeviceID: id, State: "none", Resolved: []FindingView{}, History: []Summary{}}
	if sc == nil || len(sc.Reports) == 0 {
		return v
	}
	for i := range sc.Reports {
		r := &sc.Reports[i]
		v.History = append(v.History, Summary{RunID: r.RunID, CollectedAt: r.CollectedAt, Level: r.Level, State: stateOf(r), Complete: Complete(r), Counts: CountsOf(r)})
	}
	rep, prev, h := &sc.Reports[0], previous(sc.Reports), v.History[0]
	at := rep.CollectedAt
	v.State, v.Complete, v.CheckedAt, v.Level, v.Counts = h.State, h.Complete, &at, rep.Level, h.Counts
	if prev != nil {
		t := prev.CollectedAt
		v.ComparedAt = &t
	}
	l := &ReportView{RunID: rep.RunID, CollectedAt: at, StartedAt: rep.StartedAt, Level: rep.Level, WindowDays: rep.WindowDays, Baseline: rep.Baseline,
		Coverage: []CoverView{}, Tools: append([]model.ScanTool{}, rep.Tools...),
		LynisIndex: rep.LynisIndex, Files: rep.Files, Capped: rep.Capped, Ended: rep.Ended, Dropped: append([]string{}, rep.Dropped...)}
	l.Findings = findingViews(rep.Findings, func(f *model.ScanFinding) string {
		if prev != nil && hasFinding(prev.Findings, f) {
			return "existing"
		}
		return "new"
	})
	for _, c := range rep.Coverage {
		if a := areaOf(c.Area); a != nil {
			l.Coverage = append(l.Coverage, CoverView{Area: c.Area, Title: a.Title, Status: c.Status, Reason: c.Reason})
		}
	}
	v.Latest = l
	v.Resolved = findingViews(resolved(rep, prev), func(*model.ScanFinding) string { return "resolved" })
	return v
}

func findingViews(fs []model.ScanFinding, status func(*model.ScanFinding) string) []FindingView {
	out := make([]FindingView, 0, len(fs))
	for i := range fs {
		f := &fs[i]
		c := checkByID[f.ID]
		if c == nil {
			continue // a check a later release dropped
		}
		out = append(out, FindingView{ID: f.ID, Area: c.Area, Severity: severityOf(f), Title: c.Title, Why: c.Why, Fix: c.Fix,
			Subject: f.Subject, Count: f.Count, LastAt: f.LastAt, Status: status(f)})
	}
	return out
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
