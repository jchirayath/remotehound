package posture

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

// Service is device posture. Safe for concurrent use.
type Service struct {
	Store store.Store
	Audit *audit.Log
	Tasks Scheduler // nil: no schedule (tests)
	Now   func() time.Time
	// OnAtRisk, when set, runs after a device entered at_risk (outside the
	// store lock), e.g. to end its open sessions. Optional.
	OnAtRisk func(deviceID string)
	// OnClear, when set, runs in the same store update as a Clear
	// (secscan.MalwareCleared). Optional.
	OnClear func(st *model.State, deviceID string, now time.Time)
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

var errGone = errors.New("device gone")

// Ingest stores a security.posture result (tasks.Service.OnPosture: only
// the output of a security.posture run, never a line another task printed).
// An output with no valid line is audited as a failure and nothing is stored.
func (s *Service) Ingest(deviceID, runID string, output []byte) {
	now := s.now()
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID})
	rep, err := Parse(output, runID, now)
	if err != nil {
		logx.L().WarnContext(ctx, "Device posture refused", logx.Event("device.posture"), logx.Err(err), slog.String("app.task.run_id", runID))
		s.Audit.Record(ctx, "device.posture", audit.Failure, "device:"+deviceID, map[string]any{"run_id": runID, "reason": err.Error()})
		metrics.Default.Inc("remotehound_posture_reports_total", "Device posture reports received (ADR-0015) by result.", "result", "refused")
		return
	}
	var added []model.PostureFinding
	var entered bool
	err = s.Store.Update(func(st *model.State) error {
		if _, ok := st.Devices[deviceID]; !ok {
			return errGone
		}
		p := st.DevicePosture[deviceID]
		if p == nil {
			p = &model.DevicePosture{DeviceID: deviceID}
			st.DevicePosture[deviceID] = p
		}
		added, entered = Record(p, *rep, st.Settings, now)
		return nil
	})
	if err != nil {
		return
	}
	s.Audit.Record(ctx, "device.posture", audit.Success, "device:"+deviceID, map[string]any{"run_id": runID, "dropped": rep.Dropped,
		"probe_errors": rep.ProbeErrors, "findings": findingNames(added)})
	metrics.Default.Inc("remotehound_posture_reports_total", "Device posture reports received (ADR-0015) by result.", "result", "stored")
	if entered {
		s.atRisk(ctx, deviceID, "system", runID, added)
	}
}

// IngestScan takes the confirmed detections of a security.scan report
// (secscan.Service.OnMalware). It can put the device at risk, by the same
// policy, ignore list and acknowledgments as a posture report, and never
// clears anything.
func (s *Service) IngestScan(deviceID, runID string, threats []model.PostureThreat) {
	now := s.now()
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID})
	var added []model.PostureFinding
	var entered bool
	err := s.Store.Update(func(st *model.State) error {
		if _, ok := st.Devices[deviceID]; !ok {
			return errGone
		}
		p := st.DevicePosture[deviceID]
		if p == nil {
			p = &model.DevicePosture{DeviceID: deviceID}
		}
		added, entered = RecordScan(p, threats, st.Settings, now)
		if len(added) == 0 {
			return store.ErrNoChange
		}
		st.DevicePosture[deviceID] = p
		return nil
	})
	if errors.Is(err, errGone) || errors.Is(err, store.ErrNoChange) {
		return
	}
	if err != nil {
		logx.L().ErrorContext(ctx, "Scan detections not applied", logx.Event("device.posture"), logx.Err(err), slog.String("app.task.run_id", runID))
		return
	}
	if entered {
		s.atRisk(ctx, deviceID, "system", runID, added)
		return
	}
	// Already at risk: nothing changes and no email goes out, but what was
	// found now is on record.
	logx.L().WarnContext(ctx, "New detections on a device at risk", logx.Event("device.posture_at_risk"), slog.Any("app.findings", findingNames(added)))
	s.Audit.Record(ctx, "device.posture_at_risk", audit.Success, "device:"+deviceID, map[string]any{"device_id": deviceID, "by": "system",
		"run_id": runID, "findings": findingNames(added), "already": true})
}

func (s *Service) atRisk(ctx context.Context, deviceID, by, runID string, fs []model.PostureFinding) {
	logx.L().WarnContext(ctx, "Device at risk", logx.Event("device.posture_at_risk"), slog.String("app.by", by), slog.Any("app.findings", findingNames(fs)))
	s.Audit.Record(ctx, "device.posture_at_risk", audit.Success, "device:"+deviceID, map[string]any{"device_id": deviceID, "by": by,
		"run_id": runID, "findings": findingNames(fs)})
	metrics.Default.Inc("remotehound_posture_at_risk_total", "Devices that entered at risk (ADR-0015) by cause.", "by", byKind(by))
	if s.OnAtRisk != nil {
		s.OnAtRisk(deviceID)
	}
}

func byKind(by string) string {
	if by == "system" {
		return "system"
	}
	return "admin"
}

// findingNames: "source:name (state)" per detection, the reason otherwise. At
// most maxNames, then "+N more": it goes into audit records, logs and email.
func findingNames(fs []model.PostureFinding) []string {
	out, more := []string{}, 0
	for _, f := range fs {
		if f.Reason == ReasonMore {
			more += len(f.More)
		} else if len(out) >= maxNames {
			more++
		} else if f.Threat != nil {
			out = append(out, f.Threat.Source+":"+f.Threat.Name+" ("+f.Threat.State+")")
		} else {
			out = append(out, f.Reason)
		}
	}
	if more > 0 {
		out = append(out, "+"+strconv.Itoa(more)+" more")
	}
	return out
}

// View is GET /devices/{id}/posture and the posture part of a device.
type View struct {
	DeviceID  string                 `json:"device_id"`
	State     string                 `json:"state"` // at_risk | incomplete | ok | unknown (as Brief)
	AtRisk    bool                   `json:"at_risk"`
	Since     *time.Time             `json:"since,omitempty"`
	CheckedAt *time.Time             `json:"checked_at,omitempty"`
	Findings  []model.PostureFinding `json:"findings"`
	ClearedAt *time.Time             `json:"cleared_at,omitempty"`
	ClearedBy string                 `json:"cleared_by,omitempty"`
	Latest    *model.PostureReport   `json:"latest"`
	History   []model.PostureReport  `json:"history"`
}

// Brief is the posture summary on every device view and the list filter.
type Brief struct {
	State     string     `json:"state"` // at_risk | incomplete | ok | unknown
	Since     *time.Time `json:"since,omitempty"`
	CheckedAt *time.Time `json:"checked_at,omitempty"`
}

// BriefOf summarizes p (nil: never reported). incomplete: the latest report
// could not read the machine's detections (Incomplete), so it cannot say
// "no threats reported".
func BriefOf(p *model.DevicePosture) Brief {
	switch {
	case p != nil && p.State == model.PostureAtRisk:
		b := Brief{State: "at_risk", Since: p.Since}
		if p.Latest != nil {
			t := p.Latest.CollectedAt
			b.CheckedAt = &t
		}
		return b
	case p != nil && p.Latest != nil:
		t := p.Latest.CollectedAt
		if len(Incomplete(p.Latest)) > 0 {
			return Brief{State: "incomplete", CheckedAt: &t}
		}
		return Brief{State: "ok", CheckedAt: &t}
	}
	return Brief{State: "unknown"}
}

// Device answers for one device the actor may read (404 otherwise).
func (s *Service) Device(a *authz.Actor, id string) (View, error) {
	var out View
	found := false
	s.Store.View(func(st *model.State) {
		d, ok := st.Devices[id]
		if !ok || !authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: d.GroupID}) {
			return
		}
		found = true
		out = viewOf(id, st.DevicePosture[id])
	})
	if !found {
		return View{}, notFound()
	}
	return out, nil
}

func viewOf(id string, p *model.DevicePosture) View {
	b := BriefOf(p)
	v := View{DeviceID: id, State: b.State, AtRisk: b.State == "at_risk", Since: b.Since, CheckedAt: b.CheckedAt,
		Findings: []model.PostureFinding{}, History: []model.PostureReport{}}
	if p == nil {
		return v
	}
	v.Findings = append(v.Findings, p.Findings...)
	v.ClearedAt, v.ClearedBy = p.ClearedAt, p.ClearedBy
	if p.Latest != nil {
		l := *p.Latest
		v.Latest = &l
	}
	v.History = append(v.History, p.History...)
	return v
}

// ErrNotAtRisk: Clear on a device that is not quarantined.
func ErrNotAtRisk() error {
	return apierr.Conflict(apierr.CodeNotAtRisk, "This device is not at risk.")
}

func notFound() error {
	return apierr.NotFound(apierr.CodeDeviceNotFound, "No device with that ID (or you cannot see it).")
}

// CheckNote: 1–500 characters, no control characters.
func CheckNote(note string, required bool) (string, error) {
	note = strings.TrimSpace(note)
	if required && note == "" || utf8.RuneCountInString(note) > 500 || strings.ContainsFunc(note, func(r rune) bool { return r < 0x20 && r != '\n' }) {
		return "", apierr.BadRequest(apierr.CodeValidation, "A note of 1 to 500 characters: why this is safe to clear.")
	}
	return note, nil
}

// gate finds d for a posture action: 404 when the actor cannot read it
// (also across groups), 403 when they can but may not act on posture.
func gate(st *model.State, a *authz.Actor, id string) (*model.Device, error) {
	d, ok := st.Devices[id]
	if !ok || !authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: d.GroupID}) {
		return nil, notFound()
	}
	if !authz.Can(a, authz.DevicePosture, authz.Resource{GroupID: d.GroupID}) {
		return nil, apierr.Forbidden("Only admins can clear or mark a device's security posture.")
	}
	return d, nil
}

// Clear lifts d's quarantine (admins; the caller confirmed a passkey) and
// acknowledges its findings. Audited device.posture_clear once, with the
// note and the findings acknowledged. Clearing a device that is not at risk
// is a 409.
func (s *Service) Clear(ctx context.Context, a *authz.Actor, id, note string) (View, error) {
	note, err := CheckNote(note, true)
	if err != nil {
		return View{}, err
	}
	var out View
	var acked []model.PostureFinding
	err = s.Store.Update(func(st *model.State) error {
		if _, err := gate(st, a, id); err != nil {
			return err
		}
		p := st.DevicePosture[id]
		if p == nil || p.State != model.PostureAtRisk {
			return ErrNotAtRisk()
		}
		now := s.now()
		acked = Clear(p, a.UserID, now)
		if s.OnClear != nil {
			s.OnClear(st, id, now)
		}
		out = viewOf(id, p)
		return nil
	})
	if err != nil {
		return View{}, err
	}
	s.Audit.Record(ctx, "device.posture_clear", audit.Success, "device:"+id, map[string]any{"device_id": id, "note": note, "acknowledged": findingNames(acked)})
	return out, nil
}

// Quarantine marks d at risk by hand (admins). Audited
// device.posture_at_risk with by = the admin. Marking a device already at
// risk adds the note as another finding.
func (s *Service) Quarantine(ctx context.Context, a *authz.Actor, id, note string) (View, error) {
	note, err := CheckNote(note, false)
	if err != nil {
		return View{}, err
	}
	var out View
	var entered bool
	var f model.PostureFinding
	err = s.Store.Update(func(st *model.State) error {
		if _, err := gate(st, a, id); err != nil {
			return err
		}
		p := st.DevicePosture[id]
		if p == nil {
			p = &model.DevicePosture{DeviceID: id}
			st.DevicePosture[id] = p
		}
		entered = Mark(p, ReasonManual, note, s.now())
		f = p.Findings[len(p.Findings)-1]
		out = viewOf(id, p)
		return nil
	})
	if err != nil {
		return View{}, err
	}
	if entered {
		s.atRisk(logx.WithScope(ctx, logx.Scope{DeviceID: id}), id, a.UserID, "", []model.PostureFinding{f})
	} else {
		s.Audit.Record(ctx, "device.posture_at_risk", audit.Success, "device:"+id, map[string]any{"device_id": id, "by": a.UserID, "findings": []string{ReasonManual}, "already": true})
	}
	return out, nil
}

// Prune drops records of deleted devices (the posture job).
func (s *Service) Prune() {
	_ = s.Store.Update(func(st *model.State) error {
		changed := false
		for id := range st.DevicePosture {
			if _, ok := st.Devices[id]; !ok {
				delete(st.DevicePosture, id)
				changed = true
			}
		}
		if !changed {
			return store.ErrNoChange
		}
		return nil
	})
}

// JobName is the posture job (CORE-10).
const JobName = "posture-sync"

// Scheduler keeps the posture schedule in line with Settings
// (tasks.Service.EnsurePostureSchedule).
type Scheduler interface {
	EnsurePostureSchedule(ctx context.Context, byUserID string) error
}

// Sync is the job (every 15 minutes), also run after Settings changed the
// posture schedule: keeps the schedule in line and drops records of deleted
// devices.
func (s *Service) Sync(ctx context.Context) error {
	s.Prune()
	if s.Tasks == nil {
		return nil
	}
	return s.Tasks.EnsurePostureSchedule(ctx, "")
}

// SyncSchedule applies the posture Settings to the schedule now (after a
// Settings change; byUserID is who changed them, shown on the schedule).
func (s *Service) SyncSchedule(ctx context.Context, byUserID string) error {
	if s.Tasks == nil {
		return nil
	}
	return s.Tasks.EnsurePostureSchedule(ctx, byUserID)
}
