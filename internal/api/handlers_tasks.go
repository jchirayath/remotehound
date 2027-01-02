package api

import (
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/stepup"
	"github.com/jchirayath/remotehound/internal/tasks"
)

// Device tasks (ADR-0007). tasks.read is group-scoped: runs and schedules of
// other groups are 404. Running needs tasks.run (admins; operators for
// catalog tasks on their groups when Settings allow), scripts need
// tasks.manage_scripts. The service audits every change.
//
// Step-up (ADR-0009): scheduling (including "run now"), retrying and resuming
// a task that can change a device, and adding a script or a script version,
// need passkey confirmation. The handler runs the service's checks first
// (Check*), so 403/404/422 come before the prompt; read-only catalog tasks
// (tasks.NeedsConfirmation) are exempt.

func (s *Server) operatorsRunTasks() bool {
	on := false
	s.Store.View(func(st *model.State) { on = st.Settings.TasksOperatorsRun })
	return on
}

func (s *Server) tasksOff(w http.ResponseWriter, r *http.Request) bool {
	if s.Tasks != nil {
		return false
	}
	s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeUnavailable, "Device tasks are not available on this server."))
	return true
}

// ---- views --------------------------------------------------------------------

type scheduleView struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Task           string            `json:"task"`
	Params         map[string]string `json:"params"`
	HasSecret      bool              `json:"has_secret"`
	ScriptID       string            `json:"script_id,omitempty"`
	ScriptVersion  int               `json:"script_version,omitempty"`
	ScriptSHA256   string            `json:"script_sha256,omitempty"`
	Target         model.TaskTarget  `json:"target"`
	TargetLabel    string            `json:"target_label"`
	When           model.TaskWhen    `json:"when"`
	Concurrency    int               `json:"concurrency"`
	StopFailurePct int               `json:"stop_failure_pct"`
	State          string            `json:"state"`
	PausedReason   string            `json:"paused_reason,omitempty"`
	NextRunAt      *time.Time        `json:"next_run_at"`
	LastRunAt      *time.Time        `json:"last_run_at"`
	Counts         map[string]int    `json:"counts"`
	CreatedBy      string            `json:"created_by"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
	// System: "health" for the schedule Settings keeps (ADR-0010); changed only there.
	System string `json:"system,omitempty"`
}

func toScheduleView(st *model.State, sch *model.TaskSchedule) scheduleView {
	v := scheduleView{ID: sch.ID, Name: sch.Name, Task: sch.Task, Params: sch.Params, HasSecret: sch.SealedSecret != "", System: sch.System,
		ScriptID: sch.ScriptID, ScriptVersion: sch.ScriptVersion, Target: sch.Target, TargetLabel: tasks.TargetLabel(st, sch.Target),
		When: sch.When, Concurrency: sch.Concurrency, StopFailurePct: sch.StopFailurePct, PausedReason: sch.PausedReason,
		NextRunAt: sch.NextRunAt, LastRunAt: sch.LastRunAt, Counts: map[string]int{}, CreatedAt: sch.CreatedAt, UpdatedAt: sch.UpdatedAt}
	if v.Params == nil {
		v.Params = map[string]string{}
	}
	if v.Name == "" {
		if d := tasks.Lookup(sch.Task); d != nil {
			v.Name = d.Title
		}
	}
	if u, ok := st.Users[sch.CreatedBy]; ok {
		v.CreatedBy = u.Email
	}
	if sc, ok := st.TaskScripts[sch.ScriptID]; ok && sch.ScriptVersion >= 1 && sch.ScriptVersion <= len(sc.Versions) {
		v.ScriptSHA256 = sc.Versions[sch.ScriptVersion-1].SHA256
	}
	switch {
	case tasks.Done(st, sch):
		v.State = "finished"
	case sch.Paused:
		v.State = "paused"
	default:
		v.State = "active"
	}
	for _, r := range st.TaskRuns {
		if r.ScheduleID == sch.ID {
			v.Counts[r.Status]++
		}
	}
	return v
}

type runView struct {
	ID              string            `json:"id"`
	ScheduleID      string            `json:"schedule_id"`
	ScheduleName    string            `json:"schedule_name"`
	Task            string            `json:"task"`
	Params          map[string]string `json:"params"`
	DeviceID        string            `json:"device_id"`
	DeviceName      string            `json:"device_name"`
	Status          string            `json:"status"`
	Reason          string            `json:"reason,omitempty"`
	ExitCode        *int              `json:"exit_code"`
	Deadline        time.Time         `json:"deadline"`
	CreatedAt       time.Time         `json:"created_at"`
	SentAt          *time.Time        `json:"sent_at"`
	FetchedAt       *time.Time        `json:"fetched_at"`
	FinishedAt      *time.Time        `json:"finished_at"`
	RetryOf         string            `json:"retry_of,omitempty"`
	HasOutput       bool              `json:"has_output"`
	Output          *string           `json:"output,omitempty"`
	OutputTruncated bool              `json:"output_truncated"`
	// Live status (open runs only): the run's time limit once fetched, whether
	// its device is connected now, since when it is not, and whether a
	// running run is past its limit with no result (probably hung).
	TimeoutSeconds     int        `json:"timeout_seconds"`
	DeviceOnline       *bool      `json:"device_online,omitempty"`
	DeviceOfflineSince *time.Time `json:"device_offline_since,omitempty"`
	OverTimeLimit      bool       `json:"over_time_limit"`
}

func (s *Server) toRunView(st *model.State, r *model.TaskRun) runView {
	v := runView{TimeoutSeconds: tasks.RunTimeout(r.Task, r.Params), ID: r.ID, ScheduleID: r.ScheduleID, Task: r.Task, Params: r.Params, DeviceID: r.DeviceID, DeviceName: r.DeviceID,
		Status: r.Status, Reason: r.Reason, ExitCode: r.ExitCode, Deadline: r.Deadline, CreatedAt: r.CreatedAt, SentAt: r.SentAt,
		FetchedAt: r.FetchedAt, FinishedAt: r.FinishedAt, RetryOf: r.RetryOf, HasOutput: r.HasOutput, OutputTruncated: r.Truncated}
	if v.Params == nil {
		v.Params = map[string]string{}
	}
	d, known := st.Devices[r.DeviceID]
	if known {
		v.DeviceName = d.Name
	}
	if !model.RunFinal(r.Status) && s.Tunnel != nil {
		on := s.Tunnel.Online(r.DeviceID)
		v.DeviceOnline = &on
		if !on {
			since := s.Tunnel.GoneAt(r.DeviceID)
			if since.IsZero() && known {
				since = d.LastSeenAt
			}
			if !since.IsZero() {
				v.DeviceOfflineSince = &since
			}
		}
		v.OverTimeLimit = r.Status == model.RunRunning && r.FetchedAt != nil &&
			time.Now().After(r.FetchedAt.Add(time.Duration(v.TimeoutSeconds)*time.Second))
	}
	if sch, ok := st.TaskSchedules[r.ScheduleID]; ok {
		v.ScheduleName = sch.Name
		if v.ScheduleName == "" {
			if d := tasks.Lookup(sch.Task); d != nil {
				v.ScheduleName = d.Title
			}
		}
	}
	return v
}

type scriptVersionView struct {
	Version    int       `json:"version"`
	SHA256     string    `json:"sha256"`
	Idempotent bool      `json:"idempotent"`
	Size       int       `json:"size"`
	CreatedAt  time.Time `json:"created_at"`
	CreatedBy  string    `json:"created_by"`
	Body       *string   `json:"body,omitempty"`
}

type scriptView struct {
	ID            string              `json:"id"`
	Name          string              `json:"name"`
	Description   string              `json:"description"`
	LatestVersion int                 `json:"latest_version"`
	Versions      []scriptVersionView `json:"versions"`
	CreatedAt     time.Time           `json:"created_at"`
}

func toScriptView(sc *model.TaskScript, bodies bool) scriptView {
	v := scriptView{ID: sc.ID, Name: sc.Name, Description: sc.Description, LatestVersion: len(sc.Versions), CreatedAt: sc.CreatedAt, Versions: []scriptVersionView{}}
	for _, ver := range sc.Versions {
		vv := scriptVersionView{Version: ver.Version, SHA256: ver.SHA256, Idempotent: ver.Idempotent, Size: len(ver.Body), CreatedAt: ver.CreatedAt, CreatedBy: ver.CreatedBy}
		if bodies {
			b := ver.Body
			vv.Body = &b
		}
		v.Versions = append(v.Versions, vv)
	}
	return v
}

// ---- catalog, preview ------------------------------------------------------------

func (s *Server) taskCatalog(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksRead) {
		return
	}
	writeJSON(w, http.StatusOK, tasks.Catalog, nil)
}

func (s *Server) taskPreview(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksRead) || s.tasksOff(w, r) {
		return
	}
	var in struct {
		Task     string           `json:"task"`
		ScriptID string           `json:"script_id"`
		Target   model.TaskTarget `json:"target"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	p, err := s.Tasks.Preview(authz.ActorFrom(r.Context()), in.Task, in.ScriptID, in.Target)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, p, nil)
}

// ---- schedules ---------------------------------------------------------------------

func (s *Server) listTaskSchedules(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksRead) {
		return
	}
	state := r.URL.Query().Get("state")
	if state != "" && state != "active" && state != "paused" && state != "finished" {
		s.fail(w, r, apierr.Validation([]apierr.FieldError{{Pointer: "/state", Code: "INVALID", Detail: "active, paused or finished."}}))
		return
	}
	a := authz.ActorFrom(r.Context())
	out := []scheduleView{}
	s.Store.View(func(st *model.State) {
		for _, sch := range st.TaskSchedules {
			if !tasks.ScheduleVisible(st, a, sch) {
				continue
			}
			v := toScheduleView(st, sch)
			if state == "" || v.State == state {
				out = append(out, v)
			}
		}
	})
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	writeJSON(w, http.StatusOK, out, &meta{Total: len(out)})
}

func (s *Server) getTaskSchedule(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksRead) {
		return
	}
	a := authz.ActorFrom(r.Context())
	var out *scheduleView
	s.Store.View(func(st *model.State) {
		if sch, ok := st.TaskSchedules[r.PathValue("id")]; ok && tasks.ScheduleVisible(st, a, sch) {
			v := toScheduleView(st, sch)
			out = &v
		}
	})
	if out == nil {
		s.fail(w, r, apierr.NotFound(apierr.CodeTaskNotFound, "No task schedule with that ID (or you cannot see it)."))
		return
	}
	writeJSON(w, http.StatusOK, out, nil)
}

func (s *Server) scheduleOut(w http.ResponseWriter, r *http.Request, status int, sch *model.TaskSchedule, err error) {
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var v scheduleView
	s.Store.View(func(st *model.State) { v = toScheduleView(st, sch) })
	writeJSON(w, status, v, nil)
}

func (s *Server) createTaskSchedule(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksRead) || s.tasksOff(w, r) {
		return
	}
	var in tasks.ScheduleInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	a := authz.ActorFrom(r.Context())
	// Every check first (403/404/422 come before any passkey prompt), then
	// step-up for tasks that can change a device (ADR-0009).
	def, err := s.Tasks.CheckSchedule(a, in, s.operatorsRunTasks())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if tasks.NeedsConfirmation(def) && !s.stepUp(w, r, stepup.ActTaskRun) {
		return
	}
	sch, err := s.Tasks.CreateSchedule(r.Context(), a, in, s.operatorsRunTasks())
	s.scheduleOut(w, r, http.StatusCreated, sch, err)
}

func (s *Server) pauseTaskSchedule(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksRead) || s.tasksOff(w, r) {
		return
	}
	sch, err := s.Tasks.Pause(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id"), s.operatorsRunTasks())
	s.scheduleOut(w, r, http.StatusOK, sch, err)
}

func (s *Server) resumeTaskSchedule(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksRead) || s.tasksOff(w, r) {
		return
	}
	a := authz.ActorFrom(r.Context())
	def, err := s.Tasks.CheckResume(a, r.PathValue("id"), s.operatorsRunTasks())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if tasks.NeedsConfirmation(def) && !s.stepUp(w, r, stepup.ActTaskRun) {
		return
	}
	sch, err := s.Tasks.Resume(r.Context(), a, r.PathValue("id"), s.operatorsRunTasks())
	s.scheduleOut(w, r, http.StatusOK, sch, err)
}

func (s *Server) deleteTaskSchedule(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksRead) || s.tasksOff(w, r) {
		return
	}
	if err := s.Tasks.Stop(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id"), s.operatorsRunTasks()); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- runs --------------------------------------------------------------------------

func (s *Server) listTaskRuns(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksRead) {
		return
	}
	q := r.URL.Query()
	devID, schID, status := q.Get("device_id"), q.Get("schedule_id"), q.Get("status")
	if len(devID) > 64 || len(schID) > 64 || len(status) > 32 {
		s.fail(w, r, apierr.Validation([]apierr.FieldError{{Pointer: "/", Code: "TOO_LONG", Detail: "Filter values are at most 64 characters."}}))
		return
	}
	a := authz.ActorFrom(r.Context())
	size, token := pageParams(r)
	var out []runView
	var next string
	var err error
	total := 0
	s.Store.View(func(st *model.State) {
		// Sorted, paged and turned into views inside View: the runs are the
		// live state's (no pointer outlives the read lock).
		var all []*model.TaskRun
		for _, run := range st.TaskRuns {
			if (devID != "" && run.DeviceID != devID) || (schID != "" && run.ScheduleID != schID) || (status != "" && run.Status != status) {
				continue
			}
			if !tasks.RunVisible(st, a, run) {
				continue
			}
			all = append(all, run)
		}
		sort.Slice(all, func(i, j int) bool {
			if !all[i].CreatedAt.Equal(all[j].CreatedAt) {
				return all[i].CreatedAt.After(all[j].CreatedAt)
			}
			return all[i].ID < all[j].ID
		})
		var page []*model.TaskRun
		if page, next, err = store.PageOf(all, func(r *model.TaskRun) string { return r.ID }, size, token); err != nil {
			return
		}
		out = make([]runView, 0, len(page))
		for _, run := range page {
			out = append(out, s.toRunView(st, run))
		}
		total = len(all)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out, &meta{NextPageToken: next, Total: total})
}

func (s *Server) getTaskRun(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksRead) {
		return
	}
	a := authz.ActorFrom(r.Context())
	var out *runView
	s.Store.View(func(st *model.State) {
		if run, ok := st.TaskRuns[r.PathValue("id")]; ok && tasks.RunVisible(st, a, run) {
			v := s.toRunView(st, run)
			out = &v
		}
	})
	if out == nil {
		s.fail(w, r, apierr.NotFound(apierr.CodeTaskNotFound, "No task run with that ID (or you cannot see it)."))
		return
	}
	// A custom script may print what its author put in it: its output is for
	// those who may read scripts (admins), like the script itself.
	if out.Task == "script" && !authz.Can(a, authz.TasksManageScripts, authz.Any) {
		hidden := "(The output of custom scripts is shown to admins only.)"
		out.Output = &hidden
		writeJSON(w, http.StatusOK, out, nil)
		return
	}
	// Log summaries (logs.errors) quote log lines, which may name people:
	// for those who may read logs (admins) only.
	if def := tasks.Lookup(out.Task); def != nil && def.AdminOutput && !authz.Can(a, authz.LogsRead, authz.Any) {
		hidden := "(The output of " + def.Title + " is shown to admins only: log entries may contain personal data.)"
		out.Output = &hidden
		writeJSON(w, http.StatusOK, out, nil)
		return
	}
	// A security scan's output has its own permission (ADR-0025).
	if out.Task == tasks.ScanTask && !authz.Can(a, authz.DeviceScan, authz.Any) {
		hidden := "(The output of a security scan is shown to admins only: it may contain personal data.)"
		out.Output = &hidden
		writeJSON(w, http.StatusOK, out, nil)
		return
	}
	if out.HasOutput && s.Tasks != nil {
		o := s.Tasks.Output(out.ID)
		out.Output = &o
	} else {
		empty := ""
		out.Output = &empty
	}
	writeJSON(w, http.StatusOK, out, nil)
}

func (s *Server) runOut(w http.ResponseWriter, r *http.Request, status int, run *model.TaskRun, err error) {
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var v runView
	s.Store.View(func(st *model.State) { v = s.toRunView(st, run) })
	writeJSON(w, status, v, nil)
}

func (s *Server) cancelTaskRun(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksRead) || s.tasksOff(w, r) {
		return
	}
	run, err := s.Tasks.Cancel(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id"), s.operatorsRunTasks())
	s.runOut(w, r, http.StatusOK, run, err)
}

func (s *Server) retryTaskRun(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksRead) || s.tasksOff(w, r) {
		return
	}
	a := authz.ActorFrom(r.Context())
	def, err := s.Tasks.CheckRetry(a, r.PathValue("id"), s.operatorsRunTasks())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if tasks.NeedsConfirmation(def) && !s.stepUp(w, r, stepup.ActTaskRun) {
		return
	}
	run, err := s.Tasks.Retry(r.Context(), a, r.PathValue("id"), s.operatorsRunTasks())
	s.runOut(w, r, http.StatusCreated, run, err)
}

// ---- scripts -----------------------------------------------------------------------

func (s *Server) listTaskScripts(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksManageScripts) {
		return
	}
	out := []scriptView{}
	s.Store.View(func(st *model.State) {
		for _, sc := range st.TaskScripts {
			out = append(out, toScriptView(sc, false))
		}
	})
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	writeJSON(w, http.StatusOK, out, &meta{Total: len(out)})
}

func (s *Server) getTaskScript(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksManageScripts) {
		return
	}
	var out *scriptView
	s.Store.View(func(st *model.State) {
		if sc, ok := st.TaskScripts[r.PathValue("id")]; ok {
			v := toScriptView(sc, true)
			out = &v
		}
	})
	if out == nil {
		s.fail(w, r, apierr.NotFound(apierr.CodeTaskNotFound, "No script with that ID."))
		return
	}
	writeJSON(w, http.StatusOK, out, nil)
}

func (s *Server) createTaskScript(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksManageScripts) || s.tasksOff(w, r) {
		return
	}
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Body        string `json:"body"`
	}
	if err := decodeLimit(r, &in, 200<<10); err != nil {
		s.fail(w, r, err)
		return
	}
	a := authz.ActorFrom(r.Context())
	if err := s.Tasks.CheckScript(a, in.Name, in.Description, in.Body); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.stepUp(w, r, stepup.ActTaskScript) {
		return
	}
	sc, err := s.Tasks.CreateScript(r.Context(), a, in.Name, in.Description, in.Body)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toScriptView(sc, true), nil)
}

func (s *Server) addTaskScriptVersion(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksManageScripts) || s.tasksOff(w, r) {
		return
	}
	var in struct {
		Body string `json:"body"`
	}
	if err := decodeLimit(r, &in, 200<<10); err != nil {
		s.fail(w, r, err)
		return
	}
	a := authz.ActorFrom(r.Context())
	if err := s.Tasks.CheckScriptVersion(a, r.PathValue("id"), in.Body); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.stepUp(w, r, stepup.ActTaskScript) {
		return
	}
	sc, err := s.Tasks.AddScriptVersion(r.Context(), a, r.PathValue("id"), in.Body)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toScriptView(sc, true), nil)
}

func (s *Server) deleteTaskScript(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksManageScripts) || s.tasksOff(w, r) {
		return
	}
	if err := s.Tasks.DeleteScript(r.Context(), r.PathValue("id")); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- saved sets --------------------------------------------------------------------

type setView struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	DeviceIDs []string  `json:"device_ids"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Server) listTaskSets(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksRead) {
		return
	}
	a := authz.ActorFrom(r.Context())
	out := []setView{}
	s.Store.View(func(st *model.State) {
		for _, set := range st.TaskSets {
			v := setView{ID: set.ID, Name: set.Name, DeviceIDs: []string{}, CreatedAt: set.CreatedAt}
			for _, id := range set.DeviceIDs {
				if d, ok := st.Devices[id]; ok && authz.Can(a, authz.TasksRead, authz.Resource{GroupID: d.GroupID}) {
					v.DeviceIDs = append(v.DeviceIDs, id)
				}
			}
			if len(v.DeviceIDs) > 0 || a.IsAdmin() {
				out = append(out, v)
			}
		}
	})
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	writeJSON(w, http.StatusOK, out, &meta{Total: len(out)})
}

func (s *Server) createTaskSet(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksRun) || s.tasksOff(w, r) {
		return
	}
	var in struct {
		Name      string   `json:"name"`
		DeviceIDs []string `json:"device_ids"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	set, err := s.Tasks.CreateSet(r.Context(), authz.ActorFrom(r.Context()), in.Name, in.DeviceIDs)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, setView{ID: set.ID, Name: set.Name, DeviceIDs: slices.Clone(set.DeviceIDs), CreatedAt: set.CreatedAt}, nil)
}

// deleteTaskSet: another group's set is 404 (the service checks tasks.run
// once the set is visible), so the gate here is only tasks.read.
func (s *Server) deleteTaskSet(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.TasksRead) || s.tasksOff(w, r) {
		return
	}
	if err := s.Tasks.DeleteSet(r.Context(), authz.ActorFrom(r.Context()), r.PathValue("id")); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- device level --------------------------------------------------------------------

func (s *Server) putDeviceTasks(w http.ResponseWriter, r *http.Request) {
	if s.tasksOff(w, r) {
		return
	}
	var in struct {
		Cap *string `json:"cap"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if in.Cap == nil {
		s.fail(w, r, apierr.Validation([]apierr.FieldError{{Pointer: "/cap", Code: "REQUIRED", Detail: "'' (no limit), catalog or off."}}))
		return
	}
	a := authz.ActorFrom(r.Context())
	if err := s.Tasks.SetCap(r.Context(), a, r.PathValue("id"), *in.Cap); err != nil {
		s.fail(w, r, err)
		return
	}
	d, err := s.Devices.Load(a, authz.DeviceRead, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	v := s.Devices.ToView(d)
	w.Header().Set("ETag", v.ETag)
	writeJSON(w, http.StatusOK, v, nil)
}
