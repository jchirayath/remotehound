package tasks

// @feature:tasks

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
)

// countingStore counts Update calls: each one deep-copies the whole state
// (FileStore.Update clones before running fn), which an idle tick must avoid.
type countingStore struct {
	store.Store
	updates atomic.Int32
}

func (c *countingStore) Update(fn func(*model.State) error) error {
	c.updates.Add(1)
	return c.Store.Update(fn)
}

type fakeSealer struct{}

func (fakeSealer) Seal(plain, aad string) (string, error) { return "sealed:" + plain, nil }
func (fakeSealer) Open(sealed, aad string) (string, error) {
	return sealed[len("sealed:"):], nil
}

var tickNow = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

func tp(t time.Time) *time.Time { return &t }

// idleState: everything a busy server holds between occurrences, none of
// which Tick has anything to do about at tickNow.
func idleState(st *model.State) {
	meta := func(id string) model.Meta {
		return model.Meta{ID: id, CreatedAt: tickNow.Add(-time.Hour), UpdatedAt: tickNow.Add(-time.Hour), Version: 1}
	}
	st.Users["usr_admin"] = &model.User{Meta: meta("usr_admin"), Email: "a@example.com", Role: model.RoleAdmin}
	st.Groups["grp_1"] = &model.Group{Meta: meta("grp_1"), Name: "Ops"}
	st.Devices["dev_1"] = &model.Device{Meta: meta("dev_1"), Name: "one", GroupID: "grp_1", OS: "linux"}
	daily := model.TaskWhen{Kind: "daily", TimeOfDay: "03:00", Timezone: "UTC", WindowMinutes: 120}
	target := model.TaskTarget{DeviceIDs: []string{"dev_1"}}
	params := map[string]string{"on": "ac", "sleep_minutes": "15"}
	// A recurring schedule whose next occurrence is tomorrow.
	st.TaskSchedules["tsk_future"] = &model.TaskSchedule{Meta: meta("tsk_future"), Name: "future", Task: "power.set", Params: params,
		Target: target, When: daily, CreatedBy: "usr_admin", NextRunAt: tp(tickNow.Add(15 * time.Hour)), StopFailurePct: 50}
	// A paused schedule that would be due (paused: nothing to do), made by a
	// user who no longer exists (paused: revalidation skips it).
	st.TaskSchedules["tsk_paused"] = &model.TaskSchedule{Meta: meta("tsk_paused"), Name: "paused", Task: "power.set", Params: params,
		Target: target, When: daily, CreatedBy: "usr_gone", Paused: true, NextRunAt: tp(tickNow.Add(-time.Minute))}
	// A finished one-time schedule whose run ended.
	st.TaskSchedules["tsk_done"] = &model.TaskSchedule{Meta: meta("tsk_done"), Name: "done", Task: "power.set", Params: params,
		Target: target, When: model.TaskWhen{Kind: "once", WindowMinutes: 60}, CreatedBy: "usr_gone", Finished: true}
	occ := tickNow.Add(-30 * time.Minute)
	run := func(id, sch, status string) *model.TaskRun {
		r := &model.TaskRun{Meta: meta(id), ScheduleID: sch, DeviceID: "dev_1", GroupID: "grp_1", Task: "power.set", Params: params,
			Status: status, Occurrence: occ, Deadline: occ.Add(2 * time.Hour)}
		st.TaskRuns[id] = r
		return r
	}
	run("run_pending", "tsk_future", model.RunPending) // waiting, window open
	run("run_sent", "tsk_future", model.RunSent).SentAt = tp(tickNow.Add(-time.Minute))
	run("run_running", "tsk_future", model.RunRunning).FetchedAt = tp(tickNow.Add(-10 * time.Minute)) // within its time limit
	run("run_failed", "tsk_future", model.RunFailed).FinishedAt = tp(tickNow)                         // 1 of 1 finished failed, but 4 ran: not judged yet
	run("run_done", "tsk_done", model.RunDone).FinishedAt = tp(tickNow.Add(-time.Hour))
}

type tickFixture struct {
	svc    *Service
	cs     *countingStore
	events *[]string
}

func newTickFixture(t *testing.T, mutate func(st *model.State)) tickFixture {
	t.Helper()
	fs, err := store.Open(t.TempDir(), func(st *model.State) {
		idleState(st)
		if mutate != nil {
			mutate(st)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	aud, err := audit.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })
	events := &[]string{}
	aud.Subscribe(func(e audit.Event) { *events = append(*events, e.Event+" "+e.Resource) })
	cs := &countingStore{Store: fs}
	return tickFixture{svc: &Service{Store: cs, Audit: aud, Secrets: fakeSealer{}, Now: func() time.Time { return tickNow }}, cs: cs, events: events}
}

func (f tickFixture) tick(t *testing.T) {
	t.Helper()
	if err := f.svc.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (f tickFixture) view(fn func(st *model.State)) { f.svc.Store.View(fn) }

// An idle tick (the 30 s job with nothing due) neither copies the state nor
// takes the write lock: no Update at all.
func TestIdleTickDoesNoUpdate(t *testing.T) {
	f := newTickFixture(t, nil)
	f.tick(t)
	f.tick(t)
	if n := f.cs.updates.Load(); n != 0 {
		t.Fatalf("idle tick called Update %d times, want 0", n)
	}
	if len(*f.events) != 0 {
		t.Fatalf("idle tick audited %v", *f.events)
	}
}

// Every duty of Tick still fires past the idle check, and its audit events
// are recorded after the write.
func TestTickDutiesStillFire(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(st *model.State)
		check  func(t *testing.T, st *model.State)
		event  string // an audit record expected ("" none)
	}{
		{"a due occurrence makes runs", func(st *model.State) {
			st.TaskSchedules["tsk_future"].NextRunAt = tp(tickNow.Add(-time.Minute))
		}, func(t *testing.T, st *model.State) {
			sch := st.TaskSchedules["tsk_future"]
			if sch.LastRunAt == nil || !sch.NextRunAt.After(tickNow) {
				t.Fatalf("occurrence not taken: last %v next %v", sch.LastRunAt, sch.NextRunAt)
			}
			if len(st.TaskRuns) != 6 {
				t.Fatalf("runs %d, want a new one", len(st.TaskRuns))
			}
		}, ""},
		{"a missed one-time schedule finishes and drops its password", func(st *model.State) {
			sch := st.TaskSchedules["tsk_future"]
			sch.When = model.TaskWhen{Kind: "once", WindowMinutes: 60}
			sch.NextRunAt, sch.SealedSecret = tp(tickNow.Add(-48*time.Hour)), "sealed:pw"
		}, func(t *testing.T, st *model.State) {
			sch := st.TaskSchedules["tsk_future"]
			if !sch.Finished || sch.SealedSecret != "" || sch.NextRunAt != nil {
				t.Fatalf("missed once: finished %v secret %q next %v", sch.Finished, sch.SealedSecret, sch.NextRunAt)
			}
			if len(st.TaskRuns) != 5 {
				t.Fatalf("a run was made for a window that passed")
			}
		}, ""},
		{"a waiting run whose window passed is missed", func(st *model.State) {
			st.TaskRuns["run_pending"].Deadline = tickNow.Add(-time.Second)
		}, func(t *testing.T, st *model.State) {
			if r := st.TaskRuns["run_pending"]; r.Status != model.RunMissed {
				t.Fatalf("status %s", r.Status)
			}
		}, ""},
		{"a sent run whose window passed is missed", func(st *model.State) {
			st.TaskRuns["run_sent"].Deadline = tickNow.Add(-time.Second)
		}, func(t *testing.T, st *model.State) {
			if r := st.TaskRuns["run_sent"]; r.Status != model.RunMissed {
				t.Fatalf("status %s", r.Status)
			}
		}, ""},
		{"a schedule whose creator left is paused", func(st *model.State) {
			delete(st.Users, "usr_admin")
		}, func(t *testing.T, st *model.State) {
			if sch := st.TaskSchedules["tsk_future"]; !sch.Paused {
				t.Fatal("not paused")
			}
		}, "task.schedule_paused task:tsk_future"},
		{"a waiting run whose device was deleted is canceled", func(st *model.State) {
			delete(st.Devices, "dev_1")
		}, func(t *testing.T, st *model.State) {
			if r := st.TaskRuns["run_pending"]; r.Status != model.RunCanceled {
				t.Fatalf("status %s", r.Status)
			}
		}, "task.run_ended task_run:run_pending"},
		{"a waiting run its schedule may no longer reach ends", func(st *model.State) {
			u := st.Users["usr_admin"]
			u.Role, u.GroupIDs = model.RoleOperator, []string{"grp_other"}
			st.Settings.TasksOperatorsRun = true
			sch := st.TaskSchedules["tsk_future"]
			sch.ScopeGroups, sch.Paused = []string{"grp_other"}, true // paused: only the run is judged
			sch2 := *sch
			sch2.ID, sch2.Paused = "tsk_op", false
			st.TaskSchedules["tsk_op"] = &sch2
			st.TaskRuns["run_pending"].ScheduleID = "tsk_op"
		}, func(t *testing.T, st *model.State) {
			if r := st.TaskRuns["run_pending"]; r.Status != model.RunNotEligible {
				t.Fatalf("status %s", r.Status)
			}
		}, "task.run_ended task_run:run_pending"},
		{"a fetched run that never reported is interrupted", func(st *model.State) {
			st.TaskRuns["run_running"].FetchedAt = tp(tickNow.Add(-7 * time.Hour))
		}, func(t *testing.T, st *model.State) {
			if r := st.TaskRuns["run_running"]; r.Status != model.RunInterrupted {
				t.Fatalf("status %s", r.Status)
			}
		}, "task.run_ended task_run:run_running"},
		{"a failure rate over the threshold stops the schedule", func(st *model.State) {
			st.TaskRuns["run_running"].Status = model.RunFailed // 2 of 2 finished failed (pending/sent do not count as finished)
		}, func(t *testing.T, st *model.State) {
			if sch := st.TaskSchedules["tsk_future"]; !sch.Paused {
				t.Fatal("not stopped")
			}
		}, "task.pause task:tsk_future"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newTickFixture(t, c.mutate)
			var busy bool
			f.view(func(st *model.State) { busy = tickHasWork(st, tickNow) })
			if !busy {
				t.Fatal("the idle check missed this duty")
			}
			f.tick(t)
			if f.cs.updates.Load() == 0 {
				t.Fatal("no Update")
			}
			f.view(func(st *model.State) { c.check(t, st) })
			if c.event != "" {
				found := false
				for _, e := range *f.events {
					found = found || e == c.event
				}
				if !found {
					t.Fatalf("audit %v, want %q", *f.events, c.event)
				}
			}
			// Done: the next tick is idle again.
			f.cs.updates.Store(0)
			n := len(*f.events)
			f.tick(t)
			if got := f.cs.updates.Load(); got != 0 || len(*f.events) != n {
				t.Fatalf("the tick after it was not idle: %d updates, events %v", got, (*f.events)[n:])
			}
		})
	}
}
