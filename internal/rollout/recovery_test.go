package rollout

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

// A canary that went back to its old client during the soak (or later) is
// sent the update again on Resume, and the soak starts over: the version is
// not proven by the canaries that stayed.
func TestResumeAfterCanaryRollbackRestartsCanaryAndSoak(t *testing.T) {
	for _, phase := range []string{model.RolloutSoak, model.RolloutBatches} {
		t.Run(phase, func(t *testing.T) {
			f := newFixture(t, 5, func(st *model.State, _ string) { st.Settings.ClientUpdatesCanaries = []string{"dev_00", "dev_01"} })
			f.tick()
			f.finish("dev_00", model.RunDone, "17")
			f.finish("dev_01", model.RunDone, "17")
			f.tick()
			start := f.now
			if phase == model.RolloutBatches {
				f.now = start.Add(25 * time.Hour)
				f.tick()
				f.wantPending(t, "dev_02", "dev_03")
			} else {
				f.now = start.Add(20 * time.Hour)
			}
			_ = f.cs.Update(func(st *model.State) error { st.Devices["dev_00"].ClientVersion = "16"; return nil })
			f.tick()
			ro := f.rollout()
			if !ro.Paused || ro.Phase != phase {
				t.Fatalf("after the rollback: %+v", ro)
			}
			f.now = start.Add(30 * time.Hour) // past the first soak's end
			if err := f.svc.Resume(context.Background(), admin, ro.ID); err != nil {
				t.Fatal(err)
			}
			ro = f.rollout()
			if ro.Phase != model.RolloutCanary || ro.SoakFrom != nil {
				t.Fatalf("after resume: phase %s soak %v", ro.Phase, ro.SoakFrom)
			}
			pending := f.pendingRuns()
			if pending["dev_00"] == "" || pending["dev_04"] != "" {
				t.Fatalf("after resume, waiting runs %v", pending)
			}
			// The canary done again: a full soak before any new batch.
			f.finish("dev_00", model.RunDone, "17")
			f.tick()
			if ro = f.rollout(); ro.Phase != model.RolloutSoak && phase == model.RolloutSoak {
				t.Fatalf("after the retried canary: %+v", ro)
			}
			if ro.SoakFrom != nil && !ro.SoakFrom.Equal(f.now) {
				t.Fatalf("the soak did not start over: %v", ro.SoakFrom)
			}
		})
	}
}

// A failure while an admin has the rollout paused takes the pause over: the
// reason says what failed, and the admins are told.
func TestFailureDuringAdminPauseIsReported(t *testing.T) {
	f := newFixture(t, 3, nil)
	f.tick()
	run := f.pendingRuns()["dev_00"]
	_ = f.cs.Update(func(st *model.State) error { st.TaskRuns[run].Status = model.RunRunning; return nil })
	id := f.rollout().ID
	if err := f.svc.Pause(context.Background(), admin, id); err != nil {
		t.Fatal(err)
	}
	f.finish("dev_00", model.RunFailed, "")
	f.tick()
	ro := f.rollout()
	if !ro.Paused || ro.PausedBy != SystemActor || !strings.Contains(ro.PausedReason, "failed on box-a") {
		t.Fatalf("pause after the failure: %+v", ro)
	}
	if n := systemPauses(f, "dev_00"); n != 1 {
		t.Fatalf("%d system pause events, want 1", n)
	}
	f.tick()
	if n := systemPauses(f, "dev_00"); n != 1 {
		t.Fatalf("%d system pause events after another tick, want 1", n)
	}
}

// A rollback while an admin has the rollout paused is caught too.
func TestRollbackDuringAdminPauseIsReported(t *testing.T) {
	f := newFixture(t, 3, nil)
	f.tick()
	f.finish("dev_00", model.RunDone, "17")
	f.tick()
	id := f.rollout().ID
	if err := f.svc.Pause(context.Background(), admin, id); err != nil {
		t.Fatal(err)
	}
	_ = f.cs.Update(func(st *model.State) error { st.Devices["dev_00"].ClientVersion = "16"; return nil })
	f.tick()
	if ro := f.rollout(); ro.PausedBy != SystemActor || !strings.Contains(ro.PausedReason, "went back to client v16") {
		t.Fatalf("pause after the rollback: %+v", ro)
	}
	if n := systemPauses(f, "dev_00"); n != 1 {
		t.Fatalf("%d system pause events, want 1", n)
	}
}

func systemPauses(f *fixture, dev string) int {
	n := 0
	for _, e := range f.events1("client_update.rollout_pause") {
		if e.Attrs["by"] == SystemActor && e.Attrs["device_id"] == dev {
			n++
		}
	}
	return n
}

// A wave whose whole run window passed before the scheduler made its runs
// (the server stopped right after making it, say) does not leave its devices
// updating forever: they get a new wave.
func TestWaveWithoutRunsDoesNotStall(t *testing.T) {
	f := newFixture(t, 3, nil)
	f.tick()
	_ = f.cs.Update(func(st *model.State) error {
		for id, r := range st.TaskRuns {
			sch := st.TaskSchedules[r.ScheduleID]
			delete(st.TaskRuns, id)
			at := sch.LastRunAt.UTC()
			sch.Finished, sch.NextRunAt, sch.LastRunAt = false, &at, nil
		}
		return nil
	})
	f.now = f.now.Add(25 * time.Hour)
	// The task scheduler (its own job) finds the window passed and finishes
	// the wave without a run.
	if err := f.svc.Tasks.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.state(func(st *model.State) {
		for _, sch := range st.TaskSchedules {
			if !sch.Finished || len(st.TaskRuns) != 0 {
				t.Fatalf("set-up: wave %+v, %d runs", sch, len(st.TaskRuns))
			}
		}
	})
	f.tick()
	f.wantPending(t, "dev_00")
	if ro := f.rollout(); ro.Phase != model.RolloutCanary {
		t.Fatalf("rollout %+v", ro)
	}
}
