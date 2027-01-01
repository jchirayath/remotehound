package rollout

// @feature:settings @feature:tasks

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/clientupdate"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/tasks"
)

var t0 = time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)

var testKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		panic(err)
	}
	return k
})

// countingStore counts Update calls (each one copies the whole state).
type countingStore struct {
	store.Store
	updates atomic.Int32
}

func (c *countingStore) Update(fn func(*model.State) error) error {
	c.updates.Add(1)
	return c.Store.Update(fn)
}

type fakeTunnel struct {
	mu      sync.Mutex
	offline map[string]bool
}

func (f *fakeTunnel) Online(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.offline[id]
}
func (f *fakeTunnel) NotifyTask(deviceID, runID string) bool { return f.Online(deviceID) }
func (f *fakeTunnel) set(id string, online bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.offline == nil {
		f.offline = map[string]bool{}
	}
	f.offline[id] = !online
}

type fixture struct {
	t      *testing.T
	dir    string
	cs     *countingStore
	svc    *Service
	tun    *fakeTunnel
	now    time.Time
	events *[]audit.Event
	keyID  string
}

func signedClient(t *testing.T, keyID string, version int) model.SignedClient {
	t.Helper()
	m := strings.Repeat(string(rune('a'+version%6)), 60) + "0000"
	return model.SignedClient{ID: "sgc_v" + string(rune('0'+version%10)), Version: version, Kind: "release", KeyID: keyID, ManifestSHA256: m}
}

// device is a Linux device at task level catalog on client v16 that trusts the key.
func device(id, name, keyID string) *model.Device {
	return &model.Device{Meta: model.Meta{ID: id, Version: 1}, Name: name, GroupID: "grp_1", OS: "linux", Status: model.DeviceActive,
		Transport: model.TransportScript, InstallScope: "system", AgentProtocol: 2, TaskLevel: model.TaskLevelCatalog,
		ClientVersion: "16", UpdateKeys: keyID}
}

func newFixture(t *testing.T, devices int, mutate func(st *model.State, keyID string)) *fixture {
	t.Helper()
	pk, _ := ssh.NewPublicKey(&testKey().PublicKey)
	ck, err := clientupdate.ParseKey(string(ssh.MarshalAuthorizedKey(pk)))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, dir: t.TempDir(), tun: &fakeTunnel{}, now: t0, keyID: ck.ID}
	fs, err := store.Open(f.dir, func(st *model.State) {
		st.Settings = model.DefaultSettings("https://rh.example.com", "rh.example.com", 2222)
		st.Settings.ClientUpdatesOffer, st.Settings.ClientUpdatesSigner = true, model.ClientSignerOwn
		st.Settings.ClientUpdateKeys = []model.ClientUpdateKey{ck}
		st.Settings.SignedClients = []model.SignedClient{signedClient(t, ck.ID, 17)}
		st.Settings.ClientUpdatesAuto = true
		st.Settings.ClientUpdatesCanaries = []string{"dev_00"}
		st.Settings.ClientUpdatesSoakHours, st.Settings.ClientUpdatesBatch = 24, 2
		st.Groups["grp_1"] = &model.Group{Meta: model.Meta{ID: "grp_1"}, Name: "Ops"}
		for i := range devices {
			id := "dev_0" + string(rune('0'+i))
			st.Devices[id] = device(id, "box-"+string(rune('a'+i)), ck.ID)
		}
		if mutate != nil {
			mutate(st, ck.ID)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	f.cs = &countingStore{Store: fs}
	f.svc = f.newService()
	return f
}

func (f *fixture) newService() *Service {
	aud, err := audit.Open(f.t.TempDir())
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = aud.Close() })
	evs := &[]audit.Event{}
	aud.Subscribe(func(e audit.Event) { *evs = append(*evs, e) })
	f.events = evs
	now := func() time.Time { return f.now }
	tk := &tasks.Service{Store: f.cs, Audit: aud, Tunnel: f.tun, Now: now}
	return &Service{Store: f.cs, Audit: aud, Tunnel: f.tun, Tasks: tk, Now: now}
}

func (f *fixture) tick() {
	f.t.Helper()
	if err := f.svc.Tick(context.Background()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) state(fn func(st *model.State)) { f.cs.View(fn) }

func (f *fixture) rollout() model.ClientRollout {
	f.t.Helper()
	var out model.ClientRollout
	f.state(func(st *model.State) {
		for _, r := range st.ClientRollouts {
			if r.Phase != model.RolloutEnded {
				out = *r
				out.Devices = append([]model.RolloutDevice(nil), r.Devices...)
			}
		}
	})
	return out
}

// pendingRuns are the devices with a client.update run of a rollout waiting.
func (f *fixture) pendingRuns() map[string]string {
	out := map[string]string{}
	f.state(func(st *model.State) {
		for _, r := range st.TaskRuns {
			if sch := st.TaskSchedules[r.ScheduleID]; sch != nil && sch.System == model.SystemClientUpdate && !model.RunFinal(r.Status) {
				out[r.DeviceID] = r.ID
			}
		}
	})
	return out
}

// finish reports the device's run as the runner would, and for done the
// device connects on the new version first (CLIENT_PROTOCOL §12.12).
func (f *fixture) finish(dev, status, version string) {
	f.t.Helper()
	run := f.pendingRuns()[dev]
	if run == "" {
		f.t.Fatalf("%s has no waiting run", dev)
	}
	err := f.cs.Update(func(st *model.State) error {
		r := st.TaskRuns[run]
		at := f.now
		r.Status, r.FinishedAt = status, &at
		if version != "" {
			st.Devices[dev].ClientVersion = version
		}
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) events1(name string) []audit.Event {
	var out []audit.Event
	for _, e := range *f.events {
		if e.Event == name {
			out = append(out, e)
		}
	}
	return out
}

func (f *fixture) wantPending(t *testing.T, devs ...string) {
	t.Helper()
	got := f.pendingRuns()
	if len(got) != len(devs) {
		t.Fatalf("waiting runs on %v, want %v", got, devs)
	}
	for _, d := range devs {
		if got[d] == "" {
			t.Fatalf("no waiting run on %s (have %v)", d, got)
		}
	}
}

var admin = &authz.Actor{UserID: "usr_a", Email: "a@example.com", Role: model.RoleAdmin}

// The whole way: canary, soak, batches of two, done; the next batch waits
// for the previous one, and nothing goes out before the soak ended.
func TestCanarySoakBatchesDone(t *testing.T) {
	f := newFixture(t, 6, nil)
	f.tick()
	ro := f.rollout()
	if ro.Phase != model.RolloutCanary || ro.Version != 17 || len(f.events1("client_update.rollout_start")) != 1 {
		t.Fatalf("start: %+v", ro)
	}
	f.wantPending(t, "dev_00") // the canary only
	f.now = f.now.Add(10 * time.Minute)
	f.finish("dev_00", model.RunDone, "17")
	f.tick()
	if ro = f.rollout(); ro.Phase != model.RolloutSoak || !ro.SoakFrom.Equal(f.now) {
		t.Fatalf("after the canary: %+v", ro)
	}
	soakEnd := f.now.Add(24 * time.Hour)
	f.now = soakEnd.Add(-time.Minute)
	f.tick()
	f.wantPending(t)
	if f.rollout().Phase != model.RolloutSoak {
		t.Fatal("left the soak early")
	}
	f.now = soakEnd
	f.tick()
	if ro = f.rollout(); ro.Phase != model.RolloutBatches || ro.Batch != 1 {
		t.Fatalf("after the soak: %+v", ro)
	}
	f.wantPending(t, "dev_01", "dev_02")
	// The next batch waits for every device of this one.
	before := f.cs.updates.Load()
	f.tick()
	f.tick()
	if n := f.cs.updates.Load() - before; n != 0 {
		t.Fatalf("a tick with nothing to do wrote the state %d times", n)
	}
	f.finish("dev_01", model.RunDone, "17")
	f.tick()
	f.wantPending(t, "dev_02")
	f.finish("dev_02", model.RunDone, "17")
	f.tick()
	f.wantPending(t, "dev_03", "dev_04")
	f.finish("dev_03", model.RunDone, "17")
	f.finish("dev_04", model.RunDone, "17")
	f.tick()
	f.wantPending(t, "dev_05")
	if ro = f.rollout(); ro.Batch != 3 {
		t.Fatalf("batch %d", ro.Batch)
	}
	f.finish("dev_05", model.RunDone, "17")
	f.tick()
	ro = f.rollout()
	if ro.Phase != model.RolloutDone || ro.DoneAt == nil || len(f.events1("client_update.rollout_done")) != 1 {
		t.Fatalf("not done: %+v", ro)
	}
	var c Counts
	f.state(func(st *model.State) { c = Count(st, st.ClientRollouts[0]) })
	if c.Done != 6 || c.Failed+c.Waiting+c.Updating != 0 {
		t.Fatalf("counts %+v", c)
	}
	// Every wave went through the tasks service as the system's own schedule.
	if n := len(f.events1("task.create")); n != 4 {
		t.Fatalf("%d waves, want 4", n)
	}
	f.state(func(st *model.State) {
		for _, sch := range st.TaskSchedules {
			if sch.System != model.SystemClientUpdate || sch.Task != "client.update" || sch.CreatedBy != "system" || sch.Rollout != ro.ID || len(sch.Params) != 0 {
				t.Fatalf("wave schedule %+v", sch)
			}
		}
	})
	// Idle once done: no write at all.
	before = f.cs.updates.Load()
	f.now = f.now.Add(time.Hour)
	f.tick()
	if f.cs.updates.Load() != before {
		t.Fatal("a done rollout writes on every tick")
	}
}

// A failed update pauses the rollout, tells why, pauses its waves and sends
// nothing more; Resume (an admin) tries the failed device again.
func TestFailurePausesUntilResumed(t *testing.T) {
	f := newFixture(t, 4, nil)
	f.tick()
	f.finish("dev_00", model.RunFailed, "")
	f.tick()
	ro := f.rollout()
	if !ro.Paused || ro.PausedBy != SystemActor || !strings.Contains(ro.PausedReason, "failed on box-a") {
		t.Fatalf("not paused: %+v", ro)
	}
	ev := f.events1("client_update.rollout_pause")
	if len(ev) != 1 || ev[0].Attrs["by"] != SystemActor || ev[0].Attrs["device_id"] != "dev_00" || ev[0].UserEmail != "" {
		t.Fatalf("pause event %+v", ev)
	}
	f.now = f.now.Add(48 * time.Hour)
	f.tick()
	f.wantPending(t)
	if len(f.events1("client_update.rollout_pause")) != 1 {
		t.Fatal("paused twice")
	}
	if err := f.svc.Check(admin, ro.ID, false); err == nil {
		t.Fatal("pausing a paused rollout")
	}
	if err := f.svc.Resume(context.Background(), admin, ro.ID); err != nil {
		t.Fatal(err)
	}
	if ro = f.rollout(); ro.Paused || ro.Phase != model.RolloutCanary {
		t.Fatalf("after resume: %+v", ro)
	}
	f.wantPending(t, "dev_00") // tried again
	if ev := f.events1("client_update.rollout_resume"); len(ev) != 1 || ev[0].Attrs["retried"] != 1 {
		t.Fatalf("resume event %+v", ev)
	}
	// An admin's pause holds the waves too; resume lets them go on.
	if err := f.svc.Pause(context.Background(), admin, ro.ID); err != nil {
		t.Fatal(err)
	}
	f.state(func(st *model.State) {
		for _, sch := range st.TaskSchedules {
			if !sch.Finished && sch.System == model.SystemClientUpdate && !sch.Paused {
				t.Fatal("a wave of a paused rollout is not paused")
			}
		}
		if ok, _ := tasks.RolloutAllows(st, st.TaskSchedules[st.TaskRuns[f.pendingRunsLocked(st)["dev_00"]].ScheduleID], "dev_00"); ok {
			t.Fatal("a paused rollout's run may go out")
		}
	})
	if ev := f.events1("client_update.rollout_pause"); ev[len(ev)-1].Attrs["by"] != "admin" {
		t.Fatalf("admin pause %+v", ev[len(ev)-1].Attrs)
	}
}

func (f *fixture) pendingRunsLocked(st *model.State) map[string]string {
	out := map[string]string{}
	for _, r := range st.TaskRuns {
		if !model.RunFinal(r.Status) {
			out[r.DeviceID] = r.ID
		}
	}
	return out
}

// Timed out, refused and interrupted are failures too; a device back on the
// old version after "done" (rolled back) pauses as well.
func TestEveryFailureKindPauses(t *testing.T) {
	for _, status := range []string{model.RunTimedOut, model.RunRefused, model.RunInterrupted, "rolled_back"} {
		t.Run(status, func(t *testing.T) {
			f := newFixture(t, 3, nil)
			f.tick()
			if status == "rolled_back" {
				f.finish("dev_00", model.RunDone, "17")
				f.tick()
				if f.rollout().Phase != model.RolloutSoak {
					t.Fatal("no soak")
				}
				_ = f.cs.Update(func(st *model.State) error { st.Devices["dev_00"].ClientVersion = "16"; return nil })
			} else {
				f.finish("dev_00", status, "")
			}
			f.tick()
			ro := f.rollout()
			if !ro.Paused || len(f.events1("client_update.rollout_pause")) != 1 {
				t.Fatalf("%s did not pause: %+v", status, ro)
			}
			f.now = f.now.Add(30 * 24 * time.Hour)
			f.tick()
			f.wantPending(t)
		})
	}
}

// Devices that are current or cannot take the update are skipped with the
// reason, never failures; a device that misses its window offline waits.
func TestSkipReasonsAndOfflineDevices(t *testing.T) {
	f := newFixture(t, 3, func(st *model.State, keyID string) {
		add := func(id, name string, change func(d *model.Device)) {
			d := device(id, name, keyID)
			change(d)
			st.Devices[id] = d
		}
		add("dev_custom", "custom", func(d *model.Device) { d.TaskLevel = model.TaskLevelCustom })
		add("dev_off", "off", func(d *model.Device) { d.UpdateKeys = "off" })
		add("dev_old", "old", func(d *model.Device) { d.ClientVersion = "6"; d.UpdateKeys = "" })
		add("dev_current", "current", func(d *model.Device) { d.ClientVersion = "17" })
		add("dev_win", "win", func(d *model.Device) { d.OS, d.ClientVersion = "windows", "10" })
	})
	f.tun.set("dev_02", false)
	f.tick()
	f.finish("dev_00", model.RunDone, "17")
	f.tick()
	f.now = f.now.Add(25 * time.Hour)
	f.tick()
	f.wantPending(t, "dev_01") // dev_02 is offline: not picked, not failed
	var v StatusView
	f.state(func(st *model.State) { v = Status(st, admin, f.now, f.tun.Online) })
	want := map[string]string{
		"dev_custom": "own client", "dev_off": "turned off on the device", "dev_old": "client v7 or newer", "dev_current": "already current",
		"dev_win": "no signed Windows version", // ADR-0024: Windows takes signed updates too, but this file has no Windows part
	}
	seen := 0
	for _, d := range v.Devices {
		if w, ok := want[d.ID]; ok {
			seen++
			if d.State != model.RolloutSkipped || !strings.Contains(d.Reason, w) {
				t.Errorf("%s: %s %q, want skipped %q", d.ID, d.State, d.Reason, w)
			}
		}
		if d.ID == "dev_02" && (d.State != "waiting" || !strings.Contains(d.Reason, "connect")) {
			t.Errorf("offline device: %+v", d)
		}
	}
	if seen != len(want) {
		t.Fatalf("skipped devices listed: %d", seen)
	}
	if c := v.Rollouts[0].Counts; c.Done != 1 || c.Updating != 1 || c.Waiting != 1 || c.Skipped != 4 || c.Failed != 0 {
		t.Fatalf("counts %+v", c)
	}
	// dev_01 misses its window: not a failure, it waits; dev_02 comes online.
	f.now = f.now.Add(RunWindow + time.Minute)
	f.tun.set("dev_02", true)
	if err := f.svc.Tasks.Tick(context.Background()); err != nil { // the scheduler marks it missed
		t.Fatal(err)
	}
	f.tick()
	if ro := f.rollout(); ro.Paused || ro.Batch != 2 {
		t.Fatalf("after a missed run: %+v", ro)
	}
	f.wantPending(t, "dev_01", "dev_02")
}

// A restart (a new process on the same state file) goes on where it stopped,
// without starting the rollout or a wave again.
func TestRestartMidRollout(t *testing.T) {
	f := newFixture(t, 4, nil)
	f.tick()
	f.finish("dev_00", model.RunDone, "17")
	f.tick()
	f.now = f.now.Add(25 * time.Hour)
	f.tick()
	f.wantPending(t, "dev_01", "dev_02")

	fs, err := store.Open(f.dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.cs = &countingStore{Store: fs}
	f.svc = f.newService()
	f.tick()
	if n := f.cs.updates.Load(); n != 0 {
		t.Fatalf("restart rewrote the state %d times", n)
	}
	if len(f.events1("client_update.rollout_start"))+len(f.events1("task.create")) != 0 {
		t.Fatal("restart started something again")
	}
	f.finish("dev_01", model.RunDone, "17")
	f.finish("dev_02", model.RunDone, "17")
	f.tick()
	f.wantPending(t, "dev_03")
}

// A newer signed version mid-rollout ends the old rollout (waiting runs
// canceled) and starts its own, from the canaries again.
func TestNewerVersionSupersedes(t *testing.T) {
	f := newFixture(t, 5, nil)
	f.tick()
	f.finish("dev_00", model.RunDone, "17")
	f.tick()
	f.now = f.now.Add(25 * time.Hour)
	f.tick()
	f.wantPending(t, "dev_01", "dev_02")
	old := f.rollout()
	_ = f.cs.Update(func(st *model.State) error {
		st.Settings.SignedClients = append(st.Settings.SignedClients, signedClient(t, f.keyID, 18))
		return nil
	})
	f.tick()
	var rs []model.ClientRollout
	f.state(func(st *model.State) {
		for _, r := range st.ClientRollouts {
			rs = append(rs, *r)
		}
	})
	if len(rs) != 2 || rs[0].ID != old.ID || rs[0].Phase != model.RolloutEnded || !strings.Contains(rs[0].EndReason, "v18") ||
		rs[1].Version != 18 || rs[1].Phase != model.RolloutCanary {
		t.Fatalf("rollouts %+v", rs)
	}
	if ev := f.events1("client_update.rollout_end"); len(ev) != 1 || ev[0].Attrs["superseded_by"] != rs[1].ID {
		t.Fatalf("end event %+v", ev)
	}
	f.wantPending(t, "dev_00") // only the canary, for v18
	f.state(func(st *model.State) {
		for _, r := range st.TaskRuns {
			if sch := st.TaskSchedules[r.ScheduleID]; sch.Rollout == old.ID && r.DeviceID != "dev_00" && r.Status != model.RunCanceled {
				t.Fatalf("a v17 run still waits: %+v", r)
			}
		}
	})
	// Taking v18 away ends its rollout too; v17 is current for dev_00 now.
	_ = f.cs.Update(func(st *model.State) error {
		st.Settings.SignedClients = st.Settings.SignedClients[:1]
		return nil
	})
	f.tick()
	if ro := findRolloutIn(f, rs[1].ID); ro.Phase != model.RolloutEnded || !strings.Contains(ro.EndReason, "no longer offered") {
		t.Fatalf("v18 after removal: %+v", ro)
	}
}

func findRolloutIn(f *fixture, id string) model.ClientRollout {
	var out model.ClientRollout
	f.state(func(st *model.State) {
		if r := st.Rollout(id); r != nil {
			out = *r
		}
	})
	return out
}

// Turning automatic updates off cancels what waits and starts nothing; on
// again, the rollout goes on.
func TestOffStopsAndOnContinues(t *testing.T) {
	f := newFixture(t, 3, nil)
	f.tick()
	f.wantPending(t, "dev_00")
	_ = f.cs.Update(func(st *model.State) error { st.Settings.ClientUpdatesAuto = false; return nil })
	f.tick()
	f.wantPending(t)
	if f.rollout().Phase != model.RolloutCanary {
		t.Fatal("the rollout's state was lost")
	}
	before := f.cs.updates.Load()
	f.tick()
	if f.cs.updates.Load() != before {
		t.Fatal("ticks write while off")
	}
	_ = f.cs.Update(func(st *model.State) error { st.Settings.ClientUpdatesAuto = true; return nil })
	f.tick()
	f.wantPending(t, "dev_00")
}

// An update already on a device when automatic updates go off finishes, and
// the idle ticks after it write nothing.
func TestOffLetsARunningUpdateFinish(t *testing.T) {
	f := newFixture(t, 2, nil)
	f.tick()
	run := f.pendingRuns()["dev_00"]
	_ = f.cs.Update(func(st *model.State) error {
		r := st.TaskRuns[run]
		r.Status, r.FetchedAt = model.RunRunning, ptr(f.now)
		st.Settings.ClientUpdatesAuto = false
		return nil
	})
	f.tick()
	before := f.cs.updates.Load()
	f.tick()
	f.tick()
	if n := f.cs.updates.Load() - before; n != 0 {
		t.Fatalf("idle ticks while off wrote %d times", n)
	}
	f.wantPending(t, "dev_00") // still running on the device
	f.finish("dev_00", model.RunDone, "17")
	f.tick()
	if e := f.rollout().Devices[0]; e.Status != model.RolloutUpdated {
		t.Fatalf("entry %+v", e)
	}
}

// No canary takes the version: nothing starts, and the status says so.
func TestNoCanaryHoldsTheRollout(t *testing.T) {
	f := newFixture(t, 3, func(st *model.State, _ string) { st.Devices["dev_00"].UpdateKeys = "off" })
	f.tick()
	f.wantPending(t)
	var v StatusView
	f.state(func(st *model.State) { v = Status(st, admin, f.now, f.tun.Online) })
	if len(v.Rollouts) != 1 || !strings.Contains(v.Rollouts[0].WaitingFor, "none of the canary devices") {
		t.Fatalf("status %+v", v.Rollouts)
	}
	// A canary already on the version (updated by hand) counts as updated.
	_ = f.cs.Update(func(st *model.State) error { st.Devices["dev_00"].ClientVersion = "17"; return nil })
	f.tick()
	if ro := f.rollout(); ro.Phase != model.RolloutSoak {
		t.Fatalf("phase %s", ro.Phase)
	}
}

// A canary that is offline when the soak ends holds the batches.
func TestOfflineCanaryHoldsTheSoak(t *testing.T) {
	f := newFixture(t, 3, nil)
	f.tick()
	f.finish("dev_00", model.RunDone, "17")
	f.tick()
	f.tun.set("dev_00", false)
	f.now = f.now.Add(25 * time.Hour)
	f.tick()
	f.wantPending(t)
	var v StatusView
	f.state(func(st *model.State) { v = Status(st, admin, f.now, f.tun.Online) })
	if !strings.Contains(v.Rollouts[0].WaitingFor, "canary box-a to connect") {
		t.Fatalf("waiting for %q", v.Rollouts[0].WaitingFor)
	}
	f.tun.set("dev_00", true)
	f.tick()
	f.wantPending(t, "dev_01", "dev_02")
}

// A rollout never sends to a device at level custom (it would get the
// server's own, unsigned client), even if its level changes after the run
// was made.
func TestRolloutRunsAreSignedOnly(t *testing.T) {
	f := newFixture(t, 2, nil)
	f.tick()
	f.state(func(st *model.State) {
		run := st.TaskRuns[f.pendingRunsLocked(st)["dev_00"]]
		st2 := *st
		devs := map[string]*model.Device{}
		for k, v := range st.Devices {
			cp := *v
			devs[k] = &cp
		}
		devs["dev_00"].TaskLevel = model.TaskLevelCustom
		st2.Devices = devs
		if ok, why := tasks.RolloutAllows(&st2, st.TaskSchedules[run.ScheduleID], "dev_00"); ok || !strings.Contains(why, "catalog") {
			t.Fatalf("custom: %v %q", ok, why)
		}
	})
	_ = f.cs.Update(func(st *model.State) error { st.Devices["dev_00"].TaskLevel = model.TaskLevelCustom; return nil })
	if err := f.svc.Tasks.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Tasks.Fetch("dev_00", f.firstRun("dev_00")); err == nil {
		t.Fatal("a rollout run was fetched at level custom")
	}
	f.tick()
	if ro := f.rollout(); ro.Paused {
		t.Fatal("a device that became ineligible paused the rollout")
	}
}

func (f *fixture) firstRun(dev string) string {
	id := ""
	f.state(func(st *model.State) {
		for _, r := range st.TaskRuns {
			if r.DeviceID == dev {
				id = r.ID
			}
		}
	})
	return id
}

// Pause and resume only for admins, and only where they make sense.
func TestPauseResumeChecks(t *testing.T) {
	f := newFixture(t, 2, nil)
	f.tick()
	id := f.rollout().ID
	op := &authz.Actor{UserID: "usr_o", Email: "o@example.com", Role: model.RoleOperator, GroupIDs: []string{"grp_1"}}
	if err := f.svc.Check(op, id, false); err == nil || !strings.Contains(err.Error(), "No client update rollout") {
		t.Fatalf("operator: %v", err)
	}
	if err := f.svc.Pause(context.Background(), op, id); err == nil {
		t.Fatal("an operator paused it")
	}
	if err := f.svc.Check(admin, "rol_nope", false); err == nil {
		t.Fatal("unknown rollout")
	}
	if err := f.svc.Check(admin, id, true); err == nil {
		t.Fatal("resume of a running rollout")
	}
	if err := f.svc.Check(admin, id, false); err != nil {
		t.Fatal(err)
	}
}

// Old rollouts are dropped once there are more than RolloutsKept.
func TestPruneKeepsRunningRollouts(t *testing.T) {
	var rs []*model.ClientRollout
	for i := range model.RolloutsKept + 3 {
		ph := model.RolloutEnded
		if i == 0 {
			ph = model.RolloutBatches
		}
		rs = append(rs, &model.ClientRollout{ID: "rol_" + string(rune('a'+i)), Phase: ph})
	}
	out := prune(rs)
	if len(out) != model.RolloutsKept || out[0].ID != "rol_a" {
		t.Fatalf("pruned to %d, first %s", len(out), out[0].ID)
	}
}

// setOffered replaces the offered signed versions.
func (f *fixture) setOffered(versions ...int) {
	f.t.Helper()
	err := f.cs.Update(func(st *model.State) error {
		st.Settings.SignedClients = nil
		for _, v := range versions {
			st.Settings.SignedClients = append(st.Settings.SignedClients, signedClient(f.t, f.keyID, v))
		}
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

// A pause outlives the rollout's end: offered again, it comes back still
// paused, and only an admin's Resume lets it go on.
func TestPauseSurvivesEndAndRevival(t *testing.T) {
	f := newFixture(t, 4, nil)
	f.tick()
	f.finish("dev_00", model.RunFailed, "")
	f.tick()
	id := f.rollout().ID
	f.setOffered()
	f.tick()
	if ro := findRolloutIn(f, id); ro.Phase != model.RolloutEnded || !ro.Paused || ro.PausedBy != SystemActor {
		t.Fatalf("ended: %+v", ro)
	}
	f.now = f.now.Add(time.Hour)
	f.setOffered(17)
	f.tick()
	ro := findRolloutIn(f, id)
	if ro.Phase != model.RolloutCanary || !ro.Paused || !strings.Contains(ro.PausedReason, "failed on box-a") {
		t.Fatalf("revived: %+v", ro)
	}
	f.now = f.now.Add(48 * time.Hour)
	f.tick()
	f.wantPending(t) // nothing goes out while it is paused
	if err := f.svc.Resume(context.Background(), admin, id); err != nil {
		t.Fatal(err)
	}
	f.wantPending(t, "dev_00")
}

// An update that fails after its rollout ended pauses it when it comes back.
func TestFailureAfterEndPausesOnRevival(t *testing.T) {
	f := newFixture(t, 3, nil)
	f.tick()
	id := f.rollout().ID
	f.setOffered()
	f.tick()
	_ = f.cs.Update(func(st *model.State) error {
		ro := st.Rollout(id)
		ro.Devices = append(ro.Devices, model.RolloutDevice{DeviceID: "dev_00", Canary: true, Status: model.RolloutFailed, Reason: "failed", FinishedAt: ptr(f.now)})
		return nil
	})
	f.setOffered(17)
	f.tick()
	if ro := findRolloutIn(f, id); ro.Phase != model.RolloutCanary || !ro.Paused || ro.PausedBy != SystemActor {
		t.Fatalf("revived: %+v", ro)
	}
	f.wantPending(t)
	if ev := f.events1("client_update.rollout_pause"); len(ev) != 1 || ev[0].Attrs["device_id"] != "dev_00" {
		t.Fatalf("pause events %+v", ev)
	}
}

// A rollout that comes back starts over: what finished before it ended does
// not count, so the canary stage and the full soak run again before a batch.
func TestRevivalRunsCanaryAndSoakAgain(t *testing.T) {
	f := newFixture(t, 4, nil)
	f.tick()
	f.finish("dev_00", model.RunDone, "17")
	f.tick()
	f.now = f.now.Add(25 * time.Hour)
	f.tick()
	f.wantPending(t, "dev_01", "dev_02")
	id := f.rollout().ID
	f.setOffered()
	f.tick()
	f.wantPending(t)
	f.now = f.now.Add(time.Hour)
	revived := f.now
	f.setOffered(17)
	f.tick()
	ro := findRolloutIn(f, id)
	if ro.Phase != model.RolloutSoak || ro.SoakFrom == nil || !ro.SoakFrom.Equal(revived) || ro.Batch != 0 {
		t.Fatalf("revived: %+v", ro)
	}
	for _, e := range ro.Devices {
		if e.FinishedAt != nil && e.FinishedAt.Before(revived) {
			t.Fatalf("an entry from before the revival counts: %+v", e)
		}
	}
	f.now = revived.Add(24*time.Hour - time.Minute)
	f.tick()
	f.wantPending(t) // the soak runs in full again
	f.now = revived.Add(24 * time.Hour)
	f.tick()
	f.wantPending(t, "dev_01", "dev_02")
	if ro = findRolloutIn(f, id); ro.Phase != model.RolloutBatches || ro.Batch != 1 {
		t.Fatalf("after the soak: %+v", ro)
	}
}

// An update already on the device when its rollout ended is still watched
// after the rollout comes back: when it fails, the rollout pauses.
func TestRunningUpdateAcrossRevivalStillPauses(t *testing.T) {
	f := newFixture(t, 3, nil)
	f.tick()
	run := f.pendingRuns()["dev_00"]
	_ = f.cs.Update(func(st *model.State) error {
		st.TaskRuns[run].Status = model.RunRunning // the device fetched it
		return nil
	})
	id := f.rollout().ID
	f.setOffered()
	f.tick()
	f.setOffered(17)
	f.tick()
	if ro := findRolloutIn(f, id); ro.Phase != model.RolloutCanary || ro.Paused {
		t.Fatalf("revived: %+v", ro)
	}
	f.finish("dev_00", model.RunFailed, "")
	f.tick()
	ro := findRolloutIn(f, id)
	if !ro.Paused || ro.PausedBy != SystemActor || !strings.Contains(ro.PausedReason, "failed on box-a") {
		t.Fatalf("not paused: %+v", ro)
	}
	f.wantPending(t)
}

// A device that went back to its old client while the rollout was ended
// pauses the rollout when it comes back.
func TestRollbackWhileEndedPausesOnRevival(t *testing.T) {
	f := newFixture(t, 3, nil)
	f.tick()
	f.finish("dev_00", model.RunDone, "17")
	f.tick()
	id := f.rollout().ID
	f.setOffered()
	f.tick()
	_ = f.cs.Update(func(st *model.State) error {
		st.Devices["dev_00"].ClientVersion = "16" // rolled back
		return nil
	})
	f.setOffered(17)
	f.tick()
	ro := findRolloutIn(f, id)
	if ro.Phase != model.RolloutCanary || !ro.Paused || !strings.Contains(ro.PausedReason, "rolled back on box-a") {
		t.Fatalf("revived: %+v", ro)
	}
	if ev := f.events1("client_update.rollout_pause"); len(ev) != 1 || ev[0].Attrs["status"] != "rolled_back" || ev[0].Attrs["device_id"] != "dev_00" {
		t.Fatalf("pause events %+v", ev)
	}
	f.wantPending(t)
}

// A signed file with a Windows part (ADR-0024): Windows devices get a rollout
// of their own, keyed by the Windows manifest, that lasts as long as the file
// is offered, and the macOS/Linux rollout never reaches them.
func TestWindowsPartRollsOutOnItsOwn(t *testing.T) {
	win := strings.Repeat("w", 60) + "0000"
	f := newFixture(t, 2, func(st *model.State, keyID string) {
		st.Settings.SignedClients[0].Windows = &model.SignedClientWindows{Version: 11, Kind: "release", Size: 1, KeyID: keyID, ManifestSHA256: win}
		d := device("dev_w0", "win-a", keyID)
		d.OS, d.ClientVersion = "windows", "10"
		st.Devices["dev_w0"] = d
		st.Settings.ClientUpdatesCanaries = []string{"dev_00", "dev_w0"}
	})
	byOS := func() map[string]model.ClientRollout {
		out := map[string]model.ClientRollout{}
		f.state(func(st *model.State) {
			for _, r := range st.ClientRollouts {
				out[strings.Join(r.OS, ",")] = *r
			}
		})
		return out
	}
	for range 3 {
		f.tick()
	}
	ro := byOS()
	if len(ro) != 2 || ro["linux"].Version != 17 || ro["windows"].Version != 11 || ro["windows"].ManifestSHA256 != win {
		t.Fatalf("rollouts %+v", ro)
	}
	for _, r := range ro {
		if r.Phase != model.RolloutCanary {
			t.Fatalf("%v: phase %s (%s)", r.OS, r.Phase, r.EndReason)
		}
	}
	f.wantPending(t, "dev_00", "dev_w0")
	f.state(func(st *model.State) {
		for _, r := range st.TaskRuns {
			if sch := st.TaskSchedules[r.ScheduleID]; sch != nil && (r.DeviceID == "dev_w0") != (sch.Rollout == ro["windows"].ID) {
				t.Fatalf("run on %s belongs to rollout %s", r.DeviceID, sch.Rollout)
			}
		}
	})
	// The Windows part removed: only the Windows rollout ends.
	_ = f.cs.Update(func(st *model.State) error { st.Settings.SignedClients[0].Windows = nil; return nil })
	f.tick()
	if ro = byOS(); ro["windows"].Phase != model.RolloutEnded || ro["linux"].Phase == model.RolloutEnded {
		t.Fatalf("after removing the Windows part: %+v", ro)
	}
}
