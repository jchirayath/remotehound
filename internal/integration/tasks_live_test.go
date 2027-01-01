// Live status of an open task run: the Tasks screen shows how long a run has
// been going, whether its device is still connected and whether it is past
// its time limit (so probably hung), before any result arrives.
//
// @kind:integration
// @feature:tasks
package integration

import (
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

type liveRun struct {
	Status             string     `json:"status"`
	TimeoutSeconds     int        `json:"timeout_seconds"`
	DeviceOnline       *bool      `json:"device_online"`
	DeviceOfflineSince *time.Time `json:"device_offline_since"`
	OverTimeLimit      bool       `json:"over_time_limit"`
}

func getLive(t *testing.T, h *harness, id string) liveRun {
	t.Helper()
	var one struct{ Data liveRun }
	h.do("GET", "/api/v1/tasks/runs/"+id, nil, 200, &one)
	var list struct {
		Data []struct {
			ID string
			liveRun
		}
	}
	h.do("GET", "/api/v1/tasks/runs", nil, 200, &list)
	for _, r := range list.Data {
		if r.ID == id && (r.OverTimeLimit != one.Data.OverTimeLimit || (r.DeviceOnline == nil) != (one.Data.DeviceOnline == nil)) {
			t.Fatalf("list and detail disagree: %+v vs %+v", r.liveRun, one.Data)
		}
	}
	return one.Data
}

func TestTaskRunLiveStatus(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	ada := enrollTaskDevice(t, h, grp, "ada-laptop", "agent v2 os=linux ver=1 tasks=catalog")
	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", powerSet(ada.id), 201, &sch)
	run := ada.nextTask(t)
	if _, stderr, err := ada.taskCmd(h, "task-fetch v1 "+run, ""); err != nil {
		t.Fatalf("fetch: %v %s", err, stderr)
	}

	v := getLive(t, h, run)
	if v.Status != "running" || v.TimeoutSeconds != 1800 || v.DeviceOnline == nil || !*v.DeviceOnline || v.DeviceOfflineSince != nil || v.OverTimeLimit {
		t.Fatalf("running, online: %+v", v)
	}

	// The device drops mid-run: still running, but offline since then.
	ada.client.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if v = getLive(t, h, run); v.DeviceOnline != nil && !*v.DeviceOnline {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("never offline: %+v", v)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if v.DeviceOfflineSince == nil || time.Since(*v.DeviceOfflineSince) > time.Minute {
		t.Fatalf("offline since: %+v", v)
	}

	// Past its time limit (fetched 31 minutes ago, limit 30): probably hung.
	if err := h.app.Store.Update(func(st *model.State) error {
		old := time.Now().Add(-31 * time.Minute)
		st.TaskRuns[run].FetchedAt = &old
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if v = getLive(t, h, run); !v.OverTimeLimit || v.Status != "running" {
		t.Fatalf("over the limit: %+v", v)
	}

	// A finished run carries no presence and is never over its limit.
	if err := h.app.Store.Update(func(st *model.State) error {
		now := time.Now()
		st.TaskRuns[run].Status, st.TaskRuns[run].FinishedAt = model.RunDone, &now
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if v = getLive(t, h, run); v.DeviceOnline != nil || v.DeviceOfflineSince != nil || v.OverTimeLimit || v.TimeoutSeconds != 1800 {
		t.Fatalf("finished: %+v", v)
	}
}
