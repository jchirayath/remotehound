package health

// @feature:posture

import (
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/tasks"
)

func postureInput(rep model.PostureReport, state string) Input {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	rep.CollectedAt = now.Add(-time.Hour)
	return Input{Device: eligible(), Settings: model.Settings{}, Online: true, Now: now,
		Posture: &model.DevicePosture{State: state, Latest: &rep}}
}

func issue(r Report, rule string) *Issue {
	for i := range r.Issues {
		if r.Issues[i].Rule == rule {
			return &r.Issues[i]
		}
	}
	return nil
}

// A report whose threat probes failed says nothing about threats: it raises
// posture_incomplete (a warning, naming the probes, with a re-run), never
// passes as a clean report. Failed probes of other facts do not.
func TestPostureIncomplete(t *testing.T) {
	for _, c := range []struct {
		name string
		rep  model.PostureReport
		want string // "" = no posture_incomplete issue
	}{
		{"complete", model.PostureReport{ThreatsTotal: ptr(0)}, ""},
		{"firewall probe failed only", model.PostureReport{ProbeErrors: []string{"firewall"}}, ""},
		{"Defender timed out", model.PostureReport{ProbeErrors: []string{"defender_timeout"}}, "defender_timeout"},
		{"Defender detections failed", model.PostureReport{ProbeErrors: []string{"threats"}}, "threats"},
		{"ClamAV journal failed", model.PostureReport{ProbeErrors: []string{"firewall", "clamd_journal"}}, "clamd_journal"},
		{"no ClamAV log read", model.PostureReport{ProbeErrors: []string{"clamd_no_log"}}, "clamd_no_log"},
		{"threats refused", model.PostureReport{Dropped: []string{"threats[]"}}, "refused threats[]"},
		{"a detection's time refused: detection kept", model.PostureReport{Dropped: []string{"threats[].last_unix"}}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := issue(Evaluate(postureInput(c.rep, model.PostureClear)), RulePostureIncomplete)
			if c.want == "" {
				if got != nil {
					t.Fatalf("unexpected %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatal("no posture_incomplete issue")
			}
			if got.Level != Warning || !strings.Contains(got.Reason, c.want) || got.FixTask == nil || got.FixTask.Task != tasks.PostureTask {
				t.Errorf("issue %+v, want a warning naming %q with a posture re-run", got, c.want)
			}
		})
	}
	// At risk: the at-risk issue says it all; no incomplete warning on top.
	r := Evaluate(postureInput(model.PostureReport{ProbeErrors: []string{"threats"}}, model.PostureAtRisk))
	if issue(r, RulePostureIncomplete) != nil || issue(r, RulePostureAtRisk) == nil {
		t.Errorf("at risk: %+v", r.Issues)
	}
}
