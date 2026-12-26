package tasks

// @feature:tasks

import (
	"testing"

	"github.com/jchirayath/remotehound/internal/core/authz"
)

// Deleting a saved set takes tasks.run on EVERY device in it, not on one:
// someone who may run tasks on one of its groups must not remove a set that
// also names devices they may not run tasks on. Seeing it (tasks.read on one
// device) decides 404 against 403.
func TestSetAccessNeedsRunOnEveryDevice(t *testing.T) {
	// A role that may read tasks on grp_a and grp_b but run them on grp_a only.
	can := func(action string, r authz.Resource) bool {
		switch action {
		case authz.TasksRead:
			return r.GroupID == "grp_a" || r.GroupID == "grp_b"
		case authz.TasksRun:
			return r.GroupID == "grp_a"
		}
		return false
	}
	cases := []struct {
		name            string
		groups          []string
		seen, deletable bool
	}{
		{"all runnable", []string{"grp_a", "grp_a"}, true, true},
		{"one device not runnable", []string{"grp_a", "grp_b"}, true, false},
		{"one device not even visible", []string{"grp_a", "grp_c"}, true, false},
		{"visible, none runnable", []string{"grp_b"}, true, false},
		{"none visible", []string{"grp_c"}, false, false},
		{"no devices left", nil, false, false},
	}
	for _, c := range cases {
		seen, del := setAccess(c.groups, can)
		if seen != c.seen || del != c.deletable {
			t.Errorf("%s: seen %v deletable %v, want %v %v", c.name, seen, del, c.seen, c.deletable)
		}
	}
}
