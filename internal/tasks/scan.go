package tasks

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/secscan"
)

// Parameters of security.scan (ADR-0025 §2, CLIENT_PROTOCOL §12.15). What a
// schedule and its runs store differs from what the device gets:
//   - level is always stored: the one asked for, or the Settings default when
//     the schedule was made, so a later change of Settings does not raise a
//     scan nobody confirmed.
//   - tools left out means every tool Settings allows when the device fetches
//     the run, and stays left out in what is stored. A stored list is cut to
//     Settings when it is stored and again at the fetch. An empty stored list
//     means none: it must not turn into "left out", or removing the last
//     tool would allow them all.

const toolsParam = "tools"

func scanToolChoices() []Choice {
	out := make([]Choice, len(secscan.Tools))
	for i, t := range secscan.Tools {
		out[i] = Choice{Value: t.ID, Label: t.Title}
	}
	return out
}

func scanLevel(params map[string]string) int {
	n, _ := strconv.Atoi(params["level"])
	return n
}

// scanParams is what a schedule or run of task stores (params itself for any
// other task).
func scanParams(task string, params map[string]string, set *model.Settings) map[string]string {
	if task != ScanTask {
		return params
	}
	out := maps.Clone(params)
	if out == nil {
		out = map[string]string{}
	}
	if out["level"] == "" {
		out["level"] = strconv.Itoa(secscan.DefaultLevel(set))
	}
	if v, ok := out[toolsParam]; ok {
		out[toolsParam] = cutTools(v, set)
	}
	return out
}

// scanPayload is what the device gets: the tools resolved against Settings
// now and cut to those that exist for its OS, left out when there are none
// (which means none to the device).
func scanPayload(params map[string]string, os string, set *model.Settings) map[string]string {
	out := scanParams(ScanTask, params, set)
	if _, ok := out[toolsParam]; !ok {
		out[toolsParam] = strings.Join(secscan.Allowed(set), ",")
	}
	out[toolsParam] = strings.Join(slices.DeleteFunc(strings.Split(out[toolsParam], ","), func(id string) bool { return !secscan.For(id, os) }), ",")
	if out[toolsParam] == "" {
		delete(out, toolsParam)
	}
	return out
}

// storedScanOutput is what the server keeps of a security.scan run's output:
// the progress text, with one line in place of the report. The report names
// people, addresses and files, which are kept only in the device's last
// reports and deleted with it (ADR-0025 §6). raw is not changed: the report
// is parsed from it.
//
// Any line that holds the marker is removed, wherever in the line it is.
// Output as long as the most a runner sends was cut at its start, so its
// first line may be the rest of a report line that lost its marker: that is
// removed too.
func storedScanOutput(raw []byte) []byte {
	marker := []byte(strings.TrimSpace(secscan.Marker))
	cut := len(raw) >= maxOutput-4096 // near the limit: a runner may cut at a whole character
	var kept [][]byte
	at, n := -1, 0
	for i, l := range bytes.Split(raw, []byte("\n")) {
		switch {
		case bytes.Contains(l, marker):
			if n++; at < 0 {
				at = len(kept)
				kept = append(kept, nil)
			}
		case i == 0 && cut:
		default:
			kept = append(kept, l)
		}
	}
	if at >= 0 {
		kept[at] = fmt.Appendf(nil, "Report: %d lines, removed from this output.", n)
	}
	return bytes.Join(kept, []byte("\n"))
}

func cutTools(v string, set *model.Settings) string {
	allowed := secscan.Allowed(set)
	return strings.Join(slices.DeleteFunc(strings.Split(v, ","), func(id string) bool { return !slices.Contains(allowed, id) }), ",")
}
