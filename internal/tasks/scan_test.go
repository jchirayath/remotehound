package tasks

// @feature:security-scan

import (
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/client"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/secscan"
)

func TestScanCatalogEntry(t *testing.T) {
	def := Lookup(ScanTask)
	if def == nil || def.ReadOnly || !def.AdminOutput || !def.Idempotent || !def.Recurring || def.Level != model.TaskLevelCatalog || !NeedsConfirmation(def) {
		t.Fatalf("%+v", def)
	}
	if CanRun(&authz.Actor{UserID: "usr_1", Role: model.RoleOperator, GroupIDs: []string{"grp_1"}}, def, true) {
		t.Error("an operator may run it")
	}
	for name, c := range map[string]struct {
		params map[string]string
		code   string
	}{
		"level 4":      {map[string]string{"level": "4"}, "INVALID"},
		"level 01":     {map[string]string{"level": "01"}, "INVALID"},
		"unknown tool": {map[string]string{"tools": "clamav,netcat"}, "UNKNOWN"},
		"a command":    {map[string]string{"tools": "clamav;id"}, "INVALID"},
		"twice":        {map[string]string{"tools": "yara,yara"}, "DUPLICATE"},
		"a URL":        {map[string]string{"url": "https://example.com/x"}, "UNKNOWN"},
	} {
		if _, fe := def.Validate(c.params, ""); len(fe) != 1 || fe[0].Code != c.code {
			t.Errorf("%s: %+v, want %s", name, fe, c.code)
		}
	}
}

// What is stored, and what the device gets, under the Settings of each moment.
func TestScanParams(t *testing.T) {
	all := &model.Settings{SecurityScanLevel: 2}
	some := &model.Settings{SecurityScanLevel: 1, SecurityScanTools: []string{"clamav", "yara"}}
	none := &model.Settings{SecurityScanTools: []string{}}
	p := func(kv ...string) map[string]string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	for name, c := range map[string]struct {
		in             map[string]string
		created, later *model.Settings
		stored, sent   map[string]string
	}{
		"nothing given: default level, tools resolved at the fetch": {nil, all, some, p("level", "2"), p("level", "2", "tools", "clamav,yara")},
		"left out, and Settings then allow none":                    {p("level", "3"), all, none, p("level", "3"), p("level", "3")},
		"left out, and Settings then allow more":                    {p("level", "3"), none, all, p("level", "3"), p("level", "3", "tools", "clamav,lynis,trivy,yara")},
		"a subset is stored as picked":                              {p("level", "2", "tools", "lynis,clamav"), all, all, p("level", "2", "tools", "lynis,clamav"), p("level", "2", "tools", "lynis,clamav")},
		"cut when created":                                          {p("level", "2", "tools", "lynis,clamav"), some, all, p("level", "2", "tools", "clamav"), p("level", "2", "tools", "clamav")},
		"cut again at the fetch":                                    {p("level", "2", "tools", "lynis,clamav"), all, some, p("level", "2", "tools", "lynis,clamav"), p("level", "2", "tools", "clamav")},
		"cut to nothing stays nothing":                              {p("level", "2", "tools", "lynis"), some, all, p("level", "2", "tools", ""), p("level", "2")},
		"no tools asked for":                                        {p("level", "2", "tools", ""), all, all, p("level", "2", "tools", ""), p("level", "2")},
	} {
		stored := scanParams(ScanTask, c.in, c.created)
		if !maps.Equal(stored, c.stored) {
			t.Errorf("%s: stored %v, want %v", name, stored, c.stored)
		}
		if sent := scanPayload(stored, "linux", c.later); !maps.Equal(sent, c.sent) {
			t.Errorf("%s: sent %v, want %v", name, sent, c.sent)
		}
		if !maps.Equal(stored, c.stored) {
			t.Errorf("%s: the fetch changed what is stored: %v", name, stored)
		}
	}
	// Only the tools of the device's own system are sent; what is stored keeps
	// the others, since a group can have devices of any.
	for name, c := range map[string]struct{ os, picked, want string }{
		"all, Windows":             {"windows", "-", "hayabusa"},
		"all, macOS":               {"macos", "-", "clamav,lynis,yara"},
		"all, Linux":               {"linux", "-", "clamav,lynis,trivy,yara"},
		"picked, Windows":          {"windows", "yara,hayabusa", "hayabusa"},
		"only YARA, Windows: none": {"windows", "yara", ""},
		"only YARA, macOS":         {"macos", "yara", "yara"},
	} {
		in := p("level", "3")
		if c.picked != "-" {
			in["tools"] = c.picked
		}
		stored := scanParams(ScanTask, in, all)
		if sent := scanPayload(stored, c.os, all); sent["tools"] != c.want {
			t.Errorf("%s: sent %v", name, sent)
		}
		if !maps.Equal(stored, in) {
			t.Errorf("%s: stored %v", name, stored)
		}
	}
	other := map[string]string{"on": "ac"}
	if got := scanParams("power.set", other, all); !maps.Equal(got, other) {
		t.Errorf("another task's params changed: %v", got)
	}
}

// The payload, the run's view and the scheduler all use RunTimeout: a level 3
// scan is not given up on before its own limit.
func TestScanTimeoutFollowsTheLevel(t *testing.T) {
	for level, want := range map[string]int{"1": 900, "2": 3600, "3": 10800, "": 900, "x": 900} {
		if got := RunTimeout(ScanTask, map[string]string{"level": level}); got != want {
			t.Errorf("level %q: %d, want %d", level, got, want)
		}
	}
	if RunTimeout("power.set", map[string]string{"level": "3"}) != 1800 {
		t.Error("another task took the scan's limit")
	}
	lost := func(level string, ago time.Duration) bool {
		st := model.NewState()
		st.TaskRuns["run_1"] = &model.TaskRun{Meta: model.Meta{ID: "run_1"}, Task: ScanTask, Params: map[string]string{"level": level},
			Status: model.RunRunning, FetchedAt: tp(tickNow.Add(-ago))}
		return len(revalidatePlan(st, tickNow).end) == 1
	}
	if lost("3", 3*time.Hour+lostAfter-time.Minute) || !lost("3", 3*time.Hour+lostAfter+time.Minute) ||
		!lost("1", 15*time.Minute+lostAfter+time.Minute) || lost("1", 15*time.Minute+lostAfter-time.Minute) {
		t.Error("a run is given up on at the wrong time for its level")
	}
}

func TestStoredScanOutput(t *testing.T) {
	const sum = " lines, removed from this output."
	for in, want := range map[string]string{
		"":                      "",
		"Checking\nDone\n":      "Checking\nDone\n",
		"a\nRH-SCAN-V1 r {}\nb": "a\nReport: 1" + sum + "\nb",
		"RH-SCAN-V1 r {}":       "Report: 1" + sum,
		"a\nRH-SCAN-V1 x\nb\nRH-SCAN-V1 y\r\nc\n": "a\nReport: 2" + sum + "\nb\nc\n",
	} {
		raw := []byte(in)
		if got := string(storedScanOutput(raw)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
		if string(raw) != in {
			t.Errorf("%q: the original changed, and the report is parsed from it", in)
		}
	}
	cut := `"sub":"ada from 198.51.100.7"}` + "\n" + strings.Repeat("progress\n", maxOutput/9)
	if got := string(storedScanOutput([]byte(cut))); strings.Contains(got, "ada") || !strings.HasPrefix(got, "progress\n") {
		t.Errorf("the rest of a cut report line stayed: %q", got[:40])
	}
}

// The clients this server ships know the same approved tools, and send only
// checks the server knows; each is at least the version that first scans.
func TestClientsAgreeOnTheScan(t *testing.T) {
	def := Lookup(ScanTask)
	version := func(re, script string) int {
		m := regexp.MustCompile(re).FindStringSubmatch(script)
		if m == nil {
			t.Fatalf("no version: %s", re)
		}
		n, _ := strconv.Atoi(m[1])
		return n
	}
	sh, ps := version(`(?m)^RH_CLIENT_VERSION=([0-9]+)`, client.BootstrapSH), version(`\$ClientVersion = '([0-9]+)'`, client.BootstrapPS1)
	if sh < def.MinClient["macos"] || sh < def.MinClient["linux"] || ps < def.MinClient["windows"] {
		t.Errorf("clients sh v%d, ps1 v%d; the task needs %v", sh, ps, def.MinClient)
	}
	for name, c := range map[string]struct{ re, script string }{
		"bootstrap.sh":  {`(?m)^\s*SC_IDS="([a-z ]+)"`, client.BootstrapSH},
		"bootstrap.ps1": {`(?m)^\$ScToolIds = @\(([^)]+)\)`, client.BootstrapPS1},
	} {
		m := regexp.MustCompile(c.re).FindStringSubmatch(c.script)
		if m == nil {
			t.Errorf("%s: no list of tool IDs", name)
			continue
		}
		ids := regexp.MustCompile(`[a-z0-9-]+`).FindAllString(m[1], -1)
		slices.Sort(ids)
		if !slices.Equal(ids, secscan.ToolIDs()) {
			t.Errorf("%s knows the tools %v, the server %v", name, ids, secscan.ToolIDs())
		}
		if !strings.Contains(c.script, strings.TrimSpace(secscan.Marker)) {
			t.Errorf("%s never prints %q", name, secscan.Marker)
		}
	}
}
