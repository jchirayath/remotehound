package secscan

// @feature:security-scan

import (
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/client"
	"github.com/jchirayath/remotehound/internal/model"
)

const run = "run_abcdef123456"

var now = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

// lines makes report lines of run from JSON objects.
func lines(objs ...string) string {
	var b strings.Builder
	for _, o := range objs {
		b.WriteString(Marker + run + " " + o + "\n")
	}
	return b.String()
}

const (
	head1 = `{"t":"head","v":1,"level":1,"window_days":7,"started_unix":1798800000,"baseline":"known","tools":""}`
	cover = `{"t":"cover","a":"signin","s":"ok"}|{"t":"cover","a":"account","s":"ok"}|{"t":"cover","a":"persist","s":"ok"}|{"t":"cover","a":"config","s":"ok"}`
)

// report is a level 1 report with full coverage and these f lines.
func report(fs ...string) string {
	all := append([]string{head1}, strings.Split(cover, "|")...)
	all = append(all, fs...)
	return lines(append(all, fmt.Sprintf(`{"t":"end","f":%d,"capped":false}`, len(fs)))...)
}

func mustParse(t *testing.T, out string) *model.ScanReport {
	t.Helper()
	rep, err := Parse([]byte(out), run, "linux", 1, now)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestParseCompleteReport(t *testing.T) {
	out := "Checking sign-ins...\n" + report(
		`{"t":"f","id":"signin.new_source","sub":"ada from 198.51.100.7","n":3,"last_unix":1798790000}`,
		`{"t":"f","id":"account.uid0","sub":"toor"}`) + "done\r\n"
	rep := mustParse(t, out)
	if !Complete(rep) || rep.WindowDays != 7 || rep.Baseline != "known" || rep.StartedAt == nil || len(rep.Findings) != 2 {
		t.Fatalf("%+v", rep)
	}
	if f := rep.Findings[0]; f.ID != "account.uid0" { // worst first
		t.Fatalf("order: %+v", rep.Findings)
	}
	if f := rep.Findings[1]; f.Count != 3 || f.LastAt == nil || f.Subject != "ada from 198.51.100.7" {
		t.Fatalf("%+v", f)
	}
	if c := CountsOf(rep); c != (Counts{Critical: 1, Low: 1}) {
		t.Fatalf("%+v", c)
	}
	if clean := mustParse(t, report()); stateOf(clean) != "ok" {
		t.Fatalf("clean: %s %+v", stateOf(clean), clean)
	}

	// Level 3 on Windows, as the Windows client writes its tools.
	l3 := lines(`{"t":"head","v":1,"level":3,"window_days":7,"baseline":"new","tools":"hayabusa=4.5.1"}`,
		`{"t":"f","id":"evt.rule","sub":"Suspicious logon","sev":"high","n":4}`, `{"t":"end","f":1,"files":120000}`)
	w, err := Parse([]byte(l3), run, "windows", 3, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Tools) != 1 || w.Tools[0].Version != "4.5.1" || *w.Files != 120000 || w.Findings[0].Severity != High || len(w.Dropped) != 0 {
		t.Fatalf("%+v", w)
	}
	// No cover lines at all: every area of the level is named as not reported.
	var got []string
	for _, c := range w.Coverage {
		if c.Status != "unavailable" || c.Reason != "not_reported" {
			t.Errorf("%+v", c)
		}
		got = append(got, c.Area)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"account", "config", "events", "malware", "persist", "signin"}) || Complete(w) {
		t.Fatalf("areas %v", got)
	}
}

// YARA is for macOS and Linux only: a Windows report is complete without the
// area, and a finding of it there is no finding.
func TestYaraIsNotForWindows(t *testing.T) {
	full := func(os string, f string) *model.ScanReport {
		t.Helper()
		ls := []string{`{"t":"head","v":1,"level":3,"window_days":7,"baseline":"known","tools":""}`}
		for _, a := range Areas(3, os) {
			ls = append(ls, `{"t":"cover","a":"`+a+`","s":"ok"}`)
		}
		n := 0
		if f != "" {
			ls, n = append(ls, f), 1
		}
		rep, err := Parse([]byte(lines(append(ls, fmt.Sprintf(`{"t":"end","f":%d}`, n))...)), run, os, 3, now)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	match := `{"t":"f","id":"malware.yara","sub":"Rule in /x"}`
	for os, has := range map[string]bool{"windows": false, "macos": true, "linux": true} {
		if slices.Contains(Areas(3, os), AreaYara) != has || For("yara", os) != has {
			t.Errorf("%s: areas %v", os, Areas(3, os))
		}
		if rep := full(os, ""); !Complete(rep) || stateOf(rep) != "ok" {
			t.Errorf("%s: a full report is not complete: %+v", os, rep)
		}
		if rep := full(os, match); (len(rep.Findings) == 1) != has || slices.Contains(rep.Dropped, "id:malware.yara") == has {
			t.Errorf("%s: %+v, dropped %v", os, rep.Findings, rep.Dropped)
		}
	}
}

func TestParseRefusesTheWholeReport(t *testing.T) {
	end := `{"t":"end","f":0}`
	for name, c := range map[string]struct {
		out  string
		want error
	}{
		"nothing":         {"no report here\n", errNoReport},
		"another run":     {strings.ReplaceAll(report(), run, "run_other1234567"), errNoReport},
		"no head":         {lines(`{"t":"cover","a":"signin","s":"ok"}`, end), errHead},
		"head not first":  {lines(`{"t":"f","id":"account.uid0","sub":"x"}`, head1, end), errHead},
		"two heads":       {lines(head1, head1, end), errTwoHeads},
		"two ends":        {lines(head1, end, end), errAfterEnd},
		"after the end":   {lines(head1, end, `{"t":"f","id":"account.uid0","sub":"x"}`), errAfterEnd},
		"version 2":       {lines(`{"t":"head","v":2,"level":1}`, end), errHead},
		"version text":    {lines(`{"t":"head","v":"1","level":1}`, end), errHead},
		"another level":   {lines(`{"t":"head","v":1,"level":3}`, end), errLevel},
		"no level":        {lines(`{"t":"head","v":1}`, end), errLevel},
		"head not JSON":   {lines(`{"t":"head"`, end), errHead},
		"head an array":   {lines(`["head"]`, end), errHead},
		"nested head":     {lines(`{"t":"head","v":1,"level":1,"tools":{"a":1}}`, end), errHead},
		"head too long":   {lines(`{"t":"head","v":1,"level":1,"x":"`+strings.Repeat("a", 1100)+`"}`, end), errHead},
		"marker mid-line": {"log: " + lines(head1), errNoReport},
	} {
		if rep, err := Parse([]byte(c.out), run, "linux", 1, now); err != c.want {
			t.Errorf("%s: %+v, %v; want %v", name, rep, err, c.want)
		}
	}
	if _, err := Parse([]byte(report()), "", "linux", 1, now); err != errNoReport {
		t.Error("an empty run ID was accepted")
	}
}

// One bad line or field is left out and named; the report then never counts
// as complete.
func TestParseDropsAndNames(t *testing.T) {
	f := func(rest string) string { return `{"t":"f","id":"account.uid0",` + rest + `}` }
	for name, c := range map[string]struct {
		line, dropped string
		kept          int
	}{
		"unknown check":          {`{"t":"f","id":"persist.brand_new","sub":"x"}`, "id:persist.brand_new", 0},
		"check of another OS":    {`{"t":"f","id":"config.uac_off","sub":"UAC"}`, "id:config.uac_off", 0},
		"hostile check ID":       {`{"t":"f","id":"<script>.x","sub":"x"}`, "f.id", 0},
		"ID not a string":        {`{"t":"f","id":7,"sub":"x"}`, "f.id", 0},
		"no subject":             {f(`"n":1`), "f.sub", 0},
		"empty subject":          {f(`"sub":"  "`), "f.sub", 0},
		"long subject":           {f(`"sub":"` + strings.Repeat("a", 201) + `"`), "f.sub", 0},
		"escaped control":        {f(`"sub":"a\u0000b"`), "f.sub", 0},
		"escaped bidi override":  {f(`"sub":"a\u202eb"`), "f.sub", 0},
		"raw non-ASCII":          {f(`"sub":"é"`), "line", 0},
		"line too long":          {f(`"sub":"x","pad":"` + strings.Repeat("a", 1000) + `"`), "line", 0},
		"nested":                 {f(`"sub":"x","more":{"a":1}`), "line", 0},
		"two objects":            {f(`"sub":"x"`) + ` {}`, "line", 0},
		"not JSON":               {`hello`, "line", 0},
		"unknown kind":           {`{"t":"exec","cmd":"id"}`, "line", 0},
		"severity not its own":   {f(`"sub":"x","sev":"info"`), "f.sev", 1},
		"count of zero":          {f(`"sub":"x","n":0`), "f.n", 1},
		"count too large":        {f(`"sub":"x","n":1000001`), "f.n", 1},
		"count with a fraction":  {f(`"sub":"x","n":1.5`), "f.n", 1},
		"time in the future":     {f(`"sub":"x","last_unix":4102444800`), "f.last_unix", 1},
		"malware, two parts":     {`{"t":"f","id":"malware.detected","sub":"clamav|Eicar"}`, "f.sub", 0},
		"malware, other source":  {`{"t":"f","id":"malware.detected","sub":"yara|Eicar|active"}`, "f.sub", 0},
		"malware, a path":        {`{"t":"f","id":"malware.detected","sub":"clamav|/home/ada/x|active"}`, "f.sub", 0},
		"malware, other state":   {`{"t":"f","id":"malware.detected","sub":"clamav|Eicar|gone"}`, "f.sub", 0},
		"tool check, no sev":     {`{"t":"f","id":"vuln.package","sub":"openssl 3.0: CVE-2026-1"}`, "f.sev", 0},
		"tool check, odd sev":    {`{"t":"f","id":"vuln.package","sub":"openssl 3.0: CVE-2026-1","sev":"HIGH"}`, "f.sev", 0},
		"area of a higher level": {`{"t":"cover","a":"malware","s":"ok"}`, "cover.a", 0},
		"unknown status":         {`{"t":"cover","a":"signin","s":"fine"}`, "cover.s", 0},
		"odd reason":             {`{"t":"cover","a":"signin","s":"ok","r":"No Log"}`, "cover.r", 0},
		"area twice":             {`{"t":"cover","a":"signin","s":"ok"}`, "cover", 0},
	} {
		rep := mustParse(t, report(c.line))
		if !slices.Contains(rep.Dropped, c.dropped) || len(rep.Findings) != c.kept || Complete(rep) || stateOf(rep) == "ok" {
			t.Errorf("%s: dropped %v, %d findings, state %s", name, rep.Dropped, len(rep.Findings), stateOf(rep))
		}
	}
}

func TestParseLimits(t *testing.T) {
	// More than 200 findings: the rest is dropped.
	var fs []string
	for i := range 250 {
		fs = append(fs, fmt.Sprintf(`{"t":"f","id":"account.new_user","sub":"u%d"}`, i))
	}
	if rep := mustParse(t, report(fs...)); len(rep.Findings) != 200 || !slices.Contains(rep.Dropped, "f") || Complete(rep) {
		t.Fatalf("%d findings, dropped %v", len(rep.Findings), rep.Dropped)
	}
	// Names of dropped checks are bounded too.
	fs = nil
	for i := range 100 {
		fs = append(fs, fmt.Sprintf(`{"t":"f","id":"x.y%d","sub":"u"}`, i))
	}
	if rep := mustParse(t, report(fs...)); len(rep.Dropped) != maxDropped {
		t.Fatalf("%d dropped names", len(rep.Dropped))
	}
	// The same thing twice is one finding.
	rep := mustParse(t, report(`{"t":"f","id":"malware.detected","sub":"clamav|Eicar|unknown","n":2}`, `{"t":"f","id":"malware.detected","sub":"clamav|Eicar|unknown"}`))
	if len(rep.Findings) != 1 || rep.Findings[0].Count != 3 || !Complete(rep) {
		t.Fatalf("%+v", rep)
	}
	// Cut short, or lines lost on the way: incomplete, never clean.
	cut := mustParse(t, lines(append([]string{head1}, strings.Split(cover, "|")...)...))
	if cut.Ended || Complete(cut) || stateOf(cut) != "incomplete" {
		t.Fatalf("no end: %+v", cut)
	}
	lost := mustParse(t, strings.Replace(report(), `"f":0`, `"f":5`, 1))
	if !slices.Contains(lost.Dropped, "end.f") || stateOf(lost) != "incomplete" {
		t.Fatalf("lost lines: %+v", lost)
	}
	// Of two answers for an area, the one that is not ok stands, in any order.
	two := mustParse(t, strings.Replace(report(), cover[:strings.Index(cover, "|")], `{"t":"cover","a":"signin","s":"unavailable","r":"no_log"}`, 1))
	if two.Coverage[0].Status != "unavailable" || two.Coverage[0].Reason != "no_log" || stateOf(two) != "incomplete" {
		t.Fatalf("%+v", two.Coverage)
	}
}

func TestThreats(t *testing.T) {
	rep := mustParse(t, report(
		`{"t":"f","id":"malware.detected","sub":"clamav|Eicar-Test|unknown","last_unix":1798790000}`,
		`{"t":"f","id":"malware.detected","sub":"defender|Trojan:Win32/X|active","last_unix":1798790000}`,
		`{"t":"f","id":"malware.yara","sub":"rule in /tmp/x"}`))
	ts := Threats(rep)
	if len(ts) != 2 {
		t.Fatalf("%+v", ts)
	}
	for _, x := range ts {
		// The time of a ClamAV scan must not make an acknowledged detection new.
		if (x.Source == "clamav") != (x.LastAt == nil) {
			t.Errorf("%+v", x)
		}
	}
}

func TestSettingsToolsAndLevel(t *testing.T) {
	if got := Allowed(&model.Settings{}); len(got) != len(Tools) {
		t.Errorf("never set: %v, want all", got)
	}
	if got := Allowed(&model.Settings{SecurityScanTools: []string{}}); got == nil || len(got) != 0 {
		t.Errorf("empty: %v, want none", got)
	}
	if got := Allowed(&model.Settings{SecurityScanTools: []string{"yara", "netcat", "clamav"}}); !slices.Equal(got, []string{"clamav", "yara"}) {
		t.Errorf("subset: %v", got)
	}
	for in, want := range map[int]int{0: 1, 1: 1, 3: 3, 4: 1, -1: 1} {
		if got := DefaultLevel(&model.Settings{SecurityScanLevel: in}); got != want {
			t.Errorf("level %d: %d, want %d", in, got, want)
		}
	}
	for level, want := range map[int]int{0: 900, 1: 900, 2: 3600, 3: 10800, 9: 900} {
		if got := Timeout(level); got != want {
			t.Errorf("timeout of %d: %d, want %d", level, got, want)
		}
	}
}

// section is §12.15 of the protocol.
func section(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../docs/specs/CLIENT_PROTOCOL.md")
	if err != nil {
		t.Fatal(err)
	}
	_, sec, ok := strings.Cut(string(b), "\n### 12.15 ")
	if !ok {
		t.Fatal("§12.15 not found")
	}
	sec, _, _ = strings.Cut(sec, "\n## ")
	return sec
}

// The check table is the protocol's: same IDs, severities and systems.
func TestChecksMatchTheProtocol(t *testing.T) {
	_, table, ok := strings.Cut(section(t), "| ID | Subject | OS | Severity |\n")
	if !ok {
		t.Fatal("no check table in §12.15")
	}
	tick := regexp.MustCompile("`([^`]+)`")
	osOf := map[string]string{"macOS": "macos", "Linux": "linux", "Windows": "windows"}
	doc := map[string]bool{}
	for _, l := range strings.Split(table, "\n")[1:] {
		if !strings.HasPrefix(l, "| `") {
			break
		}
		cells := strings.Split(strings.ReplaceAll(l, `\|`, "/"), "|")
		if len(cells) != 6 {
			t.Fatalf("row %q", l)
		}
		oses := allOS
		o, _, _ := strings.Cut(cells[3], "(") // a note may follow in parentheses
		if o = strings.TrimSpace(o); o != "all" {
			oses = nil
			for _, x := range strings.Split(o, ", ") {
				oses = append(oses, osOf[x])
			}
		}
		sev := strings.TrimSpace(cells[4])
		if strings.HasPrefix(sev, "*tool*") {
			sev = sevTool
		}
		sevs := strings.Split(sev, ", ")
		for i, m := range tick.FindAllStringSubmatch(cells[1], -1) {
			id := m[1]
			doc[id] = true
			c := checkByID[id]
			if c == nil {
				t.Errorf("%s is in §12.15 but not in the table", id)
				continue
			}
			want := sevs[min(i, len(sevs)-1)]
			if c.Severity != want || !slices.Equal(c.OS, oses) {
				t.Errorf("%s: %s on %v, §12.15 says %s on %v", id, c.Severity, c.OS, want, oses)
			}
		}
	}
	for _, c := range checks {
		if !doc[c.ID] {
			t.Errorf("%s is not in §12.15", c.ID)
		}
		if c.Title == "" || c.Why == "" || c.Fix == "" || areaOf(c.Area) == nil || !idRe.MatchString(c.ID) {
			t.Errorf("%s: incomplete %+v", c.ID, c)
		}
		for _, o := range c.OS {
			if a := areaOf(c.Area); a != nil && !slices.Contains(a.OS, o) {
				t.Errorf("%s runs on %s, its area %s does not", c.ID, o, c.Area)
			}
		}
	}
	if len(checkByID) != len(checks) {
		t.Error("an ID is in the table twice")
	}
}

// Which checks a reason can hide is the protocol's too.
func TestReasonsMatchTheProtocol(t *testing.T) {
	_, table, ok := strings.Cut(section(t), "| Area | Reason | Checks it can hide |\n")
	if !ok {
		t.Fatal("no reason table in §12.15")
	}
	doc := map[string][]string{}
	for _, l := range strings.Split(table, "\n")[1:] {
		m := regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(l, -1)
		if !strings.HasPrefix(l, "| `") || len(m) < 3 {
			break
		}
		for _, x := range m[2:] {
			doc[m[0][1]+"/"+m[1][1]] = append(doc[m[0][1]+"/"+m[1][1]], x[1])
		}
	}
	_, table, _ = strings.Cut(section(t), "| Area | State | Reason that is a note there |\n")
	listed := map[string][]string{}
	for _, l := range strings.Split(table, "\n")[1:] {
		m := regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(l, -1)
		if !strings.HasPrefix(l, "| `") || len(m) < 3 {
			break
		}
		for _, x := range m[2:] {
			listed[m[0][1]] = append(listed[m[0][1]], m[1][1]+"/"+x[1])
		}
	}
	if !maps.EqualFunc(listed, notes, slices.Equal) {
		t.Errorf("notes %v, §12.15 has %v", notes, listed)
	}
	if !maps.EqualFunc(doc, limits, slices.Equal) {
		t.Errorf("limits %v, §12.15 has %v", limits, doc)
	}
}

// A check the clients name and the server does not know would be dropped from
// every report.
func TestClientChecksAreKnown(t *testing.T) {
	re := regexp.MustCompile(`\b(?:malware|signin|account|persist|config|vuln|harden|evt)\.[a-z0-9_]+`)
	for name, script := range map[string]string{"bootstrap.sh": client.BootstrapSH, "bootstrap.ps1": client.BootstrapPS1} {
		ids := re.FindAllString(script, -1)
		if len(ids) < 20 {
			t.Errorf("%s names only %d checks", name, len(ids))
		}
		for _, id := range ids {
			if checkByID[id] == nil {
				t.Errorf("%s names %s, which the server does not know", name, id)
			}
		}
	}
}

// The Windows client picks the findings that fit by its own copy of the
// severities, so a change here must reach $ScHigh and $ScLow too.
func TestWindowsSeveritiesMatch(t *testing.T) {
	listed := map[string]string{}
	for name, sev := range map[string]string{"ScHigh": High, "ScLow": Low} {
		m := regexp.MustCompile(`(?s)\$` + name + ` = @\((.*?)\)`).FindStringSubmatch(client.BootstrapPS1)
		if m == nil {
			t.Fatalf("no $%s in bootstrap.ps1", name)
		}
		for _, x := range regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(m[1], -1) {
			if listed[x[1]] != "" {
				t.Errorf("%s is listed twice", x[1])
			}
			listed[x[1]] = sev
			if c := checkByID[x[1]]; c == nil || !slices.Contains(c.OS, "windows") {
				t.Errorf("$%s has %s, which is no Windows check", name, x[1])
			}
		}
	}
	for _, c := range checks {
		if !slices.Contains(c.OS, "windows") || c.Severity == sevTool {
			continue // a rule brings its own severity
		}
		got := listed[c.ID]
		switch {
		case c.Area == AreaMalware:
			got = Critical
		case got == "":
			got = Medium
		}
		if got != c.Severity {
			t.Errorf("%s is %s here and %s in bootstrap.ps1", c.ID, c.Severity, got)
		}
	}
}

func TestToolsAndLevelsMatchTheProtocol(t *testing.T) {
	sec := section(t)
	m := regexp.MustCompile("set of approved tool IDs: ([^|]+) \\|").FindStringSubmatch(sec)
	if m == nil {
		t.Fatal("no tool IDs in §12.15")
	}
	var ids []string
	for _, x := range strings.Split(m[1], ",") {
		ids = append(ids, strings.Trim(strings.TrimSpace(x), "`"))
	}
	slices.Sort(ids)
	if !slices.Equal(ids, ToolIDs()) {
		t.Errorf("tools %v, §12.15 has %v", ToolIDs(), ids)
	}
	for _, l := range Levels {
		if !strings.Contains(sec, fmt.Sprintf("level %d %d s", l.Level, l.TimeoutSeconds)) {
			t.Errorf("level %d: %d s is not §12.15's", l.Level, l.TimeoutSeconds)
		}
		var want []string
		for _, x := range Tools {
			if x.MinLevel == l.Level {
				want = append(want, x.ID)
			}
		}
		if !slices.Equal(want, l.Tools) && len(want)+len(l.Tools) > 0 {
			t.Errorf("level %d lists %v, its tools are %v", l.Level, l.Tools, want)
		}
	}
}
