package posture

// @feature:posture

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

var now = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func line(s string) []byte { return lineFor("r", s) }

func lineFor(run, s string) []byte { return []byte("probe output\n" + Marker + run + " " + s + "\n") }

func TestParseFullReport(t *testing.T) {
	last := now.Add(-48 * time.Hour).Unix()
	rep, err := Parse(lineFor("run1", fmt.Sprintf(`{"v":1,"window_days":14,"av_product":"Microsoft Defender","av_state":"on","av_realtime":"on",`+
		`"av_tamper":"on","av_sig_age_hours":5,"quick_scan_age_hours":30,"firewall":"partial","threats_total":1,"future_key":"x",`+
		`"threats":[{"source":"defender","name":"Virus:DOS/EICAR_Test_File","state":"remediated","executed":false,"count":1,"last_unix":%d}],"errors":"av_scan,firewall"}`, last)), "run1", now)
	if err != nil {
		t.Fatal(err)
	}
	if rep.AVProduct != "Microsoft Defender" || rep.AVState != "on" || *rep.AVSigAgeHours != 5 || rep.Firewall != "partial" || *rep.WindowDays != 14 {
		t.Errorf("facts: %+v", rep)
	}
	if len(rep.Threats) != 1 || rep.Threats[0].Name != "Virus:DOS/EICAR_Test_File" || *rep.Threats[0].Executed || rep.Threats[0].LastAt.Unix() != last {
		t.Errorf("threats: %+v", rep.Threats)
	}
	if !slices.Equal(rep.ProbeErrors, []string{"av_scan", "firewall"}) || len(rep.Dropped) != 0 || rep.RunID != "run1" {
		t.Errorf("errors %v dropped %v", rep.ProbeErrors, rep.Dropped)
	}
}

func TestParseDropsBadFactsAlone(t *testing.T) {
	rep, err := Parse(line(`{"v":1,"av_state":"maybe","av_sig_age_hours":-1,"firewall":"on","av_product":"<script>",`+
		`"window_days":91,"sip":true,"errors":"Bad Probe"}`), "r", now)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Firewall != "on" || rep.AVState != "" || rep.AVSigAgeHours != nil || rep.AVProduct != "" || rep.WindowDays != nil || rep.SIP != "" {
		t.Errorf("kept a bad fact: %+v", rep)
	}
	want := []string{"av_product", "av_sig_age_hours", "av_state", "errors", "sip", "window_days"}
	if !slices.Equal(rep.Dropped, want) {
		t.Errorf("dropped %v, want %v", rep.Dropped, want)
	}
}

func TestParseThreatValidation(t *testing.T) {
	ok := `{"source":"clamav","name":"Unix.Trojan.Mirai-1","state":"active"}`
	bad := []string{
		`{"source":"virustotal","name":"x","state":"active"}`,
		`{"source":"defender","name":"/Users/ada/secret.docx","state":"active"}`, // a path
		`{"source":"defender","name":"a/b/c","state":"active"}`,                  // two slashes
		`{"source":"defender","name":"C:\\Users\\ada","state":"active"}`,         // backslash
		`{"source":"defender","name":"x","state":"gone"}`,
		`{"source":"defender","name":"x","state":"active","executed":"yes"}`,
		`{"source":"defender","name":"x","state":"active","count":0}`,
		`{"source":"defender","name":"x","state":"active","nested":{"a":1}}`,
		`"just a string"`,
	}
	rep, err := Parse(line(`{"v":1,"threats":[`+ok+`,`+strings.Join(bad, ",")+`]}`), "r", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Threats) != 1 || rep.Threats[0].Name != "Unix.Trojan.Mirai-1" || !slices.Contains(rep.Dropped, "threats[]") {
		t.Errorf("threats %+v dropped %v", rep.Threats, rep.Dropped)
	}
	// More than 20: the rest is dropped.
	many := make([]string, 21)
	for i := range many {
		many[i] = fmt.Sprintf(`{"source":"defender","name":"T%d","state":"remediated"}`, i)
	}
	rep, _ = Parse(line(`{"v":1,"threats":[`+strings.Join(many, ",")+`]}`), "r", now)
	if len(rep.Threats) != 20 || !slices.Contains(rep.Dropped, "threats") {
		t.Errorf("21 threats: kept %d, dropped %v", len(rep.Threats), rep.Dropped)
	}
}

// A detection time out of range (a clock running ahead, a forged date) drops
// the time alone: the detection is kept, has no time, and so still
// quarantines (fail closed).
func TestParseBadTimeKeepsTheDetection(t *testing.T) {
	future := now.Add(72 * time.Hour).Unix()
	rep, err := Parse(line(fmt.Sprintf(`{"v":1,"threats":[`+
		`{"source":"defender","name":"Trojan:Win32/Future","state":"remediated","executed":true,"last_unix":%d},`+
		`{"source":"clamav","name":"Unix.Trojan.Old-1","state":"active","last_unix":1}]}`, future)), "r", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Threats) != 2 || rep.Threats[0].LastAt != nil || rep.Threats[1].LastAt != nil {
		t.Fatalf("threats %+v", rep.Threats)
	}
	if !slices.Equal(rep.Dropped, []string{"threats[].last_unix"}) {
		t.Errorf("dropped %v", rep.Dropped)
	}
	for _, th := range rep.Threats {
		if !Quarantines(th, model.Settings{}, now) {
			t.Errorf("%s does not quarantine", th.Name)
		}
	}
}

// A report that could not read detections is "incomplete", never "ok": it
// says nothing about threats. At risk stays at risk.
func TestBriefIncomplete(t *testing.T) {
	rep := model.PostureReport{CollectedAt: now, ProbeErrors: []string{"firewall", "clamd_journal"}}
	p := &model.DevicePosture{Latest: &rep}
	if b := BriefOf(p); b.State != "incomplete" || b.CheckedAt == nil {
		t.Errorf("brief %+v", b)
	}
	if got := Incomplete(&rep); !slices.Equal(got, []string{"clamd_journal"}) {
		t.Errorf("incomplete %v", got)
	}
	rep.ProbeErrors = []string{"firewall"}
	if b := BriefOf(p); b.State != "ok" {
		t.Errorf("non-threat probe: %+v", b)
	}
	rep.Dropped = []string{"threats_total"}
	if b := BriefOf(p); b.State != "incomplete" {
		t.Errorf("threats_total refused: %+v", b)
	}
	p.State = model.PostureAtRisk
	if b := BriefOf(p); b.State != "at_risk" {
		t.Errorf("at risk: %+v", b)
	}
	if Incomplete(nil) != nil {
		t.Error("nil report")
	}
}

func TestParseRefusesWholeLine(t *testing.T) {
	for name, out := range map[string][]byte{
		"missing":   []byte("no marker here\n"),
		"version":   line(`{"v":2}`),
		"no v":      line(`{"av_state":"on"}`),
		"not json":  line(`{"v":1`),
		"array":     line(`[1]`),
		"trailing":  line(`{"v":1} {"v":1}`),
		"nested":    line(`{"v":1,"av":{"state":"on"}}`),
		"list":      line(`{"v":1,"errors":["a"]}`),
		"too large": line(`{"v":1,"pad":"` + strings.Repeat("x", MaxLine) + `"}`),
		"keys": line(func() string {
			var b strings.Builder
			b.WriteString(`{"v":1`)
			for i := 0; i < 64; i++ {
				fmt.Fprintf(&b, `,"k%d":1`, i)
			}
			return b.String() + "}"
		}()),
	} {
		if _, err := Parse(out, "r", now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Only a line with this run's ID counts, and exactly one: a planted line
// cannot know a later run's ID; two with it are refused.
func TestParseOneLineOfThisRun(t *testing.T) {
	// A planted line (another run's ID, or none) is ignored, not counted.
	out := []byte(Marker + `{"v":1,"av_state":"off"}` + "\n" + Marker + "run_other " + `{"v":1,"av_state":"off"}` + "\n" +
		Marker + "r " + `{"v":1,"av_state":"on"}` + "\r\n")
	if rep, err := Parse(out, "r", now); err != nil || rep.AVState != "on" {
		t.Fatalf("%+v %v", rep, err)
	}
	if _, err := Parse(out, "run_missing", now); err == nil {
		t.Fatal("a line with another run's ID was accepted")
	}
	two := []byte(Marker + "r " + `{"v":1,"av_state":"off"}` + "\n" + Marker + "r " + `{"v":1,"av_state":"on"}` + "\r\n")
	if _, err := Parse(two, "r", now); err == nil {
		t.Fatal("two posture lines accepted")
	}
}

// A device sending many threats cannot push an admin's finding out.
func TestCapKeepsManualFindings(t *testing.T) {
	p := &model.DevicePosture{DeviceID: "d"}
	Mark(p, ReasonManual, "seen beaconing", now)
	var fs []model.PostureFinding
	for i := 0; i < 2*maxFindings; i++ {
		fs = append(fs, model.PostureFinding{Key: fmt.Sprint(i), Reason: ReasonThreat})
	}
	mark(p, fs, now)
	if len(p.Findings) != maxFindings || p.Findings[0].Reason != ReasonManual || p.Findings[maxFindings-2].Key != fmt.Sprint(2*maxFindings-1) ||
		p.Findings[maxFindings-1].Reason != ReasonMore || len(p.Findings[maxFindings-1].More) != 2*maxFindings-(maxFindings-2) {
		t.Fatalf("%d findings, first %+v, last %+v", len(p.Findings), p.Findings[0], p.Findings[len(p.Findings)-1])
	}
}

// More detections than are listed: one entry stands for the rest, and one
// Clear acknowledges them all.
func TestOneClearCoversABatch(t *testing.T) {
	var ts []model.PostureThreat
	for i := range 200 { // the most one scan reports
		ts = append(ts, model.PostureThreat{Source: "clamav", Name: fmt.Sprintf("Evil-%d", i), State: "unknown"})
	}
	p := &model.DevicePosture{DeviceID: "d"}
	added, entered := RecordScan(p, ts, model.Settings{}, now)
	last := p.Findings[len(p.Findings)-1]
	if !entered || len(added) != 200 || len(p.Findings) != maxFindings || last.Reason != ReasonMore || last.Note != "+151 more detections. Clear acknowledges them too." {
		t.Fatalf("entered %v, %d added, %d listed, last %+v", entered, len(added), len(p.Findings), last)
	}
	if n := findingNames(added); len(n) != maxNames+1 || n[maxNames] != "+180 more" {
		t.Errorf("names: %v", n)
	}
	if again, _ := RecordScan(p, ts, model.Settings{}, now); len(again) != 0 {
		t.Errorf("%d found again as new", len(again))
	}
	if n := findingNames(Clear(p, "usr_1", now)); n[len(n)-1] != "+180 more" {
		t.Errorf("acknowledged: %v", n)
	}
	if again, entered := RecordScan(p, ts, model.Settings{}, now.Add(time.Hour)); entered || len(again) != 0 || p.State != model.PostureClear {
		t.Errorf("after one Clear: %d new, state %q", len(again), p.State)
	}
	// The acknowledgment of a detection without a time still expires.
	if _, entered := RecordScan(p, ts, model.Settings{}, now.Add(AckUntimedFor)); !entered {
		t.Error("acknowledged forever")
	}
}

func ptrb(b bool) *bool { return &b }

func ago(d time.Duration) *time.Time { t := now.Add(-d); return &t }

func TestPolicy(t *testing.T) {
	set := model.Settings{PostureIgnore: []string{"PUA:Win32/Ignored"}}
	cases := []struct {
		t    model.PostureThreat
		want bool
	}{
		{model.PostureThreat{Source: "defender", Name: "A", State: "active"}, true},
		{model.PostureThreat{Source: "defender", Name: "A", State: "failed"}, true},
		{model.PostureThreat{Source: "defender", Name: "A", State: "allowed"}, true},
		{model.PostureThreat{Source: "defender", Name: "A", State: "remediated", Executed: ptrb(true), LastAt: ago(24 * time.Hour)}, true},
		{model.PostureThreat{Source: "defender", Name: "A", State: "remediated", Executed: ptrb(true), LastAt: ago(15 * 24 * time.Hour)}, false},
		{model.PostureThreat{Source: "defender", Name: "A", State: "remediated", Executed: ptrb(false), LastAt: ago(time.Hour)}, false},
		{model.PostureThreat{Source: "defender", Name: "A", State: "remediated"}, false},
		{model.PostureThreat{Source: "clamav", Name: "A", State: "unknown"}, true},
		{model.PostureThreat{Source: "defender", Name: "A", State: "unknown"}, false},
		{model.PostureThreat{Source: "defender", Name: "PUA:Win32/Ignored", State: "active"}, false},
	}
	for _, c := range cases {
		if got := Quarantines(c.t, set, now); got != c.want {
			t.Errorf("%+v: got %v", c.t, got)
		}
	}
}

func TestStateMachine(t *testing.T) {
	set := model.Settings{}
	p := &model.DevicePosture{DeviceID: "d"}
	clean := model.PostureReport{CollectedAt: now, RunID: "r0"}
	if added, entered := Record(p, clean, set, now); added != nil || entered || p.State != model.PostureClear {
		t.Fatal("a clean report changed state")
	}
	bad := model.PostureThreat{Source: "defender", Name: "Trojan:Win32/X", State: "active", LastAt: ago(time.Hour)}
	rep := model.PostureReport{CollectedAt: now, RunID: "r1", Threats: []model.PostureThreat{bad}}
	added, entered := Record(p, rep, set, now)
	if !entered || len(added) != 1 || p.State != model.PostureAtRisk || p.Since == nil {
		t.Fatalf("finding did not quarantine: %+v", p)
	}
	// The same detection again: nothing new; a clean report does not clear.
	if added, entered := Record(p, rep, set, now); added != nil || entered {
		t.Fatal("the same finding counted twice")
	}
	if Record(p, clean, set, now); p.State != model.PostureAtRisk {
		t.Fatal("a clean report lifted the quarantine")
	}
	acked := Clear(p, "u1", now)
	if len(acked) != 1 || p.State != model.PostureClear || len(p.Findings) != 0 || p.ClearedBy != "u1" {
		t.Fatalf("clear: %+v", p)
	}
	// Acknowledged: the same detection in a later report does not quarantine.
	if _, entered := Record(p, rep, set, now); entered || p.State != model.PostureClear {
		t.Fatal("an acknowledged finding quarantined again")
	}
	// A later detection of the same threat does.
	again := bad
	again.LastAt = ago(time.Minute)
	if _, entered := Record(p, model.PostureReport{CollectedAt: now, Threats: []model.PostureThreat{again}}, set, now); !entered {
		t.Fatal("a new detection did not quarantine")
	}
	if len(p.History) != 6 {
		t.Errorf("history %d", len(p.History))
	}
	for i := 0; i < 12; i++ {
		Record(p, clean, set, now)
	}
	if len(p.History) != model.PostureHistoryMax || p.Latest == nil {
		t.Errorf("history not capped: %d", len(p.History))
	}
}

func TestMarkAndInherit(t *testing.T) {
	st := model.NewState()
	st.Devices["old"] = &model.Device{Meta: model.Meta{ID: "old"}, Name: "ada-mac", Hostname: "ada-mac", OS: "macos", Serial: "C02XYZ"}
	later := now.Add(time.Minute)
	st.Devices["new"] = &model.Device{Meta: model.Meta{ID: "new", CreatedAt: later}, Name: "ada-mac-2", Hostname: "other", OS: "macos", Serial: "C02XYZ"}
	st.Devices["unrelated"] = &model.Device{Meta: model.Meta{ID: "unrelated"}, Hostname: "bob", OS: "linux"}
	never := func(a, b *model.Device) bool { return false }
	if Inherit(st, st.Devices["new"], never, now) != nil {
		t.Fatal("inherited from a clear device")
	}
	st.DevicePosture["old"] = &model.DevicePosture{DeviceID: "old"}
	if !Mark(st.DevicePosture["old"], ReasonManual, "seen beaconing", now) || Mark(st.DevicePosture["old"], ReasonManual, "", now) {
		t.Fatal("mark: entered twice or not at all")
	}
	if o := Inherit(st, st.Devices["new"], never, now); o == nil || o.ID != "old" || !AtRisk(st, "new") {
		t.Fatal("same serial did not inherit the quarantine")
	}
	if f := st.DevicePosture["new"].Findings[0]; f.Reason != ReasonReenrolled || !strings.Contains(f.Note, "ada-mac") {
		t.Errorf("finding %+v", f)
	}
	if Inherit(st, st.Devices["unrelated"], never, now) != nil || AtRisk(st, "unrelated") {
		t.Fatal("an unrelated device inherited")
	}
	same := func(a, b *model.Device) bool { return a.OS == b.OS && a.Hostname == b.Hostname }
	st.Devices["third"] = &model.Device{Meta: model.Meta{ID: "third", CreatedAt: later}, Hostname: "ada-mac", OS: "macos"}
	if Inherit(st, st.Devices["third"], same, now) == nil {
		t.Fatal("same hostname and OS did not inherit")
	}
	// Another group: never matched (identity is device-reported; a device in
	// one group must not quarantine another group's new entries).
	st.Devices["elsewhere"] = &model.Device{Meta: model.Meta{ID: "elsewhere", CreatedAt: later}, GroupID: "grp_other", Hostname: "ada-mac", OS: "macos", Serial: "C02XYZ"}
	if Inherit(st, st.Devices["elsewhere"], same, now) != nil || AtRisk(st, "elsewhere") {
		t.Fatal("a device in another group inherited the quarantine")
	}
	// Enrolled before the quarantine began: not a re-enrollment.
	st.Devices["before"] = &model.Device{Meta: model.Meta{ID: "before", CreatedAt: now.Add(-time.Hour)}, Hostname: "ada-mac", OS: "macos"}
	if Inherit(st, st.Devices["before"], same, now) != nil {
		t.Fatal("a device older than the quarantine inherited it")
	}
	// Cleared by an admin: the old entry still at risk does not re-mark it.
	Clear(st.DevicePosture["new"], "u1", now)
	if Inherit(st, st.Devices["new"], never, now) != nil || AtRisk(st, "new") {
		t.Fatal("a cleared device inherited again")
	}
}

// One report listing the same detection twice (two log lines for one
// clamd hit) makes one finding, not two.
func TestRecordDedupesWithinOneReport(t *testing.T) {
	p := &model.DevicePosture{DeviceID: "d"}
	bad := model.PostureThreat{Source: "defender", Name: "Trojan:Win32/X", State: "active", LastAt: ago(time.Hour)}
	rep := model.PostureReport{CollectedAt: now, RunID: "r1", Threats: []model.PostureThreat{bad, bad}}
	if added, _ := Record(p, rep, model.Settings{}, now); len(added) != 1 || len(p.Findings) != 1 {
		t.Fatalf("added %d, findings %d, want 1 and 1", len(added), len(p.Findings))
	}
}

// A detection that carries no time is the same key every report, so its
// acknowledgment would last forever: it expires after AckUntimedFor, and
// the finding (still reported) quarantines and alerts again. One with a
// time stays acknowledged (a later detection is a new key anyway).
func TestUntimedAcknowledgmentExpires(t *testing.T) {
	set := model.Settings{}
	p := &model.DevicePosture{DeviceID: "d"}
	untimed := model.PostureThreat{Source: "clamav", Name: "Eicar-Test", State: "unknown"}
	timed := model.PostureThreat{Source: "defender", Name: "Trojan:Win32/X", State: "active", LastAt: ago(time.Hour)}
	rep := model.PostureReport{CollectedAt: now, Threats: []model.PostureThreat{untimed, timed}}
	if _, entered := Record(p, rep, set, now); !entered {
		t.Fatal("not quarantined")
	}
	Clear(p, "u1", now)
	day := 24 * time.Hour
	if _, entered := Record(p, rep, set, now.Add(29*day)); entered {
		t.Fatal("acknowledgment expired before 30 days")
	}
	later := now.Add(31 * day)
	added, entered := Record(p, rep, set, later)
	if !entered || len(added) != 1 || added[0].Threat.Name != "Eicar-Test" {
		t.Fatalf("untimed finding did not come back after 30 days: entered=%v added=%+v", entered, added)
	}
	if !strings.Contains(added[0].Note, "30 days") {
		t.Errorf("finding does not say why it is back: %q", added[0].Note)
	}
	// Clearing again acknowledges it for another 30 days from then.
	Clear(p, "u1", later)
	if _, entered := Record(p, rep, set, later.Add(29*day)); entered {
		t.Fatal("re-acknowledged finding came back early")
	}
	if len(p.AckedAt) > 1 {
		t.Errorf("ack times kept for timed findings: %v", p.AckedAt)
	}
}

// An acknowledgment stored before ack times were kept counts from the clear.
func TestUntimedAcknowledgmentWithoutTimeUsesClear(t *testing.T) {
	cleared := now.Add(-40 * 24 * time.Hour)
	untimed := model.PostureThreat{Source: "clamav", Name: "Eicar-Test", State: "unknown"}
	p := &model.DevicePosture{DeviceID: "d", Acked: []string{Key(untimed)}, ClearedAt: &cleared}
	if _, entered := Record(p, model.PostureReport{CollectedAt: now, Threats: []model.PostureThreat{untimed}}, model.Settings{}, now); !entered {
		t.Fatal("old untimed acknowledgment did not expire")
	}
}
