package secscan

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/posture"
)

// Marker starts every report line, followed by the run's ID, a space and one
// flat JSON object (CLIENT_PROTOCOL §12.15). All other output is ignored,
// also marker lines with another run ID: a file name or log line someone
// wrote earlier cannot know the ID of a run made later.
const Marker = "RH-SCAN-V1 "

const (
	maxLine     = 1024 // the whole line, marker included
	maxFindings = 200
	maxSubject  = 200
	maxKeys     = 16
	maxDropped  = 50
	maxCount    = 1000000
	maxFiles    = 1000000000000
	minUnix     = 946684800 // 2000-01-01
)

var (
	errNoReport = errors.New("no scan report in the output")
	errHead     = errors.New("the scan report does not start with a valid head line")
	errTwoHeads = errors.New("more than one head line in the scan report")
	errAfterEnd = errors.New("the scan report goes on after its end line")
	errLevel    = errors.New("the scan report is for another level than the run")
)

var (
	idRe      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,23}\.[a-z0-9_]{1,40}$`)
	reasonRe  = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)
	versionRe = regexp.MustCompile(`^[A-Za-z0-9._+~:-]{1,48}$`)
)

// Parse reads the report of run runID (a scan of level on os) from its
// output. The report is refused as a whole when it has no valid head line
// first, two heads, lines after its end, or another level. Everything else is
// judged line by line and field by field: what is not allowed is left out
// and named in Dropped, so the report shows as incomplete, never as clean. A
// missing end line (the output was cut) leaves Ended false.
func Parse(output []byte, runID, os string, level int, now time.Time) (*model.ScanReport, error) {
	if runID == "" || strings.ContainsAny(runID, " \t\r\n") {
		return nil, errNoReport
	}
	prefix := []byte(Marker + runID + " ")
	p := &parser{os: os, now: now, cover: map[string]model.ScanCover{}}
	for _, l := range bytes.Split(output, []byte("\n")) {
		l = bytes.TrimRight(l, "\r")
		if !bytes.HasPrefix(l, prefix) {
			continue
		}
		if p.rep != nil && p.rep.Ended {
			return nil, errAfterEnd
		}
		var m fields
		if len(l) <= maxLine {
			m = decodeLine(l[len(prefix):])
		}
		kind, _ := m["t"].(string)
		if p.rep == nil {
			if kind != "head" {
				return nil, errHead
			}
			if err := p.head(m, runID, level); err != nil {
				return nil, err
			}
			continue
		}
		switch kind {
		case "head":
			return nil, errTwoHeads
		case "cover":
			p.coverLine(m)
		case "f":
			p.lines++
			p.finding(m)
		case "end":
			p.end(m)
		default: // not a flat object, too long, or a kind this server does not know
			p.drop("line")
		}
	}
	if p.rep == nil {
		return nil, errNoReport
	}
	for _, a := range Areas(level, os) {
		c, ok := p.cover[a]
		if !ok {
			c = model.ScanCover{Area: a, Status: "unavailable", Reason: "not_reported"}
		}
		p.rep.Coverage = append(p.rep.Coverage, c)
	}
	sortFindings(p.rep.Findings)
	slices.Sort(p.rep.Dropped)
	return p.rep, nil
}

// fields is one report line's object: flat, numbers as json.Number.
type fields map[string]any

// decodeLine returns nil for anything but one flat JSON object in printable ASCII.
func decodeLine(b []byte) fields {
	if !printable(string(b)) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m fields
	if err := dec.Decode(&m); err != nil || len(m) > maxKeys {
		return nil
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil
	}
	for _, v := range m {
		switch v.(type) {
		case map[string]any, []any:
			return nil
		}
	}
	return m
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

type parser struct {
	os    string
	now   time.Time
	rep   *model.ScanReport
	cover map[string]model.ScanCover
	lines int // f lines seen, refused ones included
}

func (p *parser) drop(what string) {
	if len(p.rep.Dropped) < maxDropped && !slices.Contains(p.rep.Dropped, what) {
		p.rep.Dropped = append(p.rep.Dropped, what)
	}
}

// num reads an optional whole number; one out of range is dropped alone.
func (p *parser) num(m fields, line, k string, lo, hi int64) (int64, bool) {
	v, ok := m[k]
	if !ok {
		return 0, false
	}
	if n, isNum := v.(json.Number); isNum {
		if x, err := strconv.ParseInt(n.String(), 10, 64); err == nil && x >= lo && x <= hi {
			return x, true
		}
	}
	p.drop(line + "." + k)
	return 0, false
}

func (p *parser) at(m fields, line, k string) *time.Time {
	n, ok := p.num(m, line, k, minUnix, p.now.Add(24*time.Hour).Unix())
	if !ok {
		return nil
	}
	t := time.Unix(n, 0).UTC()
	return &t
}

func (p *parser) head(m fields, runID string, level int) error {
	v, _ := m["v"].(json.Number)
	l, _ := m["level"].(json.Number)
	if v.String() != "1" {
		return errHead
	}
	if l.String() != strconv.Itoa(level) {
		return errLevel
	}
	p.rep = &model.ScanReport{RunID: runID, CollectedAt: p.now.UTC(), Level: level}
	if n, ok := p.num(m, "head", "window_days", 1, 366); ok {
		p.rep.WindowDays = int(n)
	}
	p.rep.StartedAt = p.at(m, "head", "started_unix")
	if b, ok := m["baseline"]; ok {
		if s, _ := b.(string); s == "new" || s == "known" {
			p.rep.Baseline = s
		} else {
			p.drop("head.baseline")
		}
	}
	tools, ok := m["tools"]
	if !ok || tools == "" {
		return nil
	}
	s, _ := tools.(string)
	for _, e := range strings.Split(s, ",") {
		id, ver, _ := strings.Cut(e, "=")
		dup := slices.ContainsFunc(p.rep.Tools, func(t model.ScanTool) bool { return t.ID == id })
		if dup || !slices.ContainsFunc(Tools, func(t Tool) bool { return t.ID == id }) || !versionRe.MatchString(ver) {
			p.drop("head.tools")
			continue
		}
		p.rep.Tools = append(p.rep.Tools, model.ScanTool{ID: id, Version: ver})
	}
	return nil
}

func (p *parser) coverLine(m fields) {
	id, _ := m["a"].(string)
	if !slices.Contains(Areas(p.rep.Level, p.os), id) {
		p.drop("cover.a")
		return
	}
	c := model.ScanCover{Area: id}
	c.Status, _ = m["s"].(string)
	if !slices.Contains([]string{"ok", "partial", "unavailable", "skipped"}, c.Status) {
		p.drop("cover.s")
		return
	}
	if r, ok := m["r"]; ok {
		if s, _ := r.(string); reasonRe.MatchString(s) {
			c.Reason = s
		} else {
			p.drop("cover.r")
		}
	}
	if old, twice := p.cover[id]; twice {
		p.drop("cover")
		if old.Status != "ok" {
			return // of two answers for one area, one that is not ok stands
		}
	}
	p.cover[id] = c
}

func (p *parser) finding(m fields) {
	id, _ := m["id"].(string)
	if !idRe.MatchString(id) {
		p.drop("f.id")
		return
	}
	c := checkByID[id]
	if c == nil || !slices.Contains(c.OS, p.os) {
		p.drop("id:" + id)
		return
	}
	f := model.ScanFinding{ID: id}
	f.Subject, _ = m["sub"].(string)
	f.Subject = strings.TrimSpace(f.Subject)
	if f.Subject == "" || len(f.Subject) > maxSubject || !printable(f.Subject) {
		p.drop("f.sub")
		return
	}
	if id == malwareID {
		if _, ok := threatOf(&f); !ok {
			p.drop("f.sub")
			return
		}
	}
	sev, sent := m["sev"]
	if c.Severity == sevTool {
		f.Severity, _ = sev.(string)
		if !slices.Contains(severities, f.Severity) {
			p.drop("f.sev")
			return
		}
	} else if sent {
		p.drop("f.sev") // the server's severity stands
	}
	if n, ok := p.num(m, "f", "n", 1, maxCount); ok {
		f.Count = int(n)
	}
	// A time out of range is dropped alone, never the finding.
	f.LastAt = p.at(m, "f", "last_unix")
	for i := range p.rep.Findings { // the same thing twice is one finding
		o := &p.rep.Findings[i]
		if o.ID == f.ID && o.Subject == f.Subject {
			o.Count = min(max(o.Count, 1)+max(f.Count, 1), maxCount)
			if f.LastAt != nil && (o.LastAt == nil || f.LastAt.After(*o.LastAt)) {
				o.LastAt = f.LastAt
			}
			return
		}
	}
	if len(p.rep.Findings) >= maxFindings {
		p.drop("f")
		return
	}
	p.rep.Findings = append(p.rep.Findings, f)
}

func (p *parser) end(m fields) {
	p.rep.Ended = true
	n, ok := m["f"].(json.Number)
	if !ok || n.String() != strconv.Itoa(p.lines) {
		p.drop("end.f") // lines were lost on the way
	}
	if c, ok := m["capped"]; ok {
		if b, isBool := c.(bool); isBool {
			p.rep.Capped = b
		} else {
			p.drop("end.capped")
		}
	}
	if n, ok := p.num(m, "end", "lynis_index", 0, 100); ok {
		x := int(n)
		p.rep.LynisIndex = &x
	}
	if n, ok := p.num(m, "end", "files", 0, maxFiles); ok {
		p.rep.Files = &n
	}
}

func sortFindings(fs []model.ScanFinding) {
	slices.SortStableFunc(fs, func(a, b model.ScanFinding) int {
		if d := slices.Index(severities, severityOf(&a)) - slices.Index(severities, severityOf(&b)); d != 0 {
			return d
		}
		if d := areaRank(checkByID[a.ID].Area) - areaRank(checkByID[b.ID].Area); d != 0 {
			return d
		}
		if d := strings.Compare(a.ID, b.ID); d != 0 {
			return d
		}
		return strings.Compare(a.Subject, b.Subject)
	})
}

// malwareID is the one check whose findings go to the posture policy.
const malwareID = "malware.detected"

// threatOf reads a malware.detected subject, "source|signature name|state",
// with the rules for a detection in a posture report (§12.13).
//
// A ClamAV detection gets no time: clamscan has none of its own, only the
// time of the scan, and with that every scan would look like a new detection
// and undo an admin's Clear.
func threatOf(f *model.ScanFinding) (model.PostureThreat, bool) {
	parts := strings.Split(f.Subject, "|")
	if len(parts) != 3 {
		return model.PostureThreat{}, false
	}
	t := model.PostureThreat{Source: parts[0], Name: parts[1], State: parts[2], Count: f.Count}
	if t.Source != "clamav" {
		t.LastAt = f.LastAt
	}
	ok := (t.Source == "clamav" || t.Source == "defender") && posture.ThreatNameOK(t.Name) &&
		slices.Contains([]string{"active", "failed", "allowed", "remediated", "unknown"}, t.State)
	return t, ok
}

// Threats are the confirmed detections in rep.
func Threats(rep *model.ScanReport) []model.PostureThreat {
	var out []model.PostureThreat
	for i := range rep.Findings {
		if rep.Findings[i].ID == malwareID {
			if t, ok := threatOf(&rep.Findings[i]); ok {
				out = append(out, t)
			}
		}
	}
	return out
}

// Counts are findings per severity.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// CountsOf counts the findings of rep.
func CountsOf(rep *model.ScanReport) Counts {
	var c Counts
	for i := range rep.Findings {
		switch severityOf(&rep.Findings[i]) {
		case Critical:
			c.Critical++
		case High:
			c.High++
		case Medium:
			c.Medium++
		case Low:
			c.Low++
		case Info:
			c.Info++
		}
	}
	return c
}

func (c Counts) total() int { return c.Critical + c.High + c.Medium + c.Low + c.Info }

// Uncovered counts the areas of rep that are not ok.
func Uncovered(rep *model.ScanReport) int {
	n := 0
	for _, c := range rep.Coverage {
		if c.Status != "ok" {
			n++
		}
	}
	return n
}

// Complete: every area is ok, the end line arrived and nothing was refused.
// Only such a report without findings may be shown as clean.
func Complete(rep *model.ScanReport) bool {
	return rep.Ended && len(rep.Dropped) == 0 && Uncovered(rep) == 0
}

// stateOf is a report in one word.
func stateOf(rep *model.ScanReport) string {
	switch {
	case CountsOf(rep).total() > 0:
		return "findings"
	case !Complete(rep):
		return "incomplete"
	}
	return "ok"
}

func hasFinding(fs []model.ScanFinding, f *model.ScanFinding) bool {
	return slices.ContainsFunc(fs, func(o model.ScanFinding) bool { return o.ID == f.ID && o.Subject == f.Subject })
}

// previous is the newest report before reports[0] of the same or a higher
// level: a lower one did not look everywhere, so nothing can be said from it.
func previous(reports []model.ScanReport) *model.ScanReport {
	for i := 1; i < len(reports); i++ {
		if reports[i].Level >= reports[0].Level {
			return &reports[i]
		}
	}
	return nil
}

// resolved are the findings of prev that are gone from now. Only what now
// really looked at counts: an area it covered fully, in a report nothing is
// missing from. After a new baseline the "new item" checks say nothing.
func resolved(now, prev *model.ScanReport) []model.ScanFinding {
	if prev == nil || !now.Ended || now.Capped || len(now.Dropped) > 0 {
		return nil
	}
	covered := map[string]bool{}
	for _, c := range now.Coverage {
		covered[c.Area] = c.Status == "ok"
	}
	var out []model.ScanFinding
	for i := range prev.Findings {
		f := &prev.Findings[i]
		c := checkByID[f.ID]
		judged := c != nil && covered[c.Area] && !(now.Baseline == "new" && strings.Contains(f.ID, ".new_"))
		if judged && !hasFinding(now.Findings, f) {
			out = append(out, *f)
		}
	}
	return out
}
