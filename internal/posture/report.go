// Package posture is device security posture (ADR-0015): the security.posture
// result a device sends (parsed and validated here, never trusted as it
// arrives), the server-side policy that turns its facts into findings, and
// the quarantine state machine (at risk until an admin clears it).
//
// A device reports on itself and a compromised one can lie, so posture only
// ever tightens: a clean report never lifts a quarantine; only an admin's
// Clear does.
package posture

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
)

// Marker starts the one output line that carries the report, followed by
// the run's ID and a space: "RH-POSTURE-V1 <run_id> <json>" (CLIENT_PROTOCOL
// §12.13). Anything else in the run's output is ignored, including marker
// lines with another run ID: text a probe echoes (a log line someone wrote)
// cannot know the ID of a run made later, so it cannot pass for the report.
const Marker = "RH-POSTURE-V1 "

const (
	// MaxLine: the runner caps the line at 8000 bytes; the server refuses
	// anything over 8 KiB.
	MaxLine    = 8192
	maxKeys    = 64
	maxThreats = 20
	maxHours   = 87600
	maxCount   = 100000
)

var (
	errNoReport    = errors.New("no posture line in the output")
	errAmbiguous   = errors.New("more than one posture line in the output")
	errTooLarge    = errors.New("the posture line is larger than 8 KiB")
	errBadJSON     = errors.New("the posture line is not a JSON object")
	errVersion     = errors.New("the posture report is not version 1")
	errTooManyKeys = errors.New("the posture report has too many fields")
	errNested      = errors.New("the posture report nests where it may not")
)

var (
	productRe = regexp.MustCompile(`^[A-Za-z0-9 ._()+-]{1,64}$`)
	versionRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
	threatRe  = regexp.MustCompile(`^[A-Za-z0-9 ._:/!()+-]{1,96}$`)
	probeRe   = regexp.MustCompile(`^[a-z_]{1,24}$`)
)

// Parse finds the posture line of run runID in its output and validates every
// fact on its own: a missing fact stays unknown, a bad one is dropped (and
// named in Dropped), unknown keys are ignored (a newer client), an invalid
// threat is dropped alone. The whole line is refused only when it is
// missing, too large, not one JSON object, has too many keys, nests anywhere
// but threats, or is not version 1.
func Parse(output []byte, runID string, now time.Time) (*model.PostureReport, error) {
	if runID == "" || strings.ContainsAny(runID, " \t\r\n") {
		return nil, errNoReport
	}
	prefix := []byte(Marker + runID + " ")
	var line []byte
	n := 0
	for _, l := range bytes.Split(output, []byte("\n")) {
		l = bytes.TrimRight(l, "\r")
		if bytes.HasPrefix(l, prefix) {
			line = l[len(prefix):]
			n++
		}
	}
	if line == nil {
		return nil, errNoReport
	}
	if n > 1 {
		// The client prints exactly one. Two with this run's ID cannot be
		// told apart, so the output is refused (audited device.posture
		// failure; the device's state is unchanged).
		return nil, errAmbiguous
	}
	if len(line) > MaxLine {
		return nil, errTooLarge
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var raw map[string]any
	if err := dec.Decode(&raw); err != nil || raw == nil {
		return nil, errBadJSON
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errBadJSON
	}
	if len(raw) > maxKeys {
		return nil, errTooManyKeys
	}
	if v, ok := raw["v"].(json.Number); !ok || v.String() != "1" {
		return nil, errVersion
	}
	for k, v := range raw {
		switch v.(type) {
		case map[string]any:
			return nil, errNested
		case []any:
			if k != "threats" {
				return nil, errNested
			}
		}
	}
	p := &parser{raw: raw, now: now}
	rep := &model.PostureReport{CollectedAt: now.UTC(), RunID: runID}
	rep.WindowDays = p.num("window_days", 1, 90)
	rep.AVProduct = p.str("av_product", productRe)
	rep.AVState = p.enum("av_state", "on", "off", "passive", "absent")
	rep.AVRealtime = p.enum("av_realtime", "on", "off")
	rep.AVTamper = p.enum("av_tamper", "on", "off")
	rep.AVSigVersion = p.str("av_sig_version", versionRe)
	rep.AVSigAgeHours = p.num("av_sig_age_hours", 0, maxHours)
	rep.QuickScanAgeHours = p.num("quick_scan_age_hours", 0, maxHours)
	rep.FullScanAgeHours = p.num("full_scan_age_hours", 0, maxHours)
	rep.Firewall = p.enum("firewall", "on", "partial", "off")
	rep.Gatekeeper = p.enum("gatekeeper", "on", "off")
	rep.SIP = p.enum("sip", "on", "off")
	rep.Encryption = p.enum("encryption", "on", "off")
	rep.MacEnforce = p.enum("mac_enforce", "enforcing", "permissive", "off")
	rep.XProtectVersion = p.str("xprotect_version", versionRe)
	rep.XPRLastRunHours = p.num("xpr_last_run_hours", 0, maxHours)
	rep.Clamd = p.enum("clamd", "on", "off")
	rep.LDPreload = p.enum("ld_preload", "on", "off")
	rep.RKHunterAgeHours = p.num("rkhunter_age_hours", 0, maxHours)
	rep.RKHunterWarnings = p.num("rkhunter_warnings", 0, maxCount)
	rep.ChkrootkitAgeHours = p.num("chkrootkit_age_hours", 0, maxHours)
	rep.ChkrootkitInfected = p.num("chkrootkit_infected", 0, maxCount)
	rep.ThreatsTotal = p.num("threats_total", 0, maxCount)
	rep.Threats = p.threats()
	rep.ProbeErrors = p.probes()
	slices.Sort(p.dropped)
	rep.Dropped = slices.Compact(p.dropped)
	return rep, nil
}

type parser struct {
	raw     map[string]any
	now     time.Time
	dropped []string
}

func (p *parser) drop(k string) { p.dropped = append(p.dropped, k) }

func (p *parser) str(k string, re *regexp.Regexp) string {
	v, ok := p.raw[k]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	s = strings.TrimSpace(s)
	if !ok || !re.MatchString(s) {
		p.drop(k)
		return ""
	}
	return s
}

func (p *parser) enum(k string, allowed ...string) string {
	v, ok := p.raw[k]
	if !ok {
		return ""
	}
	if s, _ := v.(string); slices.Contains(allowed, s) {
		return s
	}
	p.drop(k)
	return ""
}

func (p *parser) num(k string, lo, hi int64) *int {
	v, ok := p.raw[k]
	if !ok {
		return nil
	}
	n, ok := numberIn(v, lo, hi)
	if !ok {
		p.drop(k)
		return nil
	}
	return &n
}

func numberIn(v any, lo, hi int64) (int, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	x, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil || x < lo || x > hi {
		return 0, false
	}
	return int(x), true
}

// threats validates the list: at most maxThreats entries (more drops the
// rest), each a flat object; an invalid entry is dropped alone.
func (p *parser) threats() []model.PostureThreat {
	v, ok := p.raw["threats"]
	if !ok {
		return nil
	}
	list, ok := v.([]any)
	if !ok {
		p.drop("threats")
		return nil
	}
	if len(list) > maxThreats {
		p.drop("threats")
		list = list[:maxThreats]
	}
	var out []model.PostureThreat
	for _, e := range list {
		if t, ok := p.threat(e); ok {
			out = append(out, t)
		} else {
			p.drop("threats[]")
		}
	}
	return out
}

func (p *parser) threat(e any) (model.PostureThreat, bool) {
	m, ok := e.(map[string]any)
	if !ok || len(m) > 8 {
		return model.PostureThreat{}, false
	}
	var t model.PostureThreat
	t.Source, _ = m["source"].(string)
	if !slices.Contains([]string{"defender", "xprotect", "clamav"}, t.Source) {
		return t, false
	}
	t.Name, _ = m["name"].(string)
	if !ThreatNameOK(t.Name) {
		return t, false
	}
	t.State, _ = m["state"].(string)
	if !slices.Contains([]string{"active", "failed", "allowed", "remediated", "unknown"}, t.State) {
		return t, false
	}
	if v, ok := m["executed"]; ok {
		b, isBool := v.(bool)
		if !isBool {
			return t, false
		}
		t.Executed = &b
	}
	if v, ok := m["count"]; ok {
		n, ok := numberIn(v, 1, maxCount)
		if !ok {
			return t, false
		}
		t.Count = n
	}
	if v, ok := m["last_unix"]; ok {
		// A time out of range (a device clock running ahead, a forged date)
		// drops the time alone, never the detection: without a time the
		// detection counts as recent (Quarantines), so this fails closed.
		if n, ok := numberIn(v, 946684800, p.now.Add(24*time.Hour).Unix()); ok {
			at := time.Unix(int64(n), 0).UTC()
			t.LastAt = &at
		} else {
			p.drop("threats[].last_unix")
		}
	}
	for _, v := range m { // flat: no nested values
		switch v.(type) {
		case map[string]any, []any:
			return t, false
		}
	}
	return t, true
}

// ThreatNameOK is the rule for a threat signature name: allow-listed
// characters, at most 96, and nothing that looks like a path (at most one
// "/", never first; no "\").
func ThreatNameOK(s string) bool {
	return threatRe.MatchString(s) && strings.Count(s, "/") <= 1 && !strings.HasPrefix(s, "/")
}

func (p *parser) probes() []string {
	v, ok := p.raw["errors"]
	if !ok {
		return nil
	}
	s, _ := v.(string)
	var out []string
	for _, e := range strings.Split(s, ",") {
		if e = strings.TrimSpace(e); e == "" {
			continue
		}
		if !probeRe.MatchString(e) || len(out) >= 16 {
			p.drop("errors")
			break
		}
		if !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}
