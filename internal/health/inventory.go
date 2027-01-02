// Package health is device health (ADR-0010): the system.inventory result a
// device sends (parsed and validated here, never trusted as it arrives), the
// health rules evaluated over what the server knows plus that inventory, the
// fleet summary, and the job that keeps the collection schedule in line with
// Settings and hands newly critical devices to the notifier.
package health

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

// Marker starts the one output line that carries the inventory
// (CLIENT_PROTOCOL §12.7); anything else in the run's output is ignored.
const Marker = "RH-INVENTORY-V1 "

// Size limits: the runner caps the line at MaxLine bytes, and the server
// refuses a longer one (or one with more than maxKeys keys).
const (
	MaxLine = 8192
	maxKeys = 64
)

var (
	errNoInventory = errors.New("no inventory line in the output")
	errTooLarge    = errors.New("the inventory line is larger than 8 KiB")
	errBadJSON     = errors.New("the inventory line is not a JSON object")
	errVersion     = errors.New("the inventory is not version 1")
	errTooManyKeys = errors.New("the inventory has too many fields")
)

var (
	osNameRe    = regexp.MustCompile(`^[A-Za-z0-9 ._()/+-]{1,64}$`)
	osVersionRe = regexp.MustCompile(`^[A-Za-z0-9._ -]{1,32}$`)
	osBuildRe   = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,48}$`)
	conditionRe = regexp.MustCompile(`^[A-Za-z][A-Za-z ]{0,31}$`)
	probeRe     = regexp.MustCompile(`^[a-z_]{1,24}$`)
)

// Parse finds the last inventory line in a run's output and validates every
// fact on its own: a fact that is missing stays unknown, a fact that is out of
// range or has odd characters is dropped (and named in Dropped), unknown keys
// are ignored (a newer client), and the whole line is refused only when it is
// too large, not JSON, or not version 1.
func Parse(output []byte, runID string, now time.Time) (*model.Inventory, error) {
	var line []byte
	for _, l := range bytes.Split(output, []byte("\n")) {
		l = bytes.TrimRight(l, "\r")
		if bytes.HasPrefix(l, []byte(Marker)) {
			line = l[len(Marker):]
		}
	}
	if line == nil {
		return nil, errNoInventory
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
	if _, err := dec.Token(); err != io.EOF { // nothing after the object
		return nil, errBadJSON
	}
	if len(raw) > maxKeys {
		return nil, errTooManyKeys
	}
	if v, ok := raw["v"].(json.Number); !ok || v.String() != "1" {
		return nil, errVersion
	}
	inv := &model.Inventory{CollectedAt: now.UTC(), RunID: runID}
	drop := func(k string) { inv.Dropped = append(inv.Dropped, k) }
	str := func(k string, re *regexp.Regexp) string {
		v, ok := raw[k]
		if !ok {
			return ""
		}
		s, ok := v.(string)
		s = strings.TrimSpace(s)
		if !ok || !re.MatchString(s) {
			drop(k)
			return ""
		}
		return s
	}
	num := func(k string, lo, hi int64) *int64 {
		v, ok := raw[k]
		if !ok {
			return nil
		}
		n, ok := v.(json.Number)
		if !ok {
			drop(k)
			return nil
		}
		x, err := strconv.ParseInt(n.String(), 10, 64)
		if err != nil || x < lo || x > hi {
			drop(k)
			return nil
		}
		return &x
	}
	small := func(k string, lo, hi int) *int {
		if x := num(k, int64(lo), int64(hi)); x != nil {
			n := int(*x)
			return &n
		}
		return nil
	}
	onOff := func(k string) string {
		v, ok := raw[k]
		if !ok {
			return ""
		}
		if s, _ := v.(string); s == "on" || s == "off" {
			return s
		}
		drop(k)
		return ""
	}
	inv.OSName = str("os_name", osNameRe)
	inv.OSVersion = str("os_version", osVersionRe)
	inv.OSBuild = str("os_build", osBuildRe)
	inv.UpdatesPending = small("updates_pending", 0, 100000)
	inv.UpdatesSecurity = small("updates_security", 0, 100000)
	inv.UpdatesMajor = small("updates_major", 0, 100)
	inv.DiskTotalKB = num("disk_total_kb", 1, 1<<42) // up to 4 PiB
	inv.DiskFreeKB = num("disk_free_kb", 0, 1<<42)
	if inv.DiskTotalKB != nil && inv.DiskFreeKB != nil && *inv.DiskFreeKB > *inv.DiskTotalKB {
		inv.DiskFreeKB = nil
		drop("disk_free_kb")
	}
	inv.UptimeSeconds = num("uptime_seconds", 0, 20*365*86400)
	if b := num("boot_unix", 946684800, now.Add(24*time.Hour).Unix()); b != nil {
		t := time.Unix(*b, 0).UTC()
		inv.BootAt = &t
	}
	if v, ok := raw["battery_present"]; ok {
		if b, isBool := v.(bool); isBool {
			inv.BatteryPresent = &b
		} else {
			drop("battery_present")
		}
	}
	inv.BatteryPercent = small("battery_percent", 0, 100)
	inv.BatteryCycles = small("battery_cycles", 0, 100000)
	inv.BatteryCondition = str("battery_condition", conditionRe)
	inv.SleepACMinutes = small("sleep_ac_minutes", 0, 100000)
	inv.SleepBatteryMinutes = small("sleep_battery_minutes", 0, 100000)
	inv.Encryption = onOff("encryption")
	inv.Firewall = onOff("firewall")
	inv.RemoteLogin = onOff("remote_login")
	inv.ScreenSharing = onOff("screen_sharing")
	if v, ok := raw["errors"]; ok {
		s, _ := v.(string)
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p == "" {
				continue
			}
			if !probeRe.MatchString(p) || len(inv.ProbeErrors) >= 16 {
				drop("errors")
				break
			}
			if !slices.Contains(inv.ProbeErrors, p) {
				inv.ProbeErrors = append(inv.ProbeErrors, p)
			}
		}
	}
	slices.Sort(inv.Dropped)
	inv.Dropped = slices.Compact(inv.Dropped)
	return inv, nil
}

// Record adds inv to h (newest first, at most model.InventoryHistoryMax) and
// keeps SecuritySince: set when security updates are first seen pending,
// cleared by an inventory that says there are none.
func Record(h *model.DeviceHealth, inv model.Inventory) {
	h.History = append([]model.Inventory{inv}, h.History...)
	if len(h.History) > model.InventoryHistoryMax {
		h.History = h.History[:model.InventoryHistoryMax]
	}
	latest := h.History[0]
	h.Latest = &latest
	switch {
	case inv.UpdatesSecurity == nil:
		// unknown this time: keep what we knew
	case *inv.UpdatesSecurity == 0:
		h.SecuritySince = nil
	case h.SecuritySince == nil:
		t := inv.CollectedAt
		h.SecuritySince = &t
	}
}
