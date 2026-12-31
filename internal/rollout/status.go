package rollout

import (
	"fmt"
	"slices"
	"time"

	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/model"
)

// MaxStatusDevices bounds the device list of the status; the counts cover all.
const MaxStatusDevices = 500

// CanaryView is one device of Settings' canary list.
type CanaryView struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	OS            string `json:"os"`
	ClientVersion string `json:"client_version"`
	Missing       bool   `json:"missing,omitempty"` // deleted since it was chosen
}

// RolloutView is a rollout as the console shows it.
type RolloutView struct {
	ID           string     `json:"id"`
	Version      int        `json:"version"`
	Kind         string     `json:"kind"`
	KeyID        string     `json:"key_id"`
	OS           []string   `json:"os"`
	Phase        string     `json:"phase"`
	StartedAt    time.Time  `json:"started_at"`
	SoakUntil    *time.Time `json:"soak_until,omitempty"`
	Batch        int        `json:"batch"`
	Batches      int        `json:"batches"` // batch + the batches still to come (an estimate)
	Paused       bool       `json:"paused"`
	PausedReason string     `json:"paused_reason,omitempty"`
	PausedAt     *time.Time `json:"paused_at,omitempty"`
	PausedBy     string     `json:"paused_by,omitempty"`
	DoneAt       *time.Time `json:"done_at,omitempty"`
	EndedAt      *time.Time `json:"ended_at,omitempty"`
	EndReason    string     `json:"end_reason,omitempty"`
	WaitingFor   string     `json:"waiting_for,omitempty"` // what holds it now
	Counts       Counts     `json:"counts"`
}

// DeviceView is where one device stands.
type DeviceView struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	OS            string     `json:"os"`
	ClientVersion string     `json:"client_version"`
	RolloutID     string     `json:"rollout_id,omitempty"`
	Canary        bool       `json:"canary,omitempty"`
	Batch         int        `json:"batch,omitempty"`
	State         string     `json:"state"` // done | updating | waiting | failed | skipped
	Reason        string     `json:"reason,omitempty"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
}

// StatusView is GET /api/v1/client-updates/rollouts.
type StatusView struct {
	Auto      bool          `json:"auto"`
	Offer     bool          `json:"offer"`
	SoakHours int           `json:"soak_hours"`
	Batch     int           `json:"batch"`
	Canaries  []CanaryView  `json:"canaries"`
	Rollouts  []RolloutView `json:"rollouts"` // newest first
	Devices   []DeviceView  `json:"devices"`
	Total     int           `json:"total"` // devices, also those beyond the list
}

// Status describes every rollout and device for a (an admin), at now.
func Status(st *model.State, a *authz.Actor, now time.Time, online func(string) bool) StatusView {
	set := &st.Settings
	v := StatusView{Auto: set.ClientUpdatesAuto, Offer: set.ClientUpdatesOffer, SoakHours: set.ClientSoak(), Batch: set.ClientBatch(),
		Canaries: []CanaryView{}, Rollouts: []RolloutView{}, Devices: []DeviceView{}}
	for _, id := range set.ClientUpdatesCanaries {
		d := st.Devices[id]
		if d == nil || !authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: d.GroupID}) {
			v.Canaries = append(v.Canaries, CanaryView{ID: id, Name: id, Missing: true})
			continue
		}
		v.Canaries = append(v.Canaries, CanaryView{ID: id, Name: d.Name, OS: d.OS, ClientVersion: d.ClientVersion})
	}
	cands := Candidates(st)
	for i := len(st.ClientRollouts) - 1; i >= 0; i-- {
		ro := st.ClientRollouts[i]
		rv := RolloutView{ID: ro.ID, Version: ro.Version, Kind: ro.Kind, KeyID: ro.KeyID, OS: slices.Clone(ro.OS), Phase: ro.Phase, StartedAt: ro.StartedAt,
			Batch: ro.Batch, Paused: ro.Paused, PausedReason: ro.PausedReason, PausedAt: ro.PausedAt, PausedBy: ro.PausedBy,
			DoneAt: ro.DoneAt, EndedAt: ro.EndedAt, EndReason: ro.EndReason, Counts: Count(st, ro)}
		if ro.SoakFrom != nil {
			t := SoakUntil(ro, set)
			rv.SoakUntil = &t
		}
		rv.Batches = ro.Batch
		if b := set.ClientBatch(); rv.Counts.Waiting > 0 && b > 0 {
			rv.Batches += (rv.Counts.Waiting + b - 1) / b
		}
		rv.WaitingFor = waitingFor(st, ro, rv, now, online)
		v.Rollouts = append(v.Rollouts, rv)
	}
	// Each device's place: in the newest rollout that has it, else waiting
	// for the rollout of the version it is offered, else skipped and why.
	for _, c := range cands {
		d := c.Device
		if !authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: d.GroupID}) {
			continue
		}
		dv := DeviceView{ID: d.ID, Name: d.Name, OS: d.OS, ClientVersion: d.ClientVersion, Canary: slices.Contains(set.ClientUpdatesCanaries, d.ID)}
		found := false
		for i := len(st.ClientRollouts) - 1; i >= 0 && !found; i-- {
			ro := st.ClientRollouts[i]
			if ro.Phase == model.RolloutEnded {
				continue
			}
			for _, e := range ro.Devices {
				if e.DeviceID == d.ID {
					dv.RolloutID, dv.Canary, dv.Batch, dv.State, dv.Reason, dv.FinishedAt = ro.ID, e.Canary, e.Batch, e.Status, e.Reason, e.FinishedAt
					found = true
					break
				}
			}
		}
		if !found || (c.Offer != nil && dv.RolloutID != RolloutID(c.Offer.ManifestSHA256) && dv.State != model.RolloutUpdating) {
			switch {
			case c.Offer != nil:
				dv.RolloutID, dv.State, dv.Reason, dv.Batch, dv.FinishedAt = RolloutID(c.Offer.ManifestSHA256), "waiting", fmt.Sprintf("client v%d", c.Offer.Version), 0, nil
				if !online(d.ID) {
					dv.Reason += ": waits for the device to connect"
				}
			case !found:
				dv.State, dv.Reason = model.RolloutSkipped, c.Reason
			}
		}
		v.Total++
		if len(v.Devices) < MaxStatusDevices {
			v.Devices = append(v.Devices, dv)
		}
	}
	return v
}

func waitingFor(st *model.State, ro *model.ClientRollout, rv RolloutView, now time.Time, online func(string) bool) string {
	set := &st.Settings
	switch {
	case ro.Phase == model.RolloutEnded || ro.Phase == model.RolloutDone || ro.Paused:
		return ""
	case !set.ClientUpdatesAuto || !set.ClientUpdatesOffer:
		return "automatic client updates to be turned on again"
	}
	switch ro.Phase {
	case model.RolloutCanary:
		if rv.Counts.Updating > 0 {
			return "the canaries to finish their update"
		}
		return fmt.Sprintf("a canary: none of the canary devices takes client v%d. Choose one on %s in Settings, Client updates", ro.Version, joinOS(ro.OS))
	case model.RolloutSoak:
		if now.Before(SoakUntil(ro, set)) {
			return ""
		}
		for _, e := range ro.Devices {
			if d := st.Devices[e.DeviceID]; e.Canary && e.Status == model.RolloutUpdated && d != nil && !online(d.ID) {
				return fmt.Sprintf("canary %s to connect again", d.Name)
			}
		}
	case model.RolloutBatches:
		if rv.Counts.Updating > 0 {
			return fmt.Sprintf("batch %d to finish", ro.Batch)
		}
		if rv.Counts.Waiting > 0 {
			return fmt.Sprintf("%d %s to connect", rv.Counts.Waiting, plural(rv.Counts.Waiting, "device", "devices"))
		}
	}
	return ""
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func joinOS(oses []string) string {
	names := map[string]string{"macos": "macOS", "linux": "Linux", "windows": "Windows"}
	out := ""
	for i, o := range oses {
		n := names[o]
		if n == "" {
			n = o
		}
		switch {
		case i == 0:
			out = n
		case i == len(oses)-1:
			out += " or " + n
		default:
			out += ", " + n
		}
	}
	return out
}
