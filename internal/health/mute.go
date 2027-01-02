package health

import (
	"context"
	"strings"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/model"
)

// Mute hides one finding on one device for days days (someone who may edit
// the device). It must be on the device now; it stays hidden while it is no
// worse than it is now and the days have not passed, so a finding that gets
// worse, or outlives the mute, shows again (Evaluate).
func (s *Service) Mute(ctx context.Context, a *authz.Actor, id, rule string, days int) (DeviceReport, error) {
	notFound := apierr.NotFound(apierr.CodeDeviceNotFound, "No device with that ID (or you cannot see it).")
	online, now := s.online(id), s.now()
	var level string
	err := s.Store.Update(func(st *model.State) error {
		d, ok := st.Devices[id]
		if !ok {
			return notFound
		}
		if err := authz.Check(a, authz.DeviceRead, authz.DeviceUpdate, authz.Resource{GroupID: d.GroupID}, notFound); err != nil {
			return err
		}
		if strings.HasPrefix(rule, "scan_") {
			return apierr.Conflict(apierr.CodeHealthMuteRefused, "Security scan findings cannot be muted: a mute would hide new findings too. They go away when a later scan no longer finds the problem.")
		}
		if !Mutable(rule) {
			return apierr.Conflict(apierr.CodeHealthMuteRefused, "Security posture findings cannot be muted: an admin clears or acknowledges them on the device's Security posture card, with a passkey.")
		}
		h := st.DeviceHealth[id]
		rep := Evaluate(Input{Device: d, Health: h, Settings: st.Settings, Online: online, Now: now, CollectSince: CollectSince(st), Posture: st.DevicePosture[id]})
		for _, i := range rep.Issues {
			if i.Rule == rule {
				level = i.Level
			}
		}
		if level == "" {
			return apierr.Conflict(apierr.CodeHealthMuteRefused, "This device does not have that finding now (it may be muted already, or cleared). Reload the device.")
		}
		if h == nil {
			h = &model.DeviceHealth{DeviceID: id}
			st.DeviceHealth[id] = h
		}
		if h.Muted == nil {
			h.Muted = map[string]model.HealthMute{}
		}
		h.Muted[rule] = model.HealthMute{Level: level, By: actorLabel(a), At: now, Until: now.AddDate(0, 0, days)}
		return nil
	})
	if err != nil {
		return DeviceReport{}, err
	}
	s.Audit.Record(ctx, "device.health_mute", audit.Success, "device:"+id, map[string]any{"device_id": id, "rule": rule, "level": level, "days": days})
	return s.Device(a, id)
}

// Unmute shows a muted finding again. Unmuting one that is not muted is not
// an error (nothing changes, nothing is audited).
func (s *Service) Unmute(ctx context.Context, a *authz.Actor, id, rule string) error {
	notFound := apierr.NotFound(apierr.CodeDeviceNotFound, "No device with that ID (or you cannot see it).")
	changed := false
	err := s.Store.Update(func(st *model.State) error {
		d, ok := st.Devices[id]
		if !ok {
			return notFound
		}
		if err := authz.Check(a, authz.DeviceRead, authz.DeviceUpdate, authz.Resource{GroupID: d.GroupID}, notFound); err != nil {
			return err
		}
		if h := st.DeviceHealth[id]; h != nil {
			if _, ok := h.Muted[rule]; ok {
				delete(h.Muted, rule)
				changed = true
			}
		}
		return nil
	})
	if err == nil && changed {
		s.Audit.Record(ctx, "device.health_unmute", audit.Success, "device:"+id, map[string]any{"device_id": id, "rule": rule})
	}
	return err
}

// actorLabel is who muted a finding, as the console shows it.
func actorLabel(a *authz.Actor) string {
	if a == nil {
		return "system"
	}
	if a.Name != "" {
		return a.Name
	}
	if a.Email != "" {
		return a.Email
	}
	return a.UserID
}
