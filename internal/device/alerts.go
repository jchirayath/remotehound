package device

import (
	"context"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/model"
)

// PresenceSink is told about every recorded tunnel login and logout
// (implemented by internal/presence). prevSeen is the device's LastSeenAt
// before this login (zero: it never connected).
type PresenceSink interface {
	Connected(deviceID string, prevSeen time.Time)
	Disconnected(deviceID string)
}

// auditID is a path ID as the audit trail may record it: the ID itself when it
// looks like one (at most 64 letters, digits, '_' or '-'), "invalid" otherwise,
// so a refused request cannot write arbitrary text into the audit log.
func auditID(id string) string {
	if id == "" || len(id) > 64 {
		return "invalid"
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return "invalid"
		}
	}
	return id
}

// AlertsPatch turns a device's online/offline alert switches on or off; nil
// leaves one as it is.
type AlertsPatch struct {
	NotifyOnline  *bool `json:"notify_online"`
	NotifyOffline *bool `json:"notify_offline"`
}

// SetAlerts changes the switches. Same authority as editing the device
// (device.update in its group: operators on their groups, admins anywhere);
// a device the actor may not edit is "not found" (SEC-7). Audited
// device.update with the changed fields, once.
func (s *Service) SetAlerts(ctx context.Context, a *authz.Actor, id string, p AlertsPatch) (View, error) {
	var out *model.Device
	var fields []string
	err := s.Store.Update(func(st *model.State) error {
		d, ok := st.Devices[id]
		if !ok || !authz.Can(a, authz.DeviceUpdate, authz.Resource{GroupID: d.GroupID}) {
			return apierr.NotFound(apierr.CodeDeviceNotFound, "No device with that ID (or you cannot see it).")
		}
		if p.NotifyOnline != nil && *p.NotifyOnline != d.NotifyOnline {
			d.NotifyOnline = *p.NotifyOnline
			fields = append(fields, "notify_online")
		}
		if p.NotifyOffline != nil && *p.NotifyOffline != d.NotifyOffline {
			d.NotifyOffline = *p.NotifyOffline
			fields = append(fields, "notify_offline")
		}
		if len(fields) > 0 {
			d.Touch(time.Now().UTC())
		}
		cp := *d
		out = &cp
		return nil
	})
	if err != nil {
		// id is the raw path value: bounded before it goes into the audit trail.
		s.Audit.Record(ctx, "device.update", outcomeOf(err), "device:"+auditID(id), map[string]any{"fields": "notify_online,notify_offline"})
		return View{}, err
	}
	if len(fields) > 0 { // nothing changed: nothing to audit
		s.Audit.Record(ctx, "device.update", audit.Success, "device:"+id, map[string]any{"fields": strings.Join(fields, ","),
			"notify_online": out.NotifyOnline, "notify_offline": out.NotifyOffline})
	}
	return s.ToView(out), nil
}
