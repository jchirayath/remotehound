package firewall

import (
	"context"
	"log/slog"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/model"
)

// Enrollment-address entries (Settings → Host firewall, off by default).
const (
	AutoAllowLabel   = "enrollment address"
	AutoAllowBy      = "system"
	MaxAutoAllowDays = 365
)

// AllowEnrollment adds an allowlist entry for the address a device enrolled
// from, owned by the device, on the configured profile, expiring after the
// configured days — when Settings turn it on. It is what makes switching to
// enforce safe for new devices: the address that just proved an enrollment
// code can reach the tunnel port when the device dials it. Addresses that are
// never a remote client (loopback, link-local…) are skipped. Audited as an
// ordinary firewall.entry_create by the system; the push runs in the
// background so enrollment never waits for the helper.
func (s *Service) AllowEnrollment(ctx context.Context, deviceID, ip string) {
	if !s.Configured() {
		return
	}
	var st model.Settings
	s.Store.View(func(x *model.State) { st = x.Settings })
	if !st.FirewallAutoAllowEnrollment {
		return
	}
	log := func(reason string) {
		logx.L().InfoContext(ctx, "Enrollment address not allowlisted", logx.Event("firewall.auto_allow"),
			slog.String("app.device.id", deviceID), slog.String("client.address", ip), slog.String("app.reason", reason))
	}
	p, err := ParseEntryPrefix(ip)
	if err != nil || !p.IsSingleIP() {
		log("not a remote client address")
		return
	}
	profile := st.FirewallAutoAllowProfile
	// Only the cached status: enrollment must never wait for the helper.
	if snap := s.Snapshot(); !snap.StatusAt.IsZero() && snap.StatusErr == nil {
		known := false
		for _, p := range snap.Status.Profiles {
			known = known || p.Name == profile
		}
		if !known {
			log("the helper has no profile named " + profile)
			return
		}
	}
	days := st.FirewallAutoAllowDays
	if days < 1 || days > MaxAutoAllowDays {
		days = 30
	}
	now := s.now().UTC()
	exp := now.Add(time.Duration(days) * 24 * time.Hour)
	e := &model.FirewallEntry{Meta: model.Meta{ID: ids.New("fw"), CreatedAt: now, UpdatedAt: now, Version: 1},
		CIDR: p.String(), Profiles: []string{profile}, DeviceID: deviceID, Label: AutoAllowLabel,
		Note: "Added automatically when the device enrolled from this address.", ExpiresAt: &exp, CreatedBy: AutoAllowBy}
	skip := ""
	err = s.Store.Update(func(x *model.State) error {
		if _, ok := x.Devices[deviceID]; !ok {
			skip = "device gone"
			return nil
		}
		if len(x.FirewallEntries) >= MaxEntries {
			skip = "the allowlist is full"
			return nil
		}
		for _, o := range x.FirewallEntries {
			if o.DeviceID == deviceID && o.CIDR == e.CIDR {
				skip = "already allowed"
				return nil
			}
		}
		x.FirewallEntries[e.ID] = e
		return nil
	})
	if err != nil || skip != "" {
		if skip == "" {
			skip = err.Error()
		}
		log(skip)
		return
	}
	s.Audit.Record(context.WithoutCancel(ctx), "firewall.entry_create", audit.Success, "firewall_entry:"+e.ID,
		map[string]any{"cidr": e.CIDR, "profiles": e.Profiles, "device_id": deviceID, "group_id": "", "label": e.Label, "by": AutoAllowBy,
			"reason": "enrolment", "expires_at": exp})
	go func() {
		c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := s.Sync(c); err != nil {
			logx.L().Warn("Enrollment address saved but not yet applied", logx.Event("firewall.sync"), logx.Err(err))
		}
	}()
}
