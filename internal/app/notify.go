package app

import (
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"github.com/jchirayath/remotehound/internal/core/config"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/notify"
)

// knockMissSources labels wrong-port knock sources for the security digest:
// "addr (whose knock)", noting when addr is the one that knock last opened
// (then it is almost surely the owner on a flaky network, not a stranger).
func knockMissSources(s *model.State, m map[firewall.KnockSource]int64) map[string]int64 {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]int64, len(m))
	for k, n := range m {
		who := k.CredID
		if kc, ok := s.KnockCreds[k.CredID]; ok {
			switch d, dok := s.Devices[kc.DeviceID]; {
			case kc.DeviceID != "" && dok:
				who = d.Name
			case kc.Label != "":
				who = strconv.Quote(kc.Label)
			}
			if kc.LastAddr != "" && kc.LastAddr == k.Src {
				who += ", its last knock address"
			}
		}
		out[k.Src+" ("+who+")"] += n
	}
	return out
}

// describeDevice: "name (os, host h, group g)", or "" if there is no such device.
func describeDevice(s *model.State, id string) string {
	d, ok := s.Devices[id]
	if !ok {
		return ""
	}
	out := d.Name
	var facts []string
	if d.OS != "" {
		facts = append(facts, d.OS)
	}
	if d.Hostname != "" && d.Hostname != d.Name {
		facts = append(facts, "host "+d.Hostname)
	}
	if g, ok := s.Groups[d.GroupID]; ok {
		facts = append(facts, "group "+g.Name)
	}
	if len(facts) > 0 {
		out += " (" + strings.Join(facts, ", ") + ")"
	}
	return out
}

// newNotifier builds the e-mail notifier (ADR-0008). Without RH_SMTP_HOST it
// is a no-op notifier (Configured() false).
func newNotifier(cfg *config.Config, st store.Store, fw *firewall.Service, sec notify.Sealer) (*notify.Notifier, error) {
	n := &notify.Notifier{
		Secrets: sec,
		HTTP:    notify.NewChannelHTTP(),
		// All admins with an address, minus those who opted out of the category.
		Recipients: func(category string) []string {
			var out []string
			st.View(func(s *model.State) {
				for _, u := range s.Users {
					if u.Role != model.RoleAdmin || u.Disabled || u.Email == "" || slices.Contains(u.NotifyOff, category) {
						continue
					}
					out = append(out, u.Email)
				}
			})
			slices.Sort(out)
			return out
		},
		// The address of the person an alert is about (a disabled account
		// still gets it: they may need to know their link was misused).
		UserEmail: func(id string) string {
			var out string
			st.View(func(s *model.State) {
				if u, ok := s.Users[id]; ok {
					out = u.Email
				}
			})
			return out
		},
		PublicURL: func() string {
			var u string
			st.View(func(s *model.State) { u = s.Settings.PublicURL })
			return u
		},
		Describe: func(resource string) string {
			kind, id, ok := strings.Cut(resource, ":")
			if !ok {
				return ""
			}
			var out string
			st.View(func(s *model.State) {
				switch kind {
				case "device":
					out = describeDevice(s, id)
				case "group":
					if g, ok := s.Groups[id]; ok {
						out = g.Name
					}
				case "knock":
					// Whom a knock command belongs to: the device (its own
					// automatic knock, or one made for it), else its label.
					kc, ok := s.KnockCreds[id]
					if !ok {
						return
					}
					switch {
					case kc.Auto:
						out = "the device's automatic knock"
					case kc.Label != "":
						out = strconv.Quote(kc.Label)
					default:
						out = id
					}
					if kc.DeviceID == "" {
						out += " (not tied to a device)"
					}
				case "firewall_entry":
					if e, ok := s.FirewallEntries[id]; ok {
						out = e.Label
					}
				}
			})
			return out
		},
	}
	if fw.Configured() {
		n.Counters = func() notify.Counters {
			k := fw.TakeKnockStats()
			var misses map[string]int64
			st.View(func(s *model.State) { misses = knockMissSources(s, k.TopMisses) })
			return notify.Counters{KnockJunk: k.Junk, KnockMisses: k.Misses, KnockThrottled: k.Throttled,
				TopKnockSources: k.TopJunk, TopKnockMisses: misses, BlockedPackets: fw.BlockedPackets()}
		}
	}
	// Push/chat channels admins added in Settings (sealed in state.json).
	var stored map[string]*model.NotifyChannel
	st.View(func(s *model.State) {
		stored = map[string]*model.NotifyChannel{}
		for k, v := range s.NotifyChannels {
			cp := *v
			stored[k] = &cp
		}
	})
	chs, errs := notify.OpenChannels(stored, sec)
	for _, err := range errs {
		logx.L().Error("Notification channel could not be opened", logx.Event("notify.channel"), logx.Err(err))
	}
	n.SetChannels(chs)
	if cfg.SMTPHost == "" {
		return n, nil
	}
	pw, err := notify.ResolvePassword(cfg.SMTPPassword, cfg.SMTPPasswordFile)
	if err != nil {
		return nil, err
	}
	n.Mailer = &notify.SMTP{Host: cfg.SMTPHost, Port: cfg.SMTPPort, User: cfg.SMTPUser, Password: pw, From: cfg.SMTPFrom}
	logx.L().Info("E-mail notifications enabled", logx.Event("notify.enabled"), slog.String("server.address", cfg.SMTPHost))
	return n, nil
}
