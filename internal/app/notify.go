package app

import (
	"log/slog"
	"slices"
	"strings"

	"github.com/jchirayath/remotehound/internal/core/config"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/notify"
)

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
		PublicURL: func() string {
			var u string
			st.View(func(s *model.State) { u = s.Settings.PublicURL })
			return u
		},
		Describe: func(resource string) string {
			id, ok := strings.CutPrefix(resource, "device:")
			if !ok {
				return ""
			}
			var out string
			st.View(func(s *model.State) {
				d, ok := s.Devices[id]
				if !ok {
					return
				}
				out = d.Name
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
			})
			return out
		},
	}
	if fw.Configured() {
		n.Counters = func() notify.Counters {
			k := fw.TakeKnockStats()
			return notify.Counters{KnockJunk: k.Junk, KnockMisses: k.Misses, KnockThrottled: k.Throttled,
				TopKnockSources: k.TopJunk, BlockedPackets: fw.BlockedPackets()}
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
