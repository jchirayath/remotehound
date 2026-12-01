package api

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/notify"
	"github.com/jchirayath/remotehound/internal/stepup"
)

// Push and chat notification channels (ADR-0008): ntfy and incoming webhooks.
// Admins only (settings.read to list, settings.write to change). The URL and
// token are sealed at once and never returned: the view carries the host only.

type channelView struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind"`
	Format     string     `json:"format,omitempty"`
	Label      string     `json:"label"`
	URLHost    string     `json:"url_host"`
	HasToken   bool       `json:"has_token"`
	Categories []string   `json:"categories"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	LastTestAt *time.Time `json:"last_test_at"`
	LastTestOK bool       `json:"last_test_ok"`
	notify.ChannelStat
}

func (s *Server) toChannelView(c *model.NotifyChannel) channelView {
	return channelView{ID: c.ID, Kind: c.Kind, Format: c.Format, Label: c.Label, URLHost: c.URLHost, HasToken: c.TokenSealed != "",
		Categories: nonNil(c.Categories), CreatedBy: c.CreatedBy, CreatedAt: c.CreatedAt, LastTestAt: c.LastTestAt, LastTestOK: c.LastTestOK,
		ChannelStat: s.Notifier.ChannelStats(c.ID)}
}

func (s *Server) listChannels(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.SettingsRead) {
		return
	}
	var out []channelView
	s.Store.View(func(st *model.State) {
		for _, c := range st.NotifyChannels {
			out = append(out, s.toChannelView(c))
		}
	})
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Label) < strings.ToLower(out[j].Label) })
	writeJSON(w, http.StatusOK, nonNil(out), &meta{Total: len(out)})
}

type channelInput struct {
	Kind       string   `json:"kind"`
	Format     string   `json:"format"`
	Label      string   `json:"label"`
	URL        string   `json:"url"`
	Token      string   `json:"token"`
	Categories []string `json:"categories"`
}

func (in *channelInput) validate() (host string, err error) {
	var fe []apierr.FieldError
	add := func(ptr, code, detail string) {
		fe = append(fe, apierr.FieldError{Pointer: ptr, Code: code, Detail: detail})
	}
	switch in.Kind {
	case model.ChannelNtfy:
		if in.Format != "" {
			add("/format", "INVALID", "ntfy has no format.")
		}
	case model.ChannelWebhook:
		if in.Format != model.FormatSlack && in.Format != model.FormatTeams && in.Format != model.FormatDiscord {
			add("/format", "INVALID", "Choose slack, teams or discord.")
		}
		if in.Token != "" {
			add("/token", "INVALID", "Webhooks carry their secret in the URL; leave the token empty.")
		}
	default:
		add("/kind", "INVALID", "Choose ntfy or webhook.")
	}
	if l := strings.TrimSpace(in.Label); l == "" || utf8.RuneCountInString(l) > 80 {
		add("/label", "REQUIRED", "Give the channel a name (up to 80 characters), e.g. Ops on Slack.")
	}
	if u, uerr := notify.ValidateChannelURL(strings.TrimSpace(in.URL)); uerr != nil {
		add("/url", "INVALID", uerr.Error()+".")
	} else {
		host = u.Host
	}
	if !notify.ValidToken(in.Token) {
		add("/token", "INVALID", "At most 256 printable characters, no spaces.")
	}
	for i, c := range in.Categories {
		if !slices.Contains(notify.Categories, c) {
			add("/categories/"+strconv.Itoa(i), "UNKNOWN", "Unknown notification category.")
		}
	}
	if len(fe) > 0 {
		return "", apierr.Validation(fe)
	}
	return host, nil
}

func (s *Server) createChannel(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.SettingsWrite) {
		return
	}
	var in channelInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	host, err := in.validate()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if s.Notifier.Secrets == nil {
		s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeNotifyOff, "Channels cannot be stored: no sealing key."))
		return
	}
	// A channel receives security notifications (new devices, addresses,
	// firewall changes) at an address outside RemoteHound: ADR-0009.
	if !s.stepUp(w, r, stepup.ActChannelCreate) {
		return
	}
	id := ids.New("nch")
	sealedURL, err := s.Notifier.Secrets.Seal(strings.TrimSpace(in.URL), notify.ChannelURLAAD(id))
	if err != nil {
		s.fail(w, r, apierr.Internal(err))
		return
	}
	sealedTok := ""
	if in.Token != "" {
		if sealedTok, err = s.Notifier.Secrets.Seal(in.Token, notify.ChannelTokenAAD(id)); err != nil {
			s.fail(w, r, apierr.Internal(err))
			return
		}
	}
	now := time.Now().UTC()
	a := authz.ActorFrom(r.Context())
	c := &model.NotifyChannel{Meta: model.Meta{ID: id, CreatedAt: now, UpdatedAt: now, Version: 1}, Kind: in.Kind, Format: in.Format,
		Label: strings.TrimSpace(in.Label), URLHost: host, URLSealed: sealedURL, TokenSealed: sealedTok, Categories: dedupe(in.Categories), CreatedBy: a.Email}
	err = s.Store.Update(func(st *model.State) error {
		if len(st.NotifyChannels) >= notify.MaxChannels {
			return apierr.Conflict(apierr.CodeValidation, "At most 10 notification channels. Remove one first.")
		}
		st.NotifyChannels[id] = c
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.reloadChannels(r.Context())
	s.Audit.Record(r.Context(), "notify.channel_create", audit.Success, "notify_channel:"+id,
		map[string]any{"kind": c.Kind, "format": c.Format, "label": c.Label, "host": host, "categories": c.Categories, "has_token": sealedTok != ""})
	writeJSON(w, http.StatusCreated, s.toChannelView(c), nil)
}

func (s *Server) deleteChannel(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.SettingsWrite) {
		return
	}
	id := r.PathValue("id")
	var c model.NotifyChannel
	err := s.Store.Update(func(st *model.State) error {
		got, ok := st.NotifyChannels[id]
		if !ok {
			return apierr.NotFound(apierr.CodeNotFound, "No notification channel with that ID.")
		}
		c = *got
		delete(st.NotifyChannels, id)
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.reloadChannels(r.Context())
	s.Audit.Record(r.Context(), "notify.channel_delete", audit.Success, "notify_channel:"+id, map[string]any{"kind": c.Kind, "label": c.Label, "host": c.URLHost})
	w.WriteHeader(http.StatusNoContent)
}

// testChannel: POST /api/v1/notifications/channels/{id}/test sends a test
// message now (audited notify.channel_test with the outcome).
func (s *Server) testChannel(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.SettingsWrite) {
		return
	}
	id := r.PathValue("id")
	var stored *model.NotifyChannel
	s.Store.View(func(st *model.State) {
		if c, ok := st.NotifyChannels[id]; ok {
			cp := *c
			stored = &cp
		}
	})
	if stored == nil {
		s.fail(w, r, apierr.NotFound(apierr.CodeNotFound, "No notification channel with that ID."))
		return
	}
	opened, errs := notify.OpenChannels(map[string]*model.NotifyChannel{id: stored}, s.Notifier.Secrets)
	if len(errs) > 0 || len(opened) != 1 {
		s.fail(w, r, apierr.Internal(errs[0]))
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
	defer cancel()
	err := s.Notifier.TestChannel(ctx, opened[0])
	now := time.Now().UTC()
	_ = s.Store.Update(func(st *model.State) error {
		if c, ok := st.NotifyChannels[id]; ok {
			c.LastTestAt, c.LastTestOK = &now, err == nil
		}
		return nil
	})
	attrs := map[string]any{"kind": stored.Kind, "host": stored.URLHost}
	if err != nil {
		attrs["error"] = err.Error() // channel errors never carry the URL or token
	}
	s.Audit.Record(r.Context(), "notify.channel_test", outcome(err), "notify_channel:"+id, attrs)
	if err != nil {
		s.fail(w, r, apierr.New(http.StatusBadGateway, apierr.CodeNotifyOff, "The test message was not delivered: "+err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"delivered": true}, nil)
}

// reloadChannels re-opens the stored channels into the notifier.
func (s *Server) reloadChannels(ctx context.Context) {
	stored := map[string]*model.NotifyChannel{}
	s.Store.View(func(st *model.State) {
		for k, v := range st.NotifyChannels {
			cp := *v
			stored[k] = &cp
		}
	})
	chs, errs := notify.OpenChannels(stored, s.Notifier.Secrets)
	for _, err := range errs {
		logx.L().ErrorContext(ctx, "Notification channel could not be opened", logx.Event("notify.channel"), logx.Err(err))
	}
	s.Notifier.SetChannels(chs)
}
