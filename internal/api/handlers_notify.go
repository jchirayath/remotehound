package api

import (
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/notify"
)

// E-mail notifications (ADR-0008).

type notifyStatusView struct {
	notify.Stats
	Recipients int      `json:"recipients"` // admins with an address
	Channels   int      `json:"channels"`   // push/chat channels
	Categories []string `json:"categories"`
}

// notificationStatus: GET /api/v1/notifications (settings.read).
func (s *Server) notificationStatus(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.SettingsRead) {
		return
	}
	out := notifyStatusView{Stats: s.Notifier.Snapshot(), Categories: notify.Categories}
	s.Store.View(func(st *model.State) {
		out.Channels = len(st.NotifyChannels)
		for _, u := range st.Users {
			if u.Role == model.RoleAdmin && !u.Disabled && u.Email != "" {
				out.Recipients++
			}
		}
	})
	writeJSON(w, http.StatusOK, out, nil)
}

// testNotification: POST /api/v1/notifications/test (settings.write) sends a
// test e-mail to the caller's own address.
func (s *Server) testNotification(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.SettingsWrite) {
		return
	}
	if !s.Notifier.EmailConfigured() {
		s.fail(w, r, apierr.New(http.StatusServiceUnavailable, apierr.CodeNotifyOff, "E-mail is not set up (RH_SMTP_HOST is empty)."))
		return
	}
	a := authz.ActorFrom(r.Context())
	if a.Email == "" {
		s.fail(w, r, apierr.Validation([]apierr.FieldError{{Pointer: "/", Code: "NO_EMAIL", Detail: "Your account has no e-mail address to send to."}}))
		return
	}
	err := s.Notifier.Test(r.Context(), a.Email)
	s.Audit.Record(r.Context(), "notify.test", outcome(err), "user:"+a.UserID, nil)
	if err != nil {
		s.fail(w, r, apierr.New(http.StatusBadGateway, apierr.CodeNotifyOff, "The test e-mail was not sent: "+err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sent_to": a.Email}, nil)
}

// myNotifications: PUT /api/v1/me/notifications {off: [...]}.
func (s *Server) myNotifications(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Off []string `json:"off"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	off := []string{}
	for i, c := range in.Off {
		if !slices.Contains(notify.Categories, c) {
			s.fail(w, r, apierr.Validation([]apierr.FieldError{{Pointer: "/off/" + strconv.Itoa(i), Code: "UNKNOWN", Detail: "Unknown notification category."}}))
			return
		}
		if !slices.Contains(off, c) {
			off = append(off, c)
		}
	}
	a := authz.ActorFrom(r.Context())
	err := s.Store.Update(func(st *model.State) error {
		u, ok := st.Users[a.UserID]
		if !ok {
			return apierr.NotFound(apierr.CodeUserNotFound, "User not found.")
		}
		u.NotifyOff = off
		u.Touch(time.Now().UTC())
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "user.notifications", audit.Success, "user:"+a.UserID, map[string]any{"off": off})
	writeJSON(w, http.StatusOK, s.meFor(r), nil)
}
