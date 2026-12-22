package device

// Terminal access (ADR-0020 §4): the device layer behind the tunnel's jump
// login (internal/tunnel/jump.go). Everything is decided from the stored
// state at the moment it is asked, so a demotion, a closed window or a
// removed key takes effect on the next check.

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/posture"
)

// JumpTargetSuffix ends every jump target name: `<device or service ID>.rh`.
const JumpTargetSuffix = ".rh"

// terminalReason is "" while u may use terminal access now, otherwise why not.
func terminalReason(st *model.State, userID string, now time.Time) (*model.User, string) {
	if !st.Settings.TerminalAccess {
		return nil, "terminal_off"
	}
	u, ok := st.Users[userID]
	switch {
	case !ok:
		return nil, "user_deleted"
	case u.Disabled:
		return nil, "user_disabled"
	case !authz.Can(actorOf(u), authz.TerminalUse, authz.Any):
		return nil, "not_allowed"
	case !u.TerminalOpen(now):
		return nil, "window_closed"
	}
	return u, ""
}

func actorOf(u *model.User) *authz.Actor {
	return &authz.Actor{UserID: u.ID, Email: u.Email, Name: u.DisplayName, Role: u.Role, GroupIDs: append([]string{}, u.GroupIDs...)}
}

// IsDeviceKey reports whether key is any device's key: a device key may
// never sign in as a person (THREAT_MODEL I1), even if an admin added it.
func IsDeviceKey(st *model.State, key ssh.PublicKey) bool {
	want := key.Marshal()
	for _, d := range st.Devices {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(d.PublicKey))
		if err == nil && subtle.ConstantTimeCompare(pk.Marshal(), want) == 1 {
			return true
		}
	}
	return false
}

// JumpKey implements tunnel.Jump.
func (s *Service) JumpKey(userID string, key ssh.PublicKey) (string, bool, bool) {
	keyID, known, open := "", false, false
	want := key.Marshal()
	s.Store.View(func(st *model.State) {
		u, ok := st.Users[userID]
		if !ok || IsDeviceKey(st, key) {
			return
		}
		for _, k := range u.SSHKeys {
			pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey))
			if err == nil && subtle.ConstantTimeCompare(pk.Marshal(), want) == 1 {
				keyID, known = k.ID, true
				_, why := terminalReason(st, userID, time.Now())
				open = why == "" && u.KeyUsable(k)
			}
		}
	})
	if !known {
		return "", false, false
	}
	return keyID, open, true
}

// AdmitJump implements tunnel.Jump: the service still approved and the
// device not at risk, without taking a pending "connect anyway".
func (s *Service) AdmitJump(deviceID, svcKey string) bool {
	ok := false
	s.Store.View(func(st *model.State) {
		d := st.Devices[deviceID]
		if d == nil || d.Status != model.DeviceActive || posture.AtRisk(st, deviceID) {
			return
		}
		svc := d.ServiceByKey(svcKey)
		ok = svc != nil && (svc.ID == "" || svc.State == model.ServiceApproved) && !model.WebKind(svc.Kind)
	})
	return ok
}

// JumpLive implements tunnel.Jump.
func (s *Service) JumpLive(userID, keyID string) string {
	why := ""
	s.Store.View(func(st *model.State) {
		var u *model.User
		if u, why = terminalReason(st, userID, time.Now()); why != "" {
			return
		}
		for _, k := range u.SSHKeys {
			if k.ID == keyID {
				if !u.KeyUsable(k) {
					why = "key_added_after_opening"
				}
				return
			}
		}
		why = "key_removed"
	})
	return why
}

// JumpTarget implements tunnel.Jump: `<device ID>.rh` at one of the device's
// own service ports, or `<service ID>.rh` at an added service's identity,
// then the same checks as Connect. Web pages are reached with Open.
func (s *Service) JumpTarget(ctx context.Context, userID, host string, port int) (string, string, error) {
	name, ok := strings.CutSuffix(host, JumpTargetSuffix)
	if !ok || name == "" {
		return "", "", apierr.New(400, apierr.CodeValidation, "Reach a service as <device ID>.rh or <service ID>.rh, as shown on the device's page.")
	}
	var a *authz.Actor
	deviceID, key, why := "", "", ""
	s.Store.View(func(st *model.State) {
		var u *model.User
		if u, why = terminalReason(st, userID, time.Now()); why != "" {
			return
		}
		a = actorOf(u)
		if d, ok := st.Devices[name]; ok {
			for _, svc := range d.Services {
				if svc.RemotePort == port {
					deviceID, key = d.ID, svc.Key()
				}
			}
			return
		}
		for _, d := range st.Devices {
			if ex := d.ExtraService(name); ex != nil && ex.RemotePort == port {
				deviceID, key = d.ID, ex.Key()
				return
			}
		}
	})
	if why != "" {
		return "", "", apierr.Forbidden("Terminal access is not open for you (" + why + ").")
	}
	notFound := apierr.NotFound(apierr.CodeServiceMissing, "No such service on that port. Check the command on the device's page.")
	if deviceID == "" {
		return "", "", notFound
	}
	t, err := s.connectTarget(ctx, a, deviceID, key)
	if err != nil {
		if apierr.As(err).Status == 404 { // one answer for "not yours" and "not there"
			err = notFound
		}
		s.auditJump(a, deviceID, key, err)
		return "", "", err
	}
	if model.WebKind(t.service.Kind) {
		err := apierr.Conflict(apierr.CodeValidation, "This service is a web page. Open it from the console.")
		s.auditJump(a, deviceID, key, err)
		return "", "", err
	}
	return deviceID, key, nil
}

// auditJump records one terminal-access connection attempt as session.open.
func (s *Service) auditJump(a *authz.Actor, deviceID, key string, err error) {
	ctx := authz.WithActor(logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID}), a)
	attrs := map[string]any{"service": key, "via": model.ViaTerminal}
	outcome := audit.Success
	if err != nil {
		attrs["reason"] = apierr.As(err).Code
		outcome = outcomeOf(err)
	}
	s.Audit.Record(ctx, "session.open", outcome, "device:"+deviceID, attrs)
}

// JumpOpened implements tunnel.Jump: the session, then session.open.
func (s *Service) JumpOpened(sessionID, userID, deviceID, svcKey, clientAddr string) bool {
	now := time.Now().UTC()
	sess := &model.Session{Meta: model.Meta{ID: sessionID, CreatedAt: now, UpdatedAt: now, Version: 1},
		DeviceID: deviceID, Service: svcKey, UserID: userID, StartedAt: now, ClientAddress: clientAddr, Shares: []model.Share{},
		Via: model.ViaTerminal}
	var a *authz.Actor
	err := s.Store.Update(func(st *model.State) error {
		u, ok := st.Users[userID]
		if !ok {
			return errors.New("user gone")
		}
		a = actorOf(u)
		st.Sessions[sess.ID] = sess
		return nil
	})
	if err != nil {
		logx.L().Error("Could not record session", logx.Event("session.record_failed"), logx.Err(err))
		return false
	}
	logx.L().Info("Session started", logx.Event("session.start"), slog.String("app.session.id", sess.ID),
		slog.String("app.device.id", deviceID), slog.String("app.service", svcKey), slog.String("user.id", userID),
		slog.String("app.via", model.ViaTerminal))
	s.auditJump(a, deviceID, svcKey, nil)
	return true
}

// JumpClosed implements tunnel.Jump.
func (s *Service) JumpClosed(sessionID string, in, out int64) { s.SessionClosed(sessionID, in, out) }
