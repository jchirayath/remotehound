package enroll

// Reinstalling the client in place (ADR-0019): a script device whose client is
// broken or damaged, but which still has its key, fetches the install script
// over its `<id>+install` login and rewrites the client. Same entry, same key,
// so its saved logins stay. A person opens it first on the device's page: the
// key alone fetches nothing. docs/specs/CLIENT_PROTOCOL.md §10a.

import (
	"context"
	"strconv"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/model"
)

// reinstallWindow: how long the shown command works.
const reinstallWindow = time.Hour

// reinstallable: a script device with a key, on a system bootstrap.sh supports.
func reinstallable(d *model.Device) bool {
	return d != nil && d.Status == model.DeviceActive && d.Transport == model.TransportScript &&
		(d.OS == "macos" || d.OS == "linux") && keyType(d.PublicKey) != ""
}

func reinstallOpen(d *model.Device, now time.Time) bool {
	return reinstallable(d) && d.ReinstallUntil != nil && now.Before(*d.ReinstallUntil)
}

// reinstallCommand logs in with the key and the server key pin in the install
// folder. It runs inside that folder, so no path needs quoting for ssh, and
// knocks first when the device has a knock credential. "" when a value fails
// its check.
func reinstallCommand(host string, port int, d *model.Device, user bool) string {
	if !validate.HostnameOK(host) || port < 1 || port > 65535 || !deviceIDRe.MatchString(d.ID) {
		return ""
	}
	sudo, dir := "sudo ", "/etc/remotehound"
	if d.OS == "macos" {
		dir = "/Library/Application Support/RemoteHound"
	}
	if user {
		sudo, dir = "", "$HOME/.config/remotehound"
		if d.OS == "macos" {
			dir = "$HOME/Library/Application Support/RemoteHound"
		}
	}
	// The pin's own type, as the watchdog does: a device with an ed25519 key
	// may have pinned the RSA host key (older-Mac command).
	return sudo + `sh -c '(cd "` + dir + `" || exit 1; ` +
		`if [ -f knock.conf ]; then bash knock.sh knock.conf >/dev/null 2>&1; sleep 2; fi; ` +
		`exec ssh -T -F /dev/null -i ` + keyFile(keyType(d.PublicKey)) + ` -o IdentitiesOnly=yes -o BatchMode=yes ` +
		`-o HostKeyAlgorithms=$(cut -d" " -f2 known_hosts) -o StrictHostKeyChecking=yes -o UserKnownHostsFile=known_hosts ` +
		`-o GlobalKnownHostsFile=/dev/null -o CheckHostIP=no -o ConnectTimeout=15 -p ` + strconv.Itoa(port) + ` ` +
		d.ID + `+install@` + host + ` install v1 </dev/null) | sh'`
}

// Reinstall is what the person who opened it is shown.
type Reinstall struct {
	Command string `json:"command"`
	User    string `json:"user,omitempty"` // a per-user install: the account that runs it
	// UserCommand is for a per-user install when the device never said which
	// kind it is (made permanent over SSH, or enrolled with an old script).
	UserCommand string    `json:"user_command,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// OpenReinstall lets the device's own key fetch the install script for an hour.
func (s *Service) OpenReinstall(ctx context.Context, a *authz.Actor, id string) (Reinstall, error) {
	var out Reinstall
	d, err := s.Devices.Load(a, authz.DeviceUpdate, id)
	if err != nil {
		if s.Devices.Device(id) != nil {
			s.Audit.Record(ctx, "device.reinstall", audit.Denied, "device:"+id, nil)
		}
		return out, err
	}
	until := time.Now().UTC().Add(reinstallWindow)
	err = s.Store.Update(func(x *model.State) error {
		p := x.Devices[d.ID]
		switch {
		case p == nil || !authz.Can(a, authz.DeviceUpdate, authz.Resource{GroupID: p.GroupID}):
			return apierr.NotFound(apierr.CodeDeviceNotFound, "No device with that ID (or you cannot see it).")
		case p.Status == model.DeviceDisabled:
			return apierr.Conflict(apierr.CodeDeviceDisabled, "This device is disabled. Enable it first.")
		case !reinstallable(p):
			return apierr.Conflict(apierr.CodeReinstallUnsupported, "The client can be reinstalled in place only on macOS and Linux devices that were enrolled with the install script.")
		}
		cmd := reinstallCommand(x.Settings.SSHPublicHost, x.Settings.SSHPublicPort, p, p.InstallScope == "user")
		if cmd == "" {
			return apierr.Conflict(apierr.CodeReinstallUnsupported, "The server's SSH address is not set up correctly. Ask your admin to fix it in Settings.")
		}
		p.ReinstallUntil, p.ReinstallFetchedAt = &until, nil
		p.Touch(time.Now().UTC())
		out = Reinstall{Command: cmd, ExpiresAt: until}
		switch p.InstallScope {
		case "user":
			out.User = p.InstallUser
		case "":
			out.UserCommand = reinstallCommand(x.Settings.SSHPublicHost, x.Settings.SSHPublicPort, p, true)
		}
		return nil
	})
	if err != nil {
		s.Audit.Record(ctx, "device.reinstall", audit.Denied, "device:"+id, map[string]any{"reason": apierr.As(err).Code})
		return Reinstall{}, err
	}
	s.Audit.Record(ctx, "device.reinstall", audit.Success, "device:"+id, map[string]any{"expires_at": until.Format(time.RFC3339)})
	return out, nil
}
