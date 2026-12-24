package device

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/sshca"
)

// SSH sign-in with short-lived certificates (ADR-0012). Root on the device
// turns it on over the tunnel (`login-ca v1 enable <account>`); the server
// then keeps one CA for that device, its private key sealed with AAD = device
// ID, and Connect signs one certificate per connection after a passkey
// confirmation. Nothing here can turn it on from the console or choose the
// account, and no API returns a private key.

// How a person asked to sign in (the connect request's "login").
const (
	LoginAuto     = "auto"     // own saved login, else passkey, else shared login, else a prompt
	LoginPasskey  = "passkey"  // a certificate or nothing
	LoginPassword = "password" // never a certificate
)

// A certificate starts certSkew ago, for device clocks that run behind, and
// ends certGrace after the connect token expires.
const (
	certSkew  = 5 * time.Minute
	certGrace = 2 * time.Minute
)

func loginCAAAD(deviceID string) string { return deviceID + "/login-ca" }

// PasskeyLoginView is a device's certificate sign-in as the API shows it.
type PasskeyLoginView struct {
	Supported bool `json:"supported"` // a system-wide script install on macOS or Linux
	// State: off; waiting (the device turned it on, but its last tunnel login
	// did not name the same account); on.
	State         string     `json:"state"`
	Account       string     `json:"account"`
	Who           string     `json:"who"` // off | admins | operators
	EnabledAt     *time.Time `json:"enabled_at"`
	CAFingerprint string     `json:"ca_fingerprint"`
}

func passkeyLoginView(d *model.Device) PasskeyLoginView {
	v := PasskeyLoginView{Supported: d.LoginSupported(), State: "off", Who: model.LoginWhoOff}
	if d.LoginAccount == "" {
		return v
	}
	v.State = "waiting"
	if d.LoginReady() {
		v.State = "on"
	}
	v.Account, v.Who, v.EnabledAt, v.CAFingerprint = d.LoginAccount, d.LoginWho, d.LoginEnabledAt, sshca.Fingerprint(d.LoginCAPublic)
	return v
}

// ---- tunnel.LoginCA ------------------------------------------------------------------

// EnableLogin implements tunnel.LoginCA: a new CA for the device, replacing
// any earlier one. Who may use it is kept when the account stays the same.
func (s *Service) EnableLogin(deviceID, account string) (string, error) {
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID})
	refuse := func(err error) (string, error) {
		s.Audit.Record(ctx, "device.login_enable", audit.Denied, "device:"+deviceID, map[string]any{"account": account, "reason": err.Error()})
		return "", err
	}
	if !model.LoginAccountAllowed(account) {
		return refuse(errors.New("this account cannot be used (root is never allowed)"))
	}
	private, public, err := sshca.NewCA()
	if err != nil {
		return refuse(errors.New("the server could not make a key; try again"))
	}
	sealed, err := s.Secrets.Seal(private, loginCAAAD(deviceID))
	if err != nil {
		return refuse(errors.New("the server could not store a key; try again"))
	}
	var replaced bool
	var who string
	err = s.Store.Update(func(st *model.State) error {
		d, ok := st.Devices[deviceID]
		if !ok || d.Status != model.DeviceActive || !d.LoginSupported() {
			return errors.New("sign-in with a passkey needs an active, system-wide install on macOS or Linux")
		}
		now := time.Now().UTC()
		replaced = d.LoginAccount != ""
		who = model.LoginWhoAdmins
		if d.LoginAccount == account && d.LoginWho != "" {
			who = d.LoginWho
		}
		d.LoginAccount, d.LoginWho, d.LoginCAPublic, d.LoginCASealed, d.LoginEnabledAt = account, who, public, sealed, &now
		d.LoginReported = "" // what the device said before was about the old CA; it reconnects once the new line is written
		d.Touch(now)
		return nil
	})
	if err != nil {
		return refuse(err)
	}
	s.Audit.Record(ctx, "device.login_enable", audit.Success, "device:"+deviceID, map[string]any{"account": account, "who": who,
		"replaced": replaced, "ca_fingerprint": sshca.Fingerprint(public)})
	return public, nil
}

// DisableLogin implements tunnel.LoginCA. Without a CA there is nothing to do.
func (s *Service) DisableLogin(deviceID string) error {
	var account string
	err := s.Store.Update(func(st *model.State) error {
		d, ok := st.Devices[deviceID]
		if !ok {
			return errors.New("this device is not registered any more")
		}
		if account = d.LoginAccount; account != "" {
			d.ClearLogin()
			d.Touch(time.Now().UTC())
		}
		return nil
	})
	if account == "" {
		return err
	}
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID})
	if err != nil { // the device's login stays recorded as on
		s.Audit.Record(ctx, "device.login_disable", audit.Failure, "device:"+deviceID, map[string]any{"account": account, "reason": "store_write_failed", "error": err.Error()})
		return err
	}
	s.Audit.Record(ctx, "device.login_disable", audit.Success, "device:"+deviceID, map[string]any{"account": account})
	return nil
}

// ---- who may use it ------------------------------------------------------------------

// loginGate finds device id for SetPasskeyLogin: 404 when the actor cannot
// see it, 403 when they may not change this, 409 when the device has not
// turned it on (the console can only narrow, widen or turn off).
func loginGate(st *model.State, a *authz.Actor, id, who string) (*model.Device, error) {
	d, ok := st.Devices[id]
	if !ok || !authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: d.GroupID}) {
		return nil, apierr.NotFound(apierr.CodeDeviceNotFound, "No device with that ID (or you cannot see it).")
	}
	if !authz.Can(a, authz.DevicePasskeyLogin, authz.Resource{GroupID: d.GroupID}) {
		return nil, apierr.Forbidden("Only admins can change who may sign in to this device with a passkey.")
	}
	if d.LoginAccount == "" && who != model.LoginWhoOff {
		return nil, apierr.Conflict(apierr.CodePasskeyLoginUnavailable, "Sign-in with a passkey is off on this device. It can only be turned on there, by an administrator of the machine.")
	}
	return d, nil
}

// CheckPasskeyLogin makes SetPasskeyLogin's checks without changing anything
// (the HTTP layer asks for step-up in between). A refusal is audited.
func (s *Service) CheckPasskeyLogin(ctx context.Context, a *authz.Actor, id, who string) error {
	var err error
	s.Store.View(func(st *model.State) { _, err = loginGate(st, a, id, who) })
	if err != nil {
		s.Audit.Record(ctx, "device.login_policy", outcomeOf(err), "device:"+id, map[string]any{"who": who})
	}
	return err
}

// SetPasskeyLogin sets who may sign in with a certificate: admins, operators,
// or off, which deletes the device's CA key. Admins only.
func (s *Service) SetPasskeyLogin(ctx context.Context, a *authz.Actor, id, who string) (View, error) {
	var out *model.Device
	var was, account string
	err := s.Store.Update(func(st *model.State) error {
		d, err := loginGate(st, a, id, who)
		if err != nil {
			return err
		}
		was, account = d.LoginWho, d.LoginAccount
		if was == "" {
			was = model.LoginWhoOff
		}
		if was != who {
			if who == model.LoginWhoOff {
				d.ClearLogin()
			} else {
				d.LoginWho = who
			}
			d.Touch(time.Now().UTC())
		}
		cp := *d
		cp.Services = append([]model.Service{}, d.Services...)
		cp.ExtraServices = append([]model.Service(nil), d.ExtraServices...)
		out = &cp
		return nil
	})
	if err != nil {
		s.Audit.Record(ctx, "device.login_policy", outcomeOf(err), "device:"+id, map[string]any{"who": who})
		return View{}, err
	}
	if was != who {
		s.Audit.Record(ctx, "device.login_policy", audit.Success, "device:"+id, map[string]any{"who": who, "was": was, "account": account})
	}
	return s.ToView(out), nil
}

// ---- connect -------------------------------------------------------------------------

// PlanConnect decides whether this connection signs in with a certificate, so
// the HTTP layer can ask for the passkey before Connect. login is LoginAuto,
// LoginPasskey or LoginPassword; hasPasskey is whether the person could
// confirm at all. With LoginAuto it never fails: whatever is wrong, Connect
// says so without a passkey prompt first.
func (s *Service) PlanConnect(ctx context.Context, a *authz.Actor, id, kind, login string, hasPasskey bool) (bool, error) {
	switch {
	case login == LoginPasskey:
		t, err := s.connectTarget(ctx, a, id, kind)
		if err == nil {
			err = passkeyAllowed(a, t.device, kind)
		}
		if err != nil {
			s.auditRefusedOpen(ctx, id, kind, err)
			return false, err
		}
		return true, nil
	case login != LoginAuto || kind != model.ServiceSSH || !hasPasskey || s.userCredential(a.UserID, id, kind) != nil:
		return false, nil
	}
	t, err := s.connectTarget(ctx, a, id, kind)
	return err == nil && passkeyAllowed(a, t.device, kind) == nil, nil
}

// passkeyAllowed is nil when a may sign in to d with a certificate now. The
// caller has already checked device.connect.
func passkeyAllowed(a *authz.Actor, d *model.Device, kind string) error {
	switch {
	case kind != model.ServiceSSH:
		return apierr.Validation([]apierr.FieldError{{Pointer: "/login", Code: "NOT_ALLOWED", Detail: "Sign-in with a passkey is for SSH only."}})
	case d.LoginAccount == "":
		return apierr.Conflict(apierr.CodePasskeyLoginUnavailable, "Sign-in with a passkey is off on this device. It can only be turned on there, by an administrator of the machine.")
	case !authz.CanPasskeyLogin(a, d):
		return apierr.Forbidden("Only admins may sign in to this device with a passkey. An admin can allow operators on the device's page.")
	case !d.LoginReady():
		return apierr.Conflict(apierr.CodePasskeyLoginUnavailable, "The device has not confirmed the account for passkey sign-in. Run the enable command on the device again, or wait for it to reconnect.")
	}
	return nil
}

// certificateParams signs a certificate for one connection and returns what
// guacd needs to use it. The caller has confirmed the passkey.
func (s *Service) certificateParams(a *authz.Actor, d *model.Device, connID string, ttl time.Duration) (map[string]string, map[string]any, error) {
	ca, err := s.Secrets.Open(d.LoginCASealed, loginCAAAD(d.ID))
	if err != nil {
		return nil, nil, apierr.Internal(err)
	}
	now := time.Now()
	is, err := sshca.Issue(ca, sshca.Request{Principal: d.ID, KeyID: "rh:" + a.UserID + ":" + connID,
		NotBefore: now.Add(-certSkew), NotAfter: now.Add(ttl + certGrace)})
	if err != nil {
		return nil, nil, apierr.Internal(err)
	}
	return map[string]string{"username": d.LoginAccount, "private-key": is.PrivateKey, "public-key": is.Certificate},
		map[string]any{"account": d.LoginAccount, "serial": strconv.FormatUint(is.Serial, 10), "connection_id": connID}, nil
}
