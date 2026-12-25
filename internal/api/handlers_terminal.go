package api

// Terminal access (ADR-0020 §4): a person's SSH keys and terminal window, on
// their Profile. The tunnel's jump login (internal/tunnel/jump.go) checks the
// same stored state on every sign-in and connection.

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/device"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/stepup"
	"github.com/jchirayath/remotehound/internal/tunnel"
)

const (
	terminalDefaultHours = 8
	terminalMaxHours     = 12
	sshKeyNameMax        = 60
)

type sshKeyView struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Fingerprint string    `json:"fingerprint"`
	AddedAt     time.Time `json:"added_at"`
	// Waiting: added while the window was open; usable once it is opened again.
	Waiting bool `json:"waiting,omitempty"`
}

type terminalView struct {
	Enabled bool       `json:"enabled"` // terminal access on in Settings
	Allowed bool       `json:"allowed"` // this person may use it (terminal.use)
	Open    bool       `json:"open"`
	Until   *time.Time `json:"until,omitempty"`
	Login   string     `json:"login"` // <user ID>+jump
	Host    string     `json:"host"`
	Port    int        `json:"port"`
	// KnownHosts: the server's host keys as known_hosts lines for host:port,
	// to add before the first connection instead of trusting it on first use.
	KnownHosts []string     `json:"known_hosts"`
	Keys       []sshKeyView `json:"keys"`
	// Certificates: the person's jump certificates that still work (ADR-0021 5c).
	Certificates []sshCertView `json:"certificates"`
}

type sshCertView struct {
	ID          string    `json:"id"`
	Serial      string    `json:"serial"`
	Fingerprint string    `json:"fingerprint"`
	IssuedAt    time.Time `json:"issued_at"`
	ValidBefore time.Time `json:"valid_before"`
}

func (s *Server) terminalViewFor(userID string, a *authz.Actor) terminalView {
	v := terminalView{Allowed: authz.Can(a, authz.TerminalUse, authz.Any), Login: userID + "+jump", Keys: []sshKeyView{}, KnownHosts: []string{},
		Certificates: []sshCertView{}}
	now := time.Now()
	s.Store.View(func(st *model.State) {
		v.Enabled, v.Host, v.Port = st.Settings.TerminalAccess, st.Settings.SSHPublicHost, st.Settings.SSHPublicPort
		u, ok := st.Users[userID]
		if !ok {
			return
		}
		if u.TerminalOpen(now) {
			until := u.TerminalUntil
			v.Open, v.Until = true, &until
		}
		for _, k := range u.SSHKeys {
			typ := strings.SplitN(k.PublicKey, " ", 2)[0]
			v.Keys = append(v.Keys, sshKeyView{ID: k.ID, Name: k.Name, Type: typ, Fingerprint: k.Fingerprint, AddedAt: k.AddedAt,
				Waiting: v.Open && !u.KeyUsable(k)})
		}
		for _, c := range u.SSHCerts {
			if u.CertUsable(c, now) {
				v.Certificates = append(v.Certificates, sshCertView{ID: c.ID, Serial: c.Serial, Fingerprint: c.Fingerprint, IssuedAt: c.IssuedAt, ValidBefore: c.ValidBefore})
			}
		}
	})
	if s.Tunnel != nil && v.Host != "" && v.Port > 0 {
		v.KnownHosts = []string{s.Tunnel.KnownHostsLine(v.Host, v.Port)} // ed25519: every client that has ssh -J has it
	}
	return v
}

// myTerminal: GET /api/v1/me/terminal.
func (s *Server) myTerminal(w http.ResponseWriter, r *http.Request) {
	a := authz.ActorFrom(r.Context())
	writeJSON(w, http.StatusOK, s.terminalViewFor(a.UserID, a), nil)
}

// terminalAllowed answers 403 without terminal.use and 409 TERMINAL_OFF while
// the setting is off. Called before any change.
func (s *Server) terminalAllowed(w http.ResponseWriter, r *http.Request) bool {
	a := authz.ActorFrom(r.Context())
	if !authz.Can(a, authz.TerminalUse, authz.Any) {
		s.fail(w, r, apierr.Forbidden("Only admins can use terminal access."))
		return false
	}
	on := false
	s.Store.View(func(st *model.State) { on = st.Settings.TerminalAccess })
	if !on {
		s.fail(w, r, apierr.Conflict(apierr.CodeTerminalOff, "Terminal access is turned off in Settings."))
		return false
	}
	return true
}

// addSSHKey: POST /api/v1/me/ssh-keys {name, public_key}. Always confirmed
// with a passkey.
func (s *Server) addSSHKey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name      string `json:"name"`
		PublicKey string `json:"public_key"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.terminalAllowed(w, r) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	var fe []apierr.FieldError
	if in.Name == "" || len(in.Name) > sshKeyNameMax || strings.ContainsFunc(in.Name, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		fe = append(fe, apierr.FieldError{Pointer: "/name", Code: "INVALID", Detail: "Give the key a name of 1 to 60 characters."})
	}
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(in.PublicKey)))
	switch {
	case err != nil || len(strings.TrimSpace(string(rest))) > 0 || len(in.PublicKey) > 16<<10:
		fe = append(fe, apierr.FieldError{Pointer: "/public_key", Code: "INVALID", Detail: "Paste one public key line, such as the contents of ~/.ssh/id_ed25519.pub."})
	case !tunnel.PersonKeyAllowed(key):
		fe = append(fe, apierr.FieldError{Pointer: "/public_key", Code: "NOT_ALLOWED", Detail: "Use an ed25519 key, or RSA of 3072 bits or more."})
	}
	if len(fe) > 0 {
		s.fail(w, r, apierr.Validation(fe))
		return
	}
	a := authz.ActorFrom(r.Context())
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) // the comment is dropped
	fp := ssh.FingerprintSHA256(key)
	check := func(st *model.State, u *model.User) error {
		if device.IsDeviceKey(st, key) {
			return apierr.Validation([]apierr.FieldError{{Pointer: "/public_key", Code: "NOT_ALLOWED", Detail: "This is a device's key. Use a key of your own."}})
		}
		if len(u.SSHKeys) >= model.MaxSSHKeys {
			return apierr.Conflict(apierr.CodeValidation, "You have 5 SSH keys. Remove one first.")
		}
		if slices.ContainsFunc(u.SSHKeys, func(k model.UserSSHKey) bool { return k.Fingerprint == fp }) {
			return apierr.Conflict(apierr.CodeValidation, "You added this key already.")
		}
		return nil
	}
	var pre error
	s.Store.View(func(st *model.State) {
		if u, ok := st.Users[a.UserID]; ok {
			pre = check(st, u)
		}
	})
	if pre != nil {
		s.fail(w, r, pre)
		return
	}
	if !s.stepUpGate(w, r, stepup.ActSSHKeyAdd, true) {
		return
	}
	// Added after the window opened, it signs in only once the window is
	// opened again (model.User.KeyUsable).
	k := model.UserSSHKey{ID: ids.New("ssk"), Name: in.Name, PublicKey: line, Fingerprint: fp, AddedAt: time.Now().UTC()}
	err = s.Store.Update(func(st *model.State) error {
		u, ok := st.Users[a.UserID]
		if !ok {
			return apierr.NotFound(apierr.CodeUserNotFound, "User not found.")
		}
		if err := check(st, u); err != nil {
			return err
		}
		u.SSHKeys = append(u.SSHKeys, k)
		u.Touch(time.Now().UTC())
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "user.ssh_key_add", audit.Success, "user:"+a.UserID, map[string]any{"key_id": k.ID, "fingerprint": fp, "name": k.Name})
	writeJSON(w, http.StatusCreated, s.terminalViewFor(a.UserID, a), nil)
}

// deleteSSHKey: DELETE /api/v1/me/ssh-keys/{id}. Anyone may remove their own
// key (it only narrows); open jump logins end at once, and the person's jump
// certificates are revoked too: someone removing a key for a lost laptop
// expects every way in from it to stop.
func (s *Server) deleteSSHKey(w http.ResponseWriter, r *http.Request) {
	a := authz.ActorFrom(r.Context())
	id := r.PathValue("id")
	var fp string
	var certs int
	err := s.Store.Update(func(st *model.State) error {
		u, ok := st.Users[a.UserID]
		if !ok {
			return apierr.NotFound(apierr.CodeUserNotFound, "User not found.")
		}
		i := slices.IndexFunc(u.SSHKeys, func(k model.UserSSHKey) bool { return k.ID == id })
		if i < 0 {
			return apierr.NotFound(apierr.CodeNotFound, "No SSH key with that ID.")
		}
		fp = u.SSHKeys[i].Fingerprint
		u.SSHKeys = slices.Delete(u.SSHKeys, i, i+1)
		certs = len(u.SSHCerts)
		u.SSHCerts = nil
		u.Touch(time.Now().UTC())
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ended := s.endJump(a.UserID, "key_removed")
	s.Audit.Record(r.Context(), "user.ssh_key_delete", audit.Success, "user:"+a.UserID, map[string]any{"key_id": id, "fingerprint": fp, "logins_ended": ended, "certificates_revoked": certs})
	writeJSON(w, http.StatusOK, s.terminalViewFor(a.UserID, a), nil)
}

// openTerminal: POST /api/v1/me/terminal {hours}. Always confirmed with a
// passkey at least a day old.
func (s *Server) openTerminal(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Hours int `json:"hours"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if in.Hours == 0 {
		in.Hours = terminalDefaultHours
	}
	if in.Hours < 1 || in.Hours > terminalMaxHours {
		s.fail(w, r, apierr.Validation([]apierr.FieldError{{Pointer: "/hours", Code: "OUT_OF_RANGE", Detail: "Open terminal access for 1 to 12 hours."}}))
		return
	}
	if !s.terminalAllowed(w, r) {
		return
	}
	a := authz.ActorFrom(r.Context())
	keys := 0
	s.Store.View(func(st *model.State) {
		if u, ok := st.Users[a.UserID]; ok {
			keys = len(u.SSHKeys)
		}
	})
	if keys == 0 {
		s.fail(w, r, apierr.Conflict(apierr.CodeNoSSHKey, "Add an SSH key first."))
		return
	}
	if !s.stepUpGate(w, r, stepup.ActTerminalOpen, true) {
		return
	}
	until := time.Now().UTC().Add(time.Duration(in.Hours) * time.Hour).Truncate(time.Second)
	err := s.Store.Update(func(st *model.State) error {
		u, ok := st.Users[a.UserID]
		if !ok {
			return apierr.NotFound(apierr.CodeUserNotFound, "User not found.")
		}
		// A new window: certificates from an earlier one never work again
		// (ADR-0021 5c; they are bound to it as well).
		u.TerminalUntil, u.TerminalOpenedAt, u.SSHCerts = until, time.Now().UTC(), nil
		u.Touch(time.Now().UTC())
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "user.terminal_open", audit.Success, "user:"+a.UserID, map[string]any{"hours": in.Hours, "until": until})
	writeJSON(w, http.StatusOK, s.terminalViewFor(a.UserID, a), nil)
}

// closeTerminal: DELETE /api/v1/me/terminal. Ends open jump logins at once.
func (s *Server) closeTerminal(w http.ResponseWriter, r *http.Request) {
	a := authz.ActorFrom(r.Context())
	ended, err := s.closeTerminalFor(a.UserID, "closed")
	if err != nil {
		s.Audit.Record(r.Context(), "user.terminal_close", audit.Failure, "user:"+a.UserID, map[string]any{"reason": "closed", "logins_ended": ended, "error": err.Error()})
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "user.terminal_close", audit.Success, "user:"+a.UserID, map[string]any{"reason": "closed", "logins_ended": ended})
	writeJSON(w, http.StatusOK, s.terminalViewFor(a.UserID, a), nil)
}

// closeTerminalFor closes userID's terminal window, revokes their jump
// certificates (ADR-0021 5c) and ends their jump logins (Close, sign out,
// access changes). It returns how many logins ended (they end even when the
// store write failed, which it returns).
func (s *Server) closeTerminalFor(userID, reason string) (int, error) {
	err := s.Store.Update(func(st *model.State) error {
		u, ok := st.Users[userID]
		if !ok || (u.TerminalUntil.IsZero() && len(u.SSHCerts) == 0) {
			return store.ErrNoChange // nothing open: no rewrite of the state file
		}
		u.TerminalUntil, u.SSHCerts = time.Time{}, nil
		u.Touch(time.Now().UTC())
		return nil
	})
	return s.endJump(userID, reason), err
}

func (s *Server) endJump(userID, reason string) int {
	if s.Tunnel == nil {
		return 0
	}
	return s.Tunnel.EndJump(userID, reason)
}

// issueSSHCert: POST /api/v1/me/terminal/certificates {public_key} (ADR-0021
// 5c). The browser made the key pair; only the public key comes here. Always
// confirmed with a passkey, its own confirmation; mailed to the owner and the
// admins. The certificate lasts until the window ends.
func (s *Server) issueSSHCert(w http.ResponseWriter, r *http.Request) {
	var in struct {
		PublicKey string `json:"public_key"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.terminalAllowed(w, r) {
		return
	}
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(in.PublicKey)))
	switch {
	case err != nil || len(strings.TrimSpace(string(rest))) > 0 || len(in.PublicKey) > 16<<10:
		s.fail(w, r, apierr.Validation([]apierr.FieldError{{Pointer: "/public_key", Code: "INVALID", Detail: "One public key line."}}))
		return
	case key.Type() != ssh.KeyAlgoED25519:
		s.fail(w, r, apierr.Validation([]apierr.FieldError{{Pointer: "/public_key", Code: "NOT_ALLOWED", Detail: "An ed25519 key, as the page makes."}}))
		return
	}
	a := authz.ActorFrom(r.Context())
	open := false
	s.Store.View(func(st *model.State) {
		if u, ok := st.Users[a.UserID]; ok {
			open = u.TerminalOpen(time.Now())
		}
	})
	if !open { // before the passkey prompt: nothing to confirm
		s.fail(w, r, apierr.Conflict(apierr.CodeValidation, "Open terminal access first: a certificate lasts until the window closes."))
		return
	}
	if !s.stepUpGate(w, r, stepup.ActSSHCertIssue, true) {
		return
	}
	out, err := s.Devices.IssueJumpCert(r.Context(), a.UserID, key)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"certificate": out.Certificate, "id": out.Cert.ID, "serial": out.Cert.Serial,
		"fingerprint": out.Cert.Fingerprint, "valid_before": out.Cert.ValidBefore, "terminal": s.terminalViewFor(a.UserID, a)}, nil)
}
