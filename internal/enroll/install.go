package enroll

// Making a typed (ssh-manual) device permanent without HTTPS: the device logs
// in as `<id>+install` with its own key and runs `install v1`; the tunnel asks
// InstallScript for the answer, bootstrap.sh in adopt mode. It installs the
// watchdog with the key and host key pin the typed command already made, so
// it works where curl cannot reach the server (OS X 10.9/10.10).
// docs/specs/CLIENT_PROTOCOL.md §10.

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/client"
	"github.com/jchirayath/remotehound/internal/clientupdate"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/model"
)

var (
	deviceIDRe  = regexp.MustCompile(`^dev_[a-z0-9]{6,40}$`)
	publicKeyRe = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa) [A-Za-z0-9+/]+=*$`)
	scriptURLRe = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$`) // bootstrap.sh's own check
)

// installable: a typed device with a key, on a system bootstrap.sh supports.
func installable(d *model.Device) bool {
	return d != nil && d.Status == model.DeviceActive && d.Transport == model.TransportManual &&
		(d.OS == "macos" || d.OS == "linux") && keyType(d.PublicKey) != ""
}

// installCommand is what the person (or the operator, through the device's
// own SSH session) runs on the device: it fetches the install script over the
// pinned SSH connection and runs it as root. "" when a value fails its check.
func installCommand(host string, port int, deviceID, keyType string) string {
	if !validate.HostnameOK(host) || port < 1 || port > 65535 || !deviceIDRe.MatchString(deviceID) {
		return ""
	}
	dir := serverDir(host, port)
	return "ssh " + keyOpts(dir, keyType) + sshOpts(dir, pinnedHostKeyAlg(keyType)) + " -p " + strconv.Itoa(port) + " " +
		deviceID + "+install@" + host + " install v1 | sudo sh"
}

// InstallCommand is the device page's "make it permanent" command, or "".
// After the rekey it is gone: the typed key it uses no longer works.
func (s *Service) InstallCommand(d *model.Device) string {
	if !installable(d) || d.InstallRekeyedAt != nil {
		return ""
	}
	var st model.Settings
	s.Store.View(func(x *model.State) { st = x.Settings })
	return installCommand(st.SSHPublicHost, st.SSHPublicPort, d.ID, keyType(d.PublicKey))
}

// adoptValues fill bootstrap.sh's __RH_ADOPT_*__ placeholders.
type adoptValues struct {
	BaseURL, DeviceID, Host, KnownHosts, KeyFile string
	Port                                         int
	Forwards                                     []int
	// Knock: the device's own knock credential (auto-knock), or nil.
	Knock *firewall.DeviceKnock
	// UpdateKeys: the keys that sign client updates (clientupdate.EnrollKeys).
	UpdateKeys string
	// Reinstall: rewrite the client in place and keep the device's key, which
	// must be PublicKey ("type base64").
	Reinstall bool
	PublicKey string
}

// renderInstallScript fills the template; every value is allow-listed first
// (they land inside single-quoted sh literals), failing closed.
func renderInstallScript(v adoptValues) (string, bool) {
	kh := knownHostsRe
	if v.KeyFile == "id_rsa" {
		kh = legacyKnownHostsRe
	}
	if !scriptURLRe.MatchString(v.BaseURL) || !deviceIDRe.MatchString(v.DeviceID) || !validate.HostnameOK(v.Host) ||
		v.Port < 1 || v.Port > 65535 || !kh.MatchString(v.KnownHosts) || (v.KeyFile != "id_rsa" && v.KeyFile != "id_ed25519") ||
		(len(v.Forwards) == 0 && !v.Reinstall) || (v.Reinstall && !publicKeyRe.MatchString(v.PublicKey)) {
		return "", false
	}
	fw := make([]string, 0, len(v.Forwards))
	for _, p := range v.Forwards {
		if p < 1 || p > 65535 {
			return "", false
		}
		fw = append(fw, strconv.Itoa(p)+":localhost:"+strconv.Itoa(p))
	}
	var kid, ksecret, kbase, krange, khost string // "" = no auto-knock
	if v.Knock != nil {
		if !v.Knock.Valid() || v.Knock.Host != v.Host {
			return "", false
		}
		kid, ksecret, khost = v.Knock.ID, v.Knock.Secret, v.Knock.Host
		kbase, krange = strconv.Itoa(v.Knock.Base), strconv.Itoa(v.Knock.Range)
	}
	reinstall, pub := "0", ""
	if v.Reinstall {
		reinstall, pub = "1", v.PublicKey
	}
	return strings.NewReplacer(
		"__RH_ADOPT_REINSTALL__", reinstall,
		"__RH_ADOPT_PUB__", pub,
		"__RH_KNOCK_ID__", kid,
		"__RH_KNOCK_SECRET__", ksecret,
		"__RH_KNOCK_BASE__", kbase,
		"__RH_KNOCK_RANGE__", krange,
		"__RH_KNOCK_HOST__", khost,
		"__RH_UPDATE_KEYS__", v.UpdateKeys,
		"__RH_BASE_URL__", v.BaseURL,
		"__RH_ADOPT_ID__", v.DeviceID,
		"__RH_ADOPT_HOST__", v.Host,
		"__RH_ADOPT_PORT__", strconv.Itoa(v.Port),
		"__RH_ADOPT_KH__", v.KnownHosts,
		"__RH_ADOPT_FWD__", strings.Join(fw, " "),
		"__RH_ADOPT_KEY__", v.KeyFile,
	).Replace(client.BootstrapSH), true
}

// InstallScript implements tunnel.Enroller: the install script for a typed
// macOS/Linux device, recorded as fetched (which lets its watchdog log in), or
// for a script device while a reinstall is open (reinstall.go).
// Errors are shown in the person's terminal.
func (s *Service) InstallScript(deviceID string) (string, error) {
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID})
	fail := func(reason, msg string) (string, error) {
		s.Audit.Record(ctx, "device.install", audit.Denied, "device:"+deviceID, map[string]any{"step": "fetch", "reason": reason})
		return "", errors.New(msg)
	}
	var d model.Device
	var st model.Settings
	found := false
	s.Store.View(func(x *model.State) {
		st = x.Settings
		if p := x.Devices[deviceID]; p != nil {
			d, found = *p, true
		}
	})
	reinstall := found && reinstallable(&d)
	if reinstall && !reinstallOpen(&d, time.Now()) {
		return fail("no_reinstall", "no reinstall is open for this device. Select Reinstall client on its page in RemoteHound, then run the command shown there within the hour.")
	}
	if !found || !(reinstall || installable(&d)) {
		return fail("not_installable", "only a device connected with the typed ssh command on macOS or Linux can be installed this way. Use the install command from the Enroll page instead.")
	}
	kt := keyType(d.PublicKey)
	kh := s.Tunnel.KnownHostsLine(st.SSHPublicHost, st.SSHPublicPort)
	if kt == ssh.KeyAlgoRSA {
		kh = s.Tunnel.LegacyKnownHostsLine(st.SSHPublicHost, st.SSHPublicPort)
	}
	// A script device may forward only what it declared, and one refused forward
	// ends its watchdog's connection: the usual ports are for typed devices.
	var ports []int
	if !reinstall {
		ports = forwardsFor(d.OS)
	}
	for _, sv := range d.Services {
		if !slices.Contains(ports, sv.RemotePort) {
			ports = append(ports, sv.RemotePort)
		}
	}
	// The watchdog this script installs gets its own knock credential (auto-knock).
	knock := s.planKnock(ctx)
	if !knock.For(st.SSHPublicHost, st.SSHPublicPort) {
		knock = nil
	}
	keep := reinstall && knock != nil && s.Firewall.KeepAutoKnock(knock, d.ID)
	av := adoptValues{Reinstall: reinstall, PublicKey: bareKey(d.PublicKey), UpdateKeys: clientupdate.EnrollKeys(&st), BaseURL: strings.TrimRight(st.PublicURL, "/"), DeviceID: d.ID, Host: st.SSHPublicHost,
		Port: st.SSHPublicPort, KnownHosts: kh, KeyFile: keyFile(kt), Forwards: ports}
	if knock != nil {
		k := knock.Knock
		av.Knock = &k
	}
	script, ok := renderInstallScript(av)
	if !ok {
		return fail("settings", "the server's Public URL or SSH address is not set up correctly. Ask your admin to fix them in Settings.")
	}
	now := time.Now().UTC()
	var replaced []string
	knocked := false
	record := func() error {
		return s.Store.Update(func(x *model.State) error {
			p := x.Devices[deviceID]
			if p == nil || p.PublicKey != d.PublicKey || (reinstall && !reinstallOpen(p, now)) || (!reinstall && !installable(p)) {
				return errors.New("gone")
			}
			if keep {
				if x.KnockCreds[knock.Knock.ID] == nil {
					return errors.New("gone")
				}
			} else if knock != nil {
				if replaced, knocked = knock.Apply(x, p.ID, p.Name, now); !knocked {
					return errKnockFull
				}
			}
			if reinstall { // a reinstall binds no key; its client's next connection closes the window
				p.ReinstallFetchedAt = &now
			} else {
				p.InstallFetchedAt = &now
			}
			p.Touch(now)
			return nil
		})
	}
	err := record()
	skipped := false
	if errors.Is(err, errKnockFull) {
		// The credential could not be stored: render the script again without
		// one rather than hand out a dead secret.
		knock, av.Knock, skipped = nil, nil, true
		if script, ok = renderInstallScript(av); ok {
			err = record()
		}
	}
	if err != nil {
		return fail("not_installable", "this device changed while installing. Try again.")
	}
	detail := map[string]any{"step": "fetch", "os": d.OS, "key_type": kt, "reinstall": reinstall}
	if knocked {
		detail["auto_knock"] = knock.Knock.ID
	} else if skipped {
		detail["auto_knock"] = autoKnockSkipped(ctx, deviceID)
	}
	s.Audit.Record(ctx, "device.install", audit.Success, "device:"+deviceID, detail)
	if knocked {
		knock.Record(ctx, s.Audit, deviceID, replaced)
	}
	return script, nil
}

// bareKey is an authorized_keys line without its comment.
func bareKey(authorizedKey string) string {
	f := strings.Fields(authorizedKey)
	return strings.Join(f[:min(2, len(f))], " ")
}

// errKnockFull: the knock credential table is full (enrollment goes on without one).
var errKnockFull = errors.New("knock credentials full")

// rekeyWindow: how long after fetching its install script a device may bind
// the script's key (the script does it within seconds).
const rekeyWindow = time.Hour

// RekeyInstall implements tunnel.Enroller: the install script made a fresh
// root-owned key and, logged in with the typed key, asks to bind it. The
// typed key (in the user's home) stops working. The tunnel checked the type.
func (s *Service) RekeyInstall(deviceID string, key ssh.PublicKey) error {
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID})
	now := time.Now().UTC()
	fpr := ssh.FingerprintSHA256(key)
	reason := ""
	err := s.Store.Update(func(x *model.State) error {
		d := x.Devices[deviceID]
		switch {
		case d == nil || !installable(d):
			reason = "not_installable"
			return errors.New("only a device connected with the typed ssh command can be installed this way.")
		case d.InstallFetchedAt == nil || now.Sub(*d.InstallFetchedAt) > rekeyWindow:
			reason = "no_fetch"
			return errors.New("fetch the install script first (run the install command again).")
		}
		for _, o := range x.Devices { // this device's own key included; one reply for both
			if o.KeyFingerprint == fpr {
				reason = "key_in_use"
				return errors.New("this key is already in use. Run the install command again: it makes a fresh key.")
			}
		}
		d.PublicKey, d.KeyFingerprint = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), fpr
		d.InstallRekeyedAt = &now
		d.Touch(now)
		return nil
	})
	if err != nil {
		s.Audit.Record(ctx, "device.install", audit.Denied, "device:"+deviceID, map[string]any{"step": "rekey", "reason": reason})
		return err
	}
	s.Audit.Record(ctx, "device.install", audit.Success, "device:"+deviceID, map[string]any{"step": "rekey", "key_type": key.Type(), "fingerprint": fpr})
	return nil
}

// UpdateScript renders bootstrap.sh in update mode for the client.update
// device task (ADR-0007, CLIENT_PROTOCOL §12): only __RH_BASE_URL__,
// __RH_UPDATE__ and the update keys (which a device that has some ignores) are filled; the script rewrites the watchdog and the task
// runner in the existing system install and keeps its key and registration.
// It is sent compressed behind client.UpdateUnpackSH, because enrolled runners
// refuse a script over maxUpdateScript.
func (s *Service) UpdateScript() ([]byte, error) {
	var st model.Settings
	s.Store.View(func(x *model.State) { st = x.Settings })
	base := strings.TrimRight(st.PublicURL, "/")
	if !scriptURLRe.MatchString(base) {
		return nil, errors.New("the Public URL in Settings is not valid")
	}
	return packUpdate(strings.NewReplacer("__RH_BASE_URL__", base, "__RH_UPDATE__", "1", "__RH_UPDATE_KEYS__", clientupdate.EnrollKeys(&st)).Replace(client.BootstrapSH))
}

// maxUpdateScript is MAX_UPDATE of every runner since client v1 (protocol §12.4).
const maxUpdateScript = 196608

func packUpdate(script string) ([]byte, error) {
	var z bytes.Buffer
	w, err := gzip.NewWriterLevel(&z, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write([]byte(script)); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.WriteString(client.UpdateUnpackSH)
	for b := base64.StdEncoding.EncodeToString(z.Bytes()); b != ""; {
		n := min(64, len(b)) // openssl's base64 reads only short lines
		out.WriteString(b[:n] + "\n")
		b = b[n:]
	}
	if out.Len() > maxUpdateScript {
		return nil, fmt.Errorf("the client update is %d bytes; devices take at most %d", out.Len(), maxUpdateScript)
	}
	return out.Bytes(), nil
}
