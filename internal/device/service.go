// Package device is the device domain: registry CRUD, services and sealed
// credentials, live presence (it implements tunnel.Hooks), session records,
// probes, and minting Guacamole connections.
//
// Every exported method that acts for a user takes the request context; the
// caller (internal/api) has already checked authz.Can for the action, and the
// methods re-check group scoping where they load a specific device (SEC-7).
package device

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/secrets"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/guac"
	"github.com/jchirayath/remotehound/internal/health"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/posture"
	"github.com/jchirayath/remotehound/internal/tunnel"
)

// Service is the device domain service.
type Service struct {
	// ADR-0021 5b: when each service's certificate change was last recorded
	// and last mailed (in memory: a restart only allows one more of each).
	certMu       sync.Mutex
	certRecorded map[string]time.Time
	certBack     map[string]time.Time // the remembered certificate seen again
	certMailed   map[string]time.Time
	// endFailed: links whose end was already audited as a failure (the store
	// write did not land), so a sweep that keeps failing records each once.
	endFailed         sync.Map
	Store             store.Store
	Audit             *audit.Log
	Secrets           *secrets.Set
	Tunnel            *tunnel.Server // set after construction (the tunnel needs the hooks first)
	PortMin           int
	PortMax           int
	TunnelHost        string // RH_TUNNEL_ADVERTISE_HOST
	GuacPublicPath    string
	GuacRecordingPath string
	// StartedAt: when this server started. Whether a device was connected
	// before it is unknown, and clients take minutes to come back (MoveQuiet).
	// Zero counts as now.
	StartedAt time.Time
	// OnConnected runs after a device's tunnel login was recorded (device
	// tasks send waiting runs); nil = nothing.
	OnConnected func(deviceID string)
	// Presence receives every recorded tunnel login and logout (online/offline
	// alerts, internal/presence); nil = nothing.
	Presence PresenceSink
	// History records every tunnel login and logout (connection history,
	// internal/connections); nil = nothing.
	History HistorySink
	// WebDomain is RH_SERVICE_DOMAIN ("" = web pages on devices are off,
	// ADR-0020 §2). EndWeb ends a web-page sign-in by its session ID (the
	// console's End); nil = none.
	WebDomain string
	EndWeb    func(sessionID string) bool
	// GuacdAddrs lists guacd's current addresses, the only peer that should
	// reach a tunnel listener (ADR-0018); nil or empty = not checked.
	GuacdAddrs func() []string

	logMu      sync.Mutex
	clientLogs map[string][]LogLine

	pendMu  sync.Mutex
	pending []pendingConnect
	// minted: every connect link this server run minted, by connection ID,
	// until it can no longer be redeemed. Unlike pending, claimPending never
	// removes an entry, so BlobAllowed can always tell which device a link is
	// for (ADR-0015).
	minted map[string]pendingConnect
	// mintedJoins: join links this server run minted (guac connection ID →
	// end of life). A join into an unknown session is signaled as forged
	// unless it is one of these whose session has since gone (ADR-0018).
	mintedJoins map[string]time.Time
}

// LogLine is one client log line kept in memory.
type LogLine struct {
	ReceivedAt time.Time `json:"received_at"`
	Line       string    `json:"line"`
}

// pendingConnect attributes the next tunnel connection to the user who clicked.
type pendingConnect struct {
	deviceID, kind, userID, connID string
	until                          time.Time
	postureOverride                bool      // an admin connecting to a device at risk (ADR-0015)
	admitted                       bool      // AdmitSession let one connection in on this override; claimPending takes it first
	armedUntil                     time.Time // OverrideRedeemed: the gate redeemed this override link; AdmitSession may use it until then
}

// RDPSecurityModes are guacd's RDP "security" values, exactly as it spells them.
var RDPSecurityModes = []string{"any", "nla", "nla-ext", "tls", "rdp", "vmconnect"}

// AllowedOptions are the Guacamole parameters whoever may edit a device's
// services (admins, operators of its group) may set per service. Certificate
// checking (ignore-cert, cert-fingerprints, cert-tofu) is not among them: it
// is the server's Settings and an admin-only, step-up confirmed override per
// device (SetRDPCertificate), so an operator cannot switch it off.
var AllowedOptions = map[string]map[string]bool{
	model.ServiceRDP: {"security": true, "color-depth": true, "enable-sftp": true, "read-only": true, "resize-method": true, "domain": true},
	model.ServiceVNC: {"color-depth": true, "read-only": true, "enable-sftp": true},
	model.ServiceSSH: {"enable-sftp": true, "color-scheme": true, "font-size": true, "read-only": true},
}

// ---- tunnel.Hooks -----------------------------------------------------------------

// Device implements tunnel.Hooks.
func (s *Service) Device(id string) *model.Device {
	var out *model.Device
	s.Store.View(func(st *model.State) {
		if d, ok := st.Devices[id]; ok {
			cp := *d
			cp.Services = append([]model.Service{}, d.Services...)
			cp.ExtraServices = append([]model.Service(nil), d.ExtraServices...)
			out = &cp
		}
	})
	return out
}

// AllocatePort implements tunnel.Hooks: stable per (device, kind).
func (s *Service) AllocatePort(deviceID, key string, avoid []int) (int, error) {
	// Every reconnect asks again: a port already allocated is read without
	// rewriting the state file. Update below re-checks under the write lock.
	var port int
	s.Store.View(func(st *model.State) {
		if d, ok := st.Devices[deviceID]; ok {
			if svc := d.ServiceByKey(key); svc != nil && svc.InternalPort != 0 && !slices.Contains(avoid, svc.InternalPort) {
				port = svc.InternalPort
			}
		}
	})
	if port != 0 {
		return port, nil
	}
	err := s.Store.Update(func(st *model.State) error {
		d, ok := st.Devices[deviceID]
		if !ok {
			return errors.New("device gone")
		}
		svc := d.ServiceByKey(key)
		if svc == nil {
			return errors.New("service gone")
		}
		if svc.InternalPort != 0 && !slices.Contains(avoid, svc.InternalPort) {
			port = svc.InternalPort
			return nil
		}
		used := map[int]bool{}
		for _, o := range st.Devices {
			for _, os := range append(o.Services[:len(o.Services):len(o.Services)], o.ExtraServices...) {
				if os.InternalPort != 0 {
					used[os.InternalPort] = true
				}
			}
		}
		for _, a := range avoid {
			used[a] = true
		}
		for p := s.PortMin; p <= s.PortMax; p++ {
			if !used[p] {
				svc.InternalPort = p
				d.Touch(time.Now().UTC())
				port = p
				return nil
			}
		}
		return errors.New("tunnel port range exhausted; widen RH_TUNNEL_PORT_MIN/MAX")
	})
	return port, err
}

// Connected implements tunnel.Hooks.
func (s *Service) Connected(deviceID, remoteIP string, f tunnel.Facts) {
	now := time.Now().UTC()
	var newAddr bool
	var prevIP string
	var prevSeen time.Time
	var known int
	var inherited *model.Device
	var reinstallClosed bool
	var extraChanges []extraChange
	var publicEnded []PublicEnd
	err := s.Store.Update(func(st *model.State) error {
		d, ok := st.Devices[deviceID]
		if !ok {
			return errors.New("device gone")
		}
		if f.ExtraReported { // svc= (ADR-0020): only a line that has it changes anything
			if extraChanges = applyExtraReport(d, f.Extra, now); len(extraChanges) > 0 {
				purgeExtraLogins(st, d)
				publicEnded = endWithdrawnLocked(st, d, now)
			}
		}
		prevIP, prevSeen = d.LastIP, d.LastSeenAt
		newAddr = NoteAddress(d, remoteIP, now, false)
		known = len(d.SeenAddrs)
		d.LastSeenAt, d.LastIP = now, remoteIP
		if f.ClientVersion != "" {
			d.ClientVersion = f.ClientVersion
		}
		if f.OS != "" {
			d.OS = f.OS
		}
		if f.Hostname != "" {
			d.Hostname = f.Hostname
		}
		if f.OSVersion != "" {
			d.OSVersion = f.OSVersion
		}
		// Device tasks (ADR-0007): the device's own level, as its line said.
		d.AgentProtocol = f.Protocol
		d.TaskLevel = f.TaskLevel
		if f.Protocol < 2 || d.Transport != model.TransportScript {
			d.TaskLevel = model.TaskLevelOff
		}
		// The account that accepts our certificates, as its line said (ADR-0012).
		d.LoginReported = f.LoginAccount
		// The keys it checks client updates with (ADR-0013).
		d.UpdateKeys = f.UpdateKeys
		if f.Protocol < 2 || d.Transport != model.TransportScript {
			d.LoginReported, d.UpdateKeys = "", ""
		}
		if d.OS == "macos" { // Mac facts: anything else claiming them is ignored
			if f.Model != "" {
				d.Model = f.Model
			}
			if f.ConsoleUser != "" {
				d.ConsoleUser = f.ConsoleUser
			}
		}
		// Product name and serial: macOS and Linux watchdogs (protocol section 4).
		// A line without them (older client) keeps what was last reported.
		if (d.OS == "macos" || d.OS == "linux") && d.Transport == model.TransportScript {
			if f.Product != "" {
				d.Product = f.Product
			}
			if f.Serial != "" {
				d.Serial = f.Serial
			}
		}
		// Services the device reports but the registry lacks are added
		// (e.g. Screen Sharing turned on after enrollment). Existing ones keep
		// their settings. Nothing is removed automatically.
		for _, rs := range f.Services {
			if d.Service(rs.Kind) == nil && d.ServiceByRemotePort(rs.RemotePort) == nil && !model.ExtraIdentity(rs.RemotePort) {
				d.Services = append(d.Services, model.Service{Kind: rs.Kind, RemotePort: rs.RemotePort})
			}
		}
		// A client reinstalled in place connected (ADR-0019): its window has
		// done its job and closes now rather than at the end of the hour.
		if d.ReinstallFetchedAt != nil {
			reinstallClosed = d.ReinstallUntil != nil && now.Before(*d.ReinstallUntil)
			d.ReinstallUntil, d.ReinstallFetchedAt = nil, nil
		}
		// A re-enrolled quarantined machine starts at risk (ADR-0015): the
		// serial arrives only with the first agent line.
		inherited = InheritPosture(st, d, now)
		return nil
	})
	if err != nil {
		logx.L().Warn("Could not update presence", logx.Event("device.presence"), logx.Err(err))
	}
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID})
	if err == nil && inherited != nil {
		AuditInherited(ctx, s.Audit, deviceID, inherited)
	}
	if err == nil && newAddr {
		// Once per device and address (it is in the history from now on); the
		// notifier mails it under the hourly cap.
		s.Audit.Record(ctx, "device.new_address", audit.Success, "device:"+deviceID,
			map[string]any{"client_ip": remoteIP, "previous_ip": prevIP, "known_addresses": known})
	}
	if err == nil && len(extraChanges) > 0 {
		s.auditExtraChanges(ctx, deviceID, extraChanges)
		s.auditPublicEnds(ctx, publicEnded, nil)
		if s.Tunnel != nil {
			s.Tunnel.SyncExtra(ctx, deviceID) // a changed or removed service loses its listener
		}
	}
	if err == nil && reinstallClosed {
		s.Audit.Record(ctx, "device.reinstall", audit.Success, "device:"+deviceID, map[string]any{"step": "closed", "reason": "connected"})
	}
	s.Audit.Record(ctx, "device.connect_tunnel", audit.Success, "device:"+deviceID, map[string]any{"client_ip": remoteIP, "client_version": f.ClientVersion,
		"agent": f.Protocol, "task_level": f.TaskLevel})
	if err == nil && s.Presence != nil {
		s.Presence.Connected(deviceID, prevSeen)
	}
	if err == nil && s.History != nil {
		s.History.Connected(deviceID, remoteIP, f.ClientVersion)
	}
	if s.OnConnected != nil {
		s.OnConnected(deviceID) // e.g. send waiting task runs
	}
}

// PromoteTyped implements tunnel.Hooks: an ssh-manual device whose install
// script bound its own key (the rekey) becomes a script device when its
// watchdog logs in.
func (s *Service) PromoteTyped(deviceID, keyFP string) error {
	var errNot = errors.New("it is not a typed device whose install script bound this connection's key")
	err := s.Store.Update(func(st *model.State) error {
		d, ok := st.Devices[deviceID]
		// keyFP: a connection opened with the retired typed key before the
		// rekey may still be open; only the bound key promotes.
		if !ok || d.Status != model.DeviceActive || d.Transport != model.TransportManual || d.InstallRekeyedAt == nil ||
			keyFP == "" || keyFP != d.KeyFingerprint {
			return errNot
		}
		d.Transport = model.TransportScript
		d.Touch(time.Now().UTC())
		return nil
	})
	ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID})
	if err != nil {
		s.Audit.Record(ctx, "device.install", audit.Denied, "device:"+deviceID, map[string]any{"step": "promote", "reason": err.Error()})
		return err
	}
	s.Audit.Record(ctx, "device.install", audit.Success, "device:"+deviceID, map[string]any{"step": "promote", "from": model.TransportManual, "to": model.TransportScript})
	return nil
}

// Disconnected implements tunnel.Hooks.
func (s *Service) Disconnected(deviceID, reason string) {
	_ = s.Store.Update(func(st *model.State) error {
		if d, ok := st.Devices[deviceID]; ok {
			d.LastSeenAt = time.Now().UTC()
		}
		return nil
	})
	if s.Presence != nil {
		s.Presence.Disconnected(deviceID)
	}
	if s.History != nil {
		s.History.Disconnected(deviceID, reason)
	}
}

// SessionOpened implements tunnel.Hooks.
func (s *Service) SessionOpened(deviceID, kind, clientAddr string) string {
	clicked := s.anyPending(deviceID, kind)
	userID, connID := s.claimPending(deviceID, kind)
	sess := &model.Session{Meta: model.Meta{ID: ids.New("ses"), CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(), Version: 1},
		DeviceID: deviceID, Service: kind, UserID: userID, GuacConnID: connID, StartedAt: time.Now().UTC(), ClientAddress: clientAddr, Shares: []model.Share{}}
	if err := s.Store.Update(func(st *model.State) error { st.Sessions[sess.ID] = sess; return nil }); err != nil {
		logx.L().Error("Could not record session", logx.Event("session.record_failed"), logx.Err(err))
		return ""
	}
	logx.L().Info("Session started", logx.Event("session.start"), slog.String("app.session.id", sess.ID),
		slog.String("app.device.id", deviceID), slog.String("app.service", kind), slog.String("user.id", userID))
	if !clicked {
		s.checkUnclaimed(sess)
	}
	return sess.ID
}

// SessionClosed implements tunnel.Hooks.
func (s *Service) SessionClosed(sessionID string, in, out int64) {
	_ = s.Store.Update(func(st *model.State) error {
		if ss, ok := st.Sessions[sessionID]; ok {
			ss.EndedAt, ss.BytesIn, ss.BytesOut = time.Now().UTC(), in, out
			ss.Touch(time.Now().UTC())
		}
		return nil
	})
	logx.L().Info("Session ended", logx.Event("session.end"), slog.String("app.session.id", sessionID),
		slog.Int64("app.bytes_in", in), slog.Int64("app.bytes_out", out))
}

// AddService implements tunnel.Hooks: a typed (ssh-manual / ssh-attended)
// device forwards a conventional port it had not declared (ADR-0005).
func (s *Service) AddService(deviceID, kind string, remotePort int) error {
	if model.DefaultRemotePort[kind] != remotePort {
		return errors.New("not a conventional service port")
	}
	added := false
	err := s.Store.Update(func(st *model.State) error {
		d, ok := st.Devices[deviceID]
		if !ok {
			return errors.New("device gone")
		}
		if d.Transport != model.TransportManual && d.Transport != model.TransportAttended {
			return errors.New("only typed devices declare services by forwarding")
		}
		if d.Service(kind) != nil || d.ServiceByRemotePort(remotePort) != nil {
			return nil
		}
		d.Services = append(d.Services, model.Service{Kind: kind, RemotePort: remotePort})
		d.Touch(time.Now().UTC())
		added = true
		return nil
	})
	if err == nil && added {
		ctx := logx.WithScope(context.Background(), logx.Scope{DeviceID: deviceID})
		s.Audit.Record(ctx, "device.service.upsert", audit.Success, "device:"+deviceID,
			map[string]any{"service": kind, "remote_port": remotePort, "source": "tunnel"})
	}
	return err
}

// ClientLog implements tunnel.Hooks.
func (s *Service) ClientLog(deviceID string, lines []string) {
	enabled := true
	s.Store.View(func(st *model.State) { enabled = st.Settings.ClientLogsEnabled })
	if !enabled {
		return
	}
	now := time.Now().UTC()
	s.logMu.Lock()
	if s.clientLogs == nil {
		s.clientLogs = map[string][]LogLine{}
	}
	buf := s.clientLogs[deviceID]
	for _, l := range lines {
		red := logx.Redact(l)
		buf = append(buf, LogLine{ReceivedAt: now, Line: red})
		logx.Ingest("client", deviceID, clientSeverity(red), red, nil)
	}
	if len(buf) > 200 {
		buf = buf[len(buf)-200:]
	}
	s.clientLogs[deviceID] = buf
	s.logMu.Unlock()
}

func clientSeverity(line string) string {
	for _, lvl := range []string{"ERROR", "WARN", "DEBUG"} {
		if strings.Contains(line, " "+lvl+" ") {
			return lvl
		}
	}
	return "INFO"
}

// ClientLogs returns the device's log tail.
func (s *Service) ClientLogs(deviceID string) []LogLine {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	return append([]LogLine{}, s.clientLogs[deviceID]...)
}

func (s *Service) addPending(deviceID, kind, userID, connID string, ttl time.Duration, override bool) {
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	now := time.Now()
	kept := s.pending[:0]
	for _, p := range s.pending {
		if p.until.After(now) {
			kept = append(kept, p)
		}
	}
	p := pendingConnect{deviceID: deviceID, kind: kind, userID: userID, connID: connID, until: now.Add(ttl + 30*time.Second), postureOverride: override}
	s.pending = append(kept, p)
	if s.minted == nil {
		s.minted = map[string]pendingConnect{}
	}
	for id, m := range s.minted {
		if !m.until.After(now) {
			delete(s.minted, id)
		}
	}
	s.minted[connID] = p
}

// claimPending attributes a new tunnel connection to the click that minted
// it. The tunnel cannot see which token guacd is serving, so attribution is
// only made when it is unambiguous: if clicks from DIFFERENT users are pending
// for the same device+service, the session is recorded unattributed (owner "")
// — nobody can share/join it and only an admin can end it — rather than
// credited to the wrong person. (A per-token listener would remove this limit.)
func (s *Service) claimPending(deviceID, kind string) (userID, connID string) {
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	now := time.Now()
	idx := -1
	users := map[string]bool{}
	for i, p := range s.pending {
		if p.deviceID == deviceID && p.kind == kind && p.until.After(now) {
			users[p.userID] = true
			if idx < 0 || (p.admitted && !s.pending[idx].admitted) {
				idx = i // the override AdmitSession just let in, else the oldest
			}
		}
	}
	if idx < 0 {
		return "", ""
	}
	p := s.pending[idx]
	s.pending = append(s.pending[:idx], s.pending[idx+1:]...)
	// On a device at risk only an admitted override gets through the tunnel,
	// so this connection is the admin's whoever else has a link pending.
	if len(users) > 1 && !p.admitted {
		logx.L().Warn("Session attribution ambiguous; recording unattributed", logx.Event("session.unattributed"),
			slog.String("app.device.id", deviceID), slog.String("app.service", kind))
		return "", ""
	}
	return p.userID, p.connID
}

// ---- views -------------------------------------------------------------------------

// View is the API representation of a device (explicit DTO, API-12).
type View struct {
	ID             string        `json:"id"`
	Name           string        `json:"name"`
	GroupID        string        `json:"group_id"`
	OS             string        `json:"os"`
	OSVersion      string        `json:"os_version"`
	Hostname       string        `json:"hostname"`
	Status         string        `json:"status"`
	Online         bool          `json:"online"`
	Transport      string        `json:"transport"`
	KeyFingerprint string        `json:"key_fingerprint"`
	Services       []ServiceView `json:"services"`
	// ExtraServices: what root on the device added (ADR-0020), in any state.
	ExtraServices []ExtraServiceView `json:"extra_services"`
	ClientVersion string             `json:"client_version"`
	// InstallScope: "system" (permanent, starts at boot), "user" (runs while
	// InstallUser is logged in) or "" (not reported by an older script).
	InstallScope string `json:"install_scope"`
	InstallUser  string `json:"install_user"`
	// Model, ConsoleUser: Mac facts as the device reported them ("" elsewhere).
	Model       string `json:"model,omitempty"`
	ConsoleUser string `json:"console_user,omitempty"`
	// Product: the machine's product name as a macOS or Linux device reported
	// it. Serial: its serial number; set by the single-device GET, for admins
	// only.
	Product string `json:"product,omitempty"`
	Serial  string `json:"serial,omitempty"`
	// GeoCountry: the blocked country (ADR-0014) this device last connected
	// from, when it got in anyway (an exemption, or monitor mode). Set by the
	// single-device GET only.
	GeoCountry string `json:"geo_country,omitempty"`
	// InstallCommand makes a typed macOS/Linux device permanent over SSH. Set
	// by the single-device GET only (it needs the server's SSH address).
	InstallCommand string     `json:"install_command,omitempty"`
	LastSeenAt     *time.Time `json:"last_seen_at"`
	LastIP         string     `json:"last_ip"`
	// SeenAddrs: where the device enrolled and connected from, newest first
	// (at most model.MaxSeenAddrs).
	SeenAddrs      []model.SeenAddr `json:"seen_addrs"`
	ConnectedSince *time.Time       `json:"connected_since"`
	// ConnectionCode: the 4 characters a typed (script-free) tunnel showed the
	// person at the device, while it is live (ADR-0005); "" otherwise.
	ConnectionCode string `json:"connection_code"`
	// Device tasks (ADR-0007).
	AgentProtocol int    `json:"agent_protocol"`
	TaskLevel     string `json:"task_level"`
	TaskCap       string `json:"task_cap"`
	TaskEffective string `json:"task_effective"`
	// PasskeyLogin: SSH sign-in with certificates (ADR-0012).
	PasskeyLogin PasskeyLoginView `json:"passkey_login"`
	Notes        string           `json:"notes"`
	Tags         []string         `json:"tags"`
	Debug        bool             `json:"debug"`
	CreatedAt    time.Time        `json:"created_at"`
	UpdatedAt    time.Time        `json:"updated_at"`
	ETag         string           `json:"etag"`
	// IdentityWarnings: signs this device is not the machine its name says
	// (wrong machine enrolled, or one machine enrolled twice). Advisory.
	IdentityWarnings []IdentityWarning `json:"identity_warnings"`
	// Health: the worst health level, issues at warning or worse, the worst
	// issue's title (ADR-0010; the full report is GET /devices/{id}/health).
	Health health.Brief `json:"health"`
	// Posture: at_risk | ok | unknown, since, checked_at (ADR-0015; the full
	// report is GET /devices/{id}/posture). Weaknesses are health issues.
	Posture posture.Brief `json:"posture"`
	// Online/offline alerts: the device's two switches (internal/presence).
	NotifyOnline  bool `json:"notify_online"`
	NotifyOffline bool `json:"notify_offline"`
	// ProvisioningCodeID / ProvisioningLabel: the provisioning code the device
	// enrolled with (ADR-0011); "" for every other enrollment.
	ProvisioningCodeID string `json:"provisioning_code_id,omitempty"`
	ProvisioningLabel  string `json:"provisioning_label,omitempty"`
}

// ServiceView never exposes the sealed credential.
type ServiceView struct {
	Kind          string            `json:"kind"`
	RemotePort    int               `json:"remote_port"`
	InternalPort  int               `json:"internal_port"`
	Forwarded     bool              `json:"forwarded"`
	Username      string            `json:"username"`
	HasCredential bool              `json:"has_credential"`
	Options       map[string]string `json:"options"`
	// Certificate: RDP only.
	Certificate *CertView `json:"certificate,omitempty"`
}

// CertView is an RDP service's certificate checking.
type CertView struct {
	Mode        string `json:"mode"`        // inherit | verify | ignore (this device's choice)
	Server      string `json:"server"`      // verify | ignore (the Settings default)
	Effective   string `json:"effective"`   // verify | ignore (what Connect uses)
	Fingerprint string `json:"fingerprint"` // pinned SHA-256, aa:bb:…; "" = none
}

func certView(svc *model.Service, server string) *CertView {
	mode := svc.CertMode
	if mode == "" {
		mode = model.RDPCertInherit
	}
	eff := model.Settings{RDPCertMode: server}.RDPCertsFor(svc)
	return &CertView{Mode: mode, Server: server, Effective: eff, Fingerprint: svc.CertFingerprint}
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// ToView maps a device to its DTO with live presence. Call it outside a Store
// lock: it reads the device's group peers for duplicate detection.
func (s *Service) ToView(d *model.Device) View {
	var peers []*model.Device
	var hin health.Input
	if s.Store != nil {
		s.Store.View(func(st *model.State) {
			peers = groupPeers(st, d.GroupID)
			hin = healthInput(st, d, nil)
		})
	}
	v := s.toView(d, peers, hin.Settings.RDPCerts())
	if hin.Device != nil {
		hin.Online = v.Online
		v.Health = health.BriefOf(health.Evaluate(hin))
	} else {
		v.Health = health.Brief{Status: health.OK}
	}
	v.Posture = posture.BriefOf(hin.Posture)
	return v
}

// healthInput gathers what health.Evaluate reads for d (Online is set by the
// caller from the view). since: the collection start, computed once per list.
func healthInput(st *model.State, d *model.Device, since **time.Time) health.Input {
	var cs *time.Time
	if since != nil {
		cs = *since
	} else {
		cs = health.CollectSince(st)
	}
	return health.Input{Device: d, Health: st.DeviceHealth[d.ID], Settings: st.Settings, Now: time.Now().UTC(), CollectSince: cs, Posture: st.DevicePosture[d.ID], Scan: st.DeviceScans[d.ID]}
}

// groupPeers: devices in the same group. Duplicates are only looked for there,
// because the group is the unit of visibility (no other group's names leak).
func groupPeers(st *model.State, groupID string) []*model.Device {
	var out []*model.Device
	for _, o := range st.Devices {
		if o.GroupID == groupID {
			out = append(out, o)
		}
	}
	return out
}

func (s *Service) toView(d *model.Device, peers []*model.Device, rdpCerts string) View {
	fwd := map[int]int{}
	online := false
	var since time.Time
	code := ""
	if s.Tunnel != nil {
		online = s.Tunnel.Online(d.ID)
		fwd = s.Tunnel.Forwarded(d.ID)
		since = s.Tunnel.ConnectedSince(d.ID)
		code = s.Tunnel.ConnectionCode(d.ID)
	}
	v := View{ID: d.ID, Name: d.Name, GroupID: d.GroupID, OS: d.OS, OSVersion: d.OSVersion, Hostname: d.Hostname,
		Status: d.Status, Online: online, Transport: d.Transport, KeyFingerprint: d.KeyFingerprint,
		ClientVersion: d.ClientVersion, InstallScope: d.InstallScope, InstallUser: d.InstallUser, Model: d.Model, ConsoleUser: d.ConsoleUser, Product: d.Product, LastSeenAt: timePtr(d.LastSeenAt), LastIP: d.LastIP, SeenAddrs: seenView(d), ConnectedSince: timePtr(since), ConnectionCode: code,
		Notes: d.Notes, Tags: append([]string{}, d.Tags...), Debug: d.Debug, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt, ETag: d.ETag(),
		AgentProtocol: d.AgentProtocol, TaskLevel: d.TaskLevel, TaskCap: d.TaskCap, TaskEffective: d.TaskEffective()}
	v.PasskeyLogin = passkeyLoginView(d)
	v.NotifyOnline, v.NotifyOffline = d.NotifyOnline, d.NotifyOffline
	v.ProvisioningCodeID, v.ProvisioningLabel = d.ProvisioningCodeID, d.ProvisioningLabel
	if v.TaskLevel == "" {
		v.TaskLevel = model.TaskLevelOff
	}
	if v.Tags == nil {
		v.Tags = []string{}
	}
	for _, sv := range d.Services {
		_, isFwd := fwd[sv.RemotePort]
		opts := map[string]string{}
		for k, val := range sv.Options {
			opts[k] = val
		}
		view := ServiceView{Kind: sv.Kind, RemotePort: sv.RemotePort, InternalPort: sv.InternalPort,
			Forwarded: isFwd, Username: sv.Username, HasCredential: sv.CredentialSealed != "", Options: opts}
		if sv.Kind == model.ServiceRDP {
			view.Certificate = certView(&sv, rdpCerts)
		}
		v.Services = append(v.Services, view)
	}
	if v.Services == nil {
		v.Services = []ServiceView{}
	}
	v.ExtraServices = s.extraViews(d, fwd)
	var presence func(string) bool // live tunnels: a one-time session still running counts as a duplicate
	if s.Tunnel != nil {
		presence = s.Tunnel.Online
	}
	v.IdentityWarnings = identityWarnings(d, peers, presence)
	return v
}

// Filter for List.
type Filter struct {
	Q, Status, GroupID, OS, OrderBy string
	// Health: ok | info | warning | critical, or "attention" (warning or worse).
	Health string
	// Posture: at_risk | weak (a posture weakness at warning or worse) | ok | unknown.
	Posture   string
	Online    *bool
	Pending   bool // never seen (no last_seen_at): filtered before paging, so pages and total agree
	PageSize  int
	PageToken string
}

// List returns the devices the actor may see, filtered, sorted and paged
// (BAD_PAGE_TOKEN for a token that is no longer in the filtered list).
func (s *Service) List(a *authz.Actor, f Filter) ([]View, string, int, error) {
	var all []View
	s.Store.View(func(st *model.State) {
		byGroup := map[string][]*model.Device{}
		for _, d := range st.Devices {
			byGroup[d.GroupID] = append(byGroup[d.GroupID], d)
		}
		since := health.CollectSince(st)
		for _, d := range st.Devices {
			if !authz.SeesGroup(a, d.GroupID) {
				continue
			}
			if f.Status != "" && d.Status != f.Status || f.GroupID != "" && d.GroupID != f.GroupID || f.OS != "" && d.OS != f.OS {
				continue
			}
			if !store.Contains(f.Q, d.Name, d.Hostname, d.LastIP, strings.Join(d.Tags, " ")) {
				continue
			}
			v := s.toView(d, byGroup[d.GroupID], st.Settings.RDPCerts())
			if f.Pending && v.LastSeenAt != nil {
				continue
			}
			hin := healthInput(st, d, &since)
			hin.Online = v.Online
			hrep := health.Evaluate(hin)
			v.Health = health.BriefOf(hrep)
			v.Posture = posture.BriefOf(hin.Posture)
			switch {
			case f.Health == "attention" && health.Rank(v.Health.Status) < health.Rank(health.Warning):
				continue
			case f.Health != "" && f.Health != "attention" && v.Health.Status != f.Health:
				continue
			case f.Posture != "" && postureFilter(v.Posture, hrep) != f.Posture:
				continue
			}
			all = append(all, v)
		}
	})
	if f.Online != nil {
		kept := all[:0]
		for _, v := range all {
			if v.Online == *f.Online {
				kept = append(kept, v)
			}
		}
		all = kept
	}
	sortViews(all, f.OrderBy)
	page, next, err := store.PageOf(all, func(v View) string { return v.ID }, f.PageSize, f.PageToken)
	if err != nil {
		return nil, "", 0, err
	}
	out := make([]View, len(page))
	copy(out, page)
	return out, next, len(all), nil
}

func sortViews(v []View, orderBy string) {
	field, dir, _ := strings.Cut(orderBy, " ")
	desc := dir == "desc"
	less := func(i, j int) bool { return strings.ToLower(v[i].Name) < strings.ToLower(v[j].Name) }
	switch field {
	case "last_seen_at":
		less = func(i, j int) bool { return deref(v[i].LastSeenAt).Before(deref(v[j].LastSeenAt)) }
	case "created_at":
		less = func(i, j int) bool { return v[i].CreatedAt.Before(v[j].CreatedAt) }
	case "health": // worst first with "health desc"; ties by name
		less = func(i, j int) bool {
			a, b := health.Rank(v[i].Health.Status), health.Rank(v[j].Health.Status)
			if a != b {
				return a < b
			}
			if v[i].Health.Issues != v[j].Health.Issues {
				return v[i].Health.Issues < v[j].Health.Issues
			}
			return strings.ToLower(v[i].Name) > strings.ToLower(v[j].Name)
		}
	}
	// Ties (same name, never seen) break by ID: a total order, so page tokens
	// (the last ID of a page) never repeat or skip a device between requests.
	total := func(i, j int) bool {
		if less(i, j) {
			return true
		}
		if less(j, i) {
			return false
		}
		return v[i].ID < v[j].ID
	}
	sort.SliceStable(v, func(i, j int) bool {
		if desc {
			return total(j, i)
		}
		return total(i, j)
	})
}

func deref(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

// Load returns the device if it exists and the actor may perform action on it.
// A device in another group is reported as NOT FOUND, not forbidden, so IDs
// cannot be probed (SEC-7).
func (s *Service) Load(a *authz.Actor, action, id string) (*model.Device, error) {
	d := s.Device(id)
	if err := Gate(a, action, d); err != nil {
		return nil, err
	}
	return d, nil
}

// ErrNotFound is the 404 for a device that does not exist or that the actor
// cannot see (another group's): the two are never told apart.
func ErrNotFound() error {
	return apierr.NotFound(apierr.CodeDeviceNotFound, "No device with that ID (or you cannot see it).")
}

// Gate is authz.Check for device d (nil: none): 404 when the actor cannot
// see it, 403 AUTH_FORBIDDEN when they can see it but may not do action.
// Every device mutation uses it, so a viewer looking at the device is told
// "not allowed", never "not found".
func Gate(a *authz.Actor, action string, d *model.Device) error {
	if d == nil {
		return ErrNotFound()
	}
	return authz.Check(a, authz.DeviceRead, action, authz.Resource{GroupID: d.GroupID}, ErrNotFound())
}

// ---- mutations ------------------------------------------------------------------

// Patch is the allow-listed set of editable fields (SEC-10).
type Patch struct {
	Name    *string   `json:"name"`
	GroupID *string   `json:"group_id"`
	Notes   *string   `json:"notes"`
	Tags    *[]string `json:"tags"`
	Debug   *bool     `json:"debug"`
}

// Update applies p if etag matches.
func (s *Service) Update(ctx context.Context, a *authz.Actor, id, etag string, p Patch) (View, error) {
	var out *model.Device
	err := s.Store.Update(func(st *model.State) error {
		d := st.Devices[id]
		if err := Gate(a, authz.DeviceUpdate, d); err != nil {
			return err
		}
		if etag != d.ETag() {
			return apierr.Precondition()
		}
		if p.Name != nil {
			d.Name = strings.TrimSpace(*p.Name)
		}
		if p.GroupID != nil && *p.GroupID != d.GroupID {
			if _, ok := st.Groups[*p.GroupID]; !ok && *p.GroupID != "" {
				return apierr.BadRequest(apierr.CodeGroupNotFound, "That group does not exist.")
			}
			// Moving a device into a group you are not in would hide it from you.
			if !authz.SeesGroup(a, *p.GroupID) {
				return apierr.Forbidden("You can only move devices into your own groups.")
			}
			d.GroupID = *p.GroupID
		}
		if p.Notes != nil {
			d.Notes = *p.Notes
		}
		if p.Tags != nil {
			d.Tags = *p.Tags
		}
		if p.Debug != nil {
			d.Debug = *p.Debug
		}
		d.Touch(time.Now().UTC())
		cp := *d
		out = &cp
		return nil
	})
	if err != nil {
		s.Audit.Record(ctx, "device.update", outcomeOf(err), "device:"+id, nil)
		return View{}, err
	}
	s.Audit.Record(ctx, "device.update", audit.Success, "device:"+id, patchFields(p))
	return s.ToView(out), nil
}

func patchFields(p Patch) map[string]any {
	var f []string
	if p.Name != nil {
		f = append(f, "name")
	}
	if p.GroupID != nil {
		f = append(f, "group_id")
	}
	if p.Notes != nil {
		f = append(f, "notes")
	}
	if p.Tags != nil {
		f = append(f, "tags")
	}
	if p.Debug != nil {
		f = append(f, "debug")
	}
	return map[string]any{"fields": strings.Join(f, ",")}
}

func outcomeOf(err error) string {
	var e *apierr.Error
	if errors.As(err, &e) && (e.Status == 403 || e.Status == 404) {
		return audit.Denied
	}
	return audit.Failure
}

// ServiceInput is the allow-listed service upsert body.
type ServiceInput struct {
	RemotePort int               `json:"remote_port"`
	Username   string            `json:"username"`
	Password   *string           `json:"password"`
	Options    map[string]string `json:"options"`
}

// CheckServiceInput makes UpsertService's checks that need no state.
func CheckServiceInput(kind string, in ServiceInput) error {
	if _, ok := model.DefaultRemotePort[kind]; !ok {
		return apierr.BadRequest(apierr.CodeValidation, "Service must be ssh, rdp or vnc.")
	}
	if v, ok := in.Options["security"]; ok && kind == model.ServiceRDP && !slices.Contains(RDPSecurityModes, v) {
		return apierr.Validation([]apierr.FieldError{{Pointer: "/options/security", Code: "INVALID", Detail: "One of " + strings.Join(RDPSecurityModes, ", ") + " (lowercase)."}})
	}
	for k := range in.Options {
		if !AllowedOptions[kind][k] {
			detail := "This option is not supported for " + kind + "."
			if k == "ignore-cert" {
				detail = "Certificate checking is set by an admin under the service's RDP certificate, not as an option."
			}
			return apierr.Validation([]apierr.FieldError{{Pointer: "/options/" + k, Code: "NOT_ALLOWED", Detail: detail}})
		}
	}
	if in.RemotePort != 0 && (in.RemotePort < 1 || in.RemotePort > 65535) {
		return apierr.Validation([]apierr.FieldError{{Pointer: "/remote_port", Code: "OUT_OF_RANGE", Detail: "Port must be 1–65535."}})
	}
	if model.ExtraIdentity(in.RemotePort) {
		return apierr.Validation([]apierr.FieldError{{Pointer: "/remote_port", Code: "OUT_OF_RANGE", Detail: "Ports 10000–10999 are kept for services added on the device."}})
	}
	return nil
}

// UpsertService creates or updates a service. The password is sealed with the
// device ID + kind as associated data.
func (s *Service) UpsertService(ctx context.Context, a *authz.Actor, id, kind string, in ServiceInput) (View, error) {
	if err := CheckServiceInput(kind, in); err != nil {
		return View{}, err
	}
	if in.RemotePort == 0 {
		in.RemotePort = model.DefaultRemotePort[kind]
	}
	var sealed *string
	if in.Password != nil {
		v := ""
		if *in.Password != "" {
			var err error
			if v, err = s.Secrets.Seal(*in.Password, id+"/"+kind); err != nil {
				return View{}, apierr.Internal(err)
			}
		}
		sealed = &v
	}
	var out *model.Device
	err := s.Store.Update(func(st *model.State) error {
		d := st.Devices[id]
		if err := Gate(a, authz.DeviceUpdate, d); err != nil {
			return err
		}
		for _, o := range d.Services {
			if o.Kind != kind && o.RemotePort == in.RemotePort {
				return apierr.Validation([]apierr.FieldError{{Pointer: "/remote_port", Code: "DUPLICATE", Detail: "Another service already uses this port."}})
			}
		}
		svc := d.Service(kind)
		if svc == nil {
			d.Services = append(d.Services, model.Service{Kind: kind})
			svc = &d.Services[len(d.Services)-1]
		}
		svc.RemotePort, svc.Username, svc.Options = in.RemotePort, strings.TrimSpace(in.Username), in.Options
		if sealed != nil {
			svc.CredentialSealed = *sealed
		}
		d.Touch(time.Now().UTC())
		cp := *d
		out = &cp
		return nil
	})
	attrs := map[string]any{"service": kind, "credential_changed": in.Password != nil}
	if err != nil {
		s.Audit.Record(ctx, "device.service.upsert", outcomeOf(err), "device:"+id, attrs)
		return View{}, err
	}
	s.Audit.Record(ctx, "device.service.upsert", audit.Success, "device:"+id, attrs)
	return s.ToView(out), nil
}

// certGate finds device id's RDP service for SetRDPCertificate: 404 when
// the actor cannot see the device, 403 when they may see but not change it
// (admins only), 409 when it has no RDP service.
func certGate(st *model.State, a *authz.Actor, id string) (*model.Device, *model.Service, error) {
	d, ok := st.Devices[id]
	if !ok || !authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: d.GroupID}) {
		return nil, nil, apierr.NotFound(apierr.CodeDeviceNotFound, "No device with that ID (or you cannot see it).")
	}
	if !authz.Can(a, authz.DeviceCertificates, authz.Resource{GroupID: d.GroupID}) {
		return nil, nil, apierr.Forbidden("Only admins can change how this device's RDP certificate is checked.")
	}
	svc := d.Service(model.ServiceRDP)
	if svc == nil {
		return nil, nil, apierr.Conflict(apierr.CodeServiceMissing, "This device has no RDP service. Add it under Services first.")
	}
	return d, svc, nil
}

// CheckRDPCertificate makes SetRDPCertificate's access checks without
// changing anything (the HTTP layer asks for step-up in between). A refusal
// is audited.
func (s *Service) CheckRDPCertificate(ctx context.Context, a *authz.Actor, id string) error {
	var err error
	s.Store.View(func(st *model.State) { _, _, err = certGate(st, a, id) })
	if err != nil {
		s.Audit.Record(ctx, "device.rdp_certificate", outcomeOf(err), "device:"+id, nil)
	}
	return err
}

// SetRDPCertificate sets how Guacamole checks device id's RDP certificate:
// mode inherit | verify | ignore and the pinned SHA-256 fingerprint (already
// normalized by validate.CertFingerprint; "" clears it). Admins only.
func (s *Service) SetRDPCertificate(ctx context.Context, a *authz.Actor, id, mode, fingerprint string) (View, error) {
	stored := mode
	if mode == model.RDPCertInherit {
		stored = ""
	}
	var out *model.Device
	var was model.Service
	err := s.Store.Update(func(st *model.State) error {
		d, svc, err := certGate(st, a, id)
		if err != nil {
			return err
		}
		was = *svc
		svc.CertMode, svc.CertFingerprint = stored, fingerprint
		d.Touch(time.Now().UTC())
		cp := *d
		cp.Services = append([]model.Service{}, d.Services...)
		cp.ExtraServices = append([]model.Service(nil), d.ExtraServices...)
		out = &cp
		return nil
	})
	if err != nil {
		s.Audit.Record(ctx, "device.rdp_certificate", outcomeOf(err), "device:"+id, nil)
		return View{}, err
	}
	s.Audit.Record(ctx, "device.rdp_certificate", audit.Success, "device:"+id, map[string]any{"mode": mode, "fingerprint": fingerprint,
		"fingerprint_changed": was.CertFingerprint != fingerprint, "mode_changed": was.CertMode != stored})
	return s.ToView(out), nil
}

// DeleteService removes a service from the registry.
func (s *Service) DeleteService(ctx context.Context, a *authz.Actor, id, kind string) (View, error) {
	var out *model.Device
	err := s.Store.Update(func(st *model.State) error {
		d := st.Devices[id]
		if err := Gate(a, authz.DeviceUpdate, d); err != nil {
			return err
		}
		// The certificate override and pin live on the service: removing it
		// (and adding it again) would reset them, so whoever may not change
		// them may not remove a service that has them either.
		if svc := d.Service(kind); svc != nil && (svc.CertMode != "" || svc.CertFingerprint != "") &&
			!authz.Can(a, authz.DeviceCertificates, authz.Resource{GroupID: d.GroupID}) {
			return apierr.Forbidden("An admin set certificate checking on this RDP service. Only an admin can remove it.")
		}
		kept := d.Services[:0]
		for _, sv := range d.Services {
			if sv.Kind != kind {
				kept = append(kept, sv)
			}
		}
		d.Services = kept
		d.Touch(time.Now().UTC())
		cp := *d
		out = &cp
		return nil
	})
	if err != nil {
		s.Audit.Record(ctx, "device.service.delete", outcomeOf(err), "device:"+id, map[string]any{"service": kind})
		return View{}, err
	}
	s.Audit.Record(ctx, "device.service.delete", audit.Success, "device:"+id, map[string]any{"service": kind})
	return s.ToView(out), nil
}

// SetStatus enables or disables a device; disabling revokes the live tunnel.
func (s *Service) SetStatus(ctx context.Context, a *authz.Actor, id, status string) (View, error) {
	var out *model.Device
	err := s.Store.Update(func(st *model.State) error {
		d := st.Devices[id]
		if err := Gate(a, authz.DeviceUpdate, d); err != nil {
			return err
		}
		d.Status = status
		d.Touch(time.Now().UTC())
		cp := *d
		out = &cp
		return nil
	})
	if err != nil {
		return View{}, err
	}
	if status == model.DeviceDisabled && s.Tunnel != nil {
		s.Tunnel.Kick(id, "revoked")
	}
	s.Audit.Record(ctx, "device."+map[string]string{model.DeviceActive: "enable", model.DeviceDisabled: "disable"}[status], audit.Success, "device:"+id, nil)
	return s.ToView(out), nil
}

// Delete removes the device, revokes its key and closes its tunnel.
func (s *Service) Delete(ctx context.Context, a *authz.Actor, id string) error {
	err := s.Store.Update(func(st *model.State) error {
		d := st.Devices[id]
		if err := Gate(a, authz.DeviceDelete, d); err != nil {
			return err
		}
		RemoveFromState(st, id)
		return nil
	})
	if err != nil {
		s.Audit.Record(ctx, "device.delete", outcomeOf(err), "device:"+id, nil)
		return err
	}
	s.AfterRemoved(id)
	s.Audit.Record(ctx, "device.delete", audit.Success, "device:"+id, nil)
	return nil
}

// AfterRemoved closes a removed device's tunnel and drops what is kept outside
// the state: its in-memory client log and its connection history. Call it
// after the transaction that ran RemoveFromState.
func (s *Service) AfterRemoved(id string) {
	if s.Tunnel != nil {
		s.Tunnel.Kick(id, "revoked")
	}
	s.logMu.Lock()
	delete(s.clientLogs, id)
	s.logMu.Unlock()
	if s.History != nil {
		s.History.Forget(id)
	}
}

// RemoveFromState deletes device id inside a store transaction, with what
// belongs only to it: users' saved logins, its firewall allowlist entries and
// knock credentials (with their openings), and its inventories. The caller
// checks authorization and records the audit event.
func RemoveFromState(st *model.State, id string) {
	delete(st.Devices, id)
	for k, c := range st.Credentials {
		if c.DeviceID == id {
			delete(st.Credentials, k)
		}
	}
	// The device's firewall allowlist entries go with it (ADR-0006); the
	// next firewall sync removes them from the host.
	for k, e := range st.FirewallEntries {
		if e.DeviceID == id {
			delete(st.FirewallEntries, k)
		}
	}
	delete(st.DeviceHealth, id)  // its inventories (ADR-0010)
	delete(st.DevicePosture, id) // its posture reports (ADR-0015)
	delete(st.DeviceScans, id)   // its security scan reports (ADR-0025)
	for k, kc := range st.KnockCreds {
		if kc.DeviceID == id {
			delete(st.KnockCreds, k)
			for ok, o := range st.KnockOpenings {
				if o.CredID == k {
					delete(st.KnockOpenings, ok)
				}
			}
		}
	}
}

// Create pre-registers a device with a public key (admin, advanced path).
func (s *Service) Create(ctx context.Context, name, groupID, pubKey, osName, notes, enrollmentID string) (*model.Device, error) {
	return s.create(name, groupID, pubKey, osName, notes, enrollmentID, false)
}

// create makes a keyed device. legacyKey also admits RSA of 2048+ bits
// (tunnel.DeviceKeyAllowed, for OS X 10.9–10.10): only typed enrollment, whose login already proved
// the key, can bring one — the scripts always make ed25519 keys.
func (s *Service) create(name, groupID, pubKey, osName, notes, enrollmentID string, legacyKey bool) (*model.Device, error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pubKey))
	if err != nil || !(key.Type() == ssh.KeyAlgoED25519 || legacyKey && tunnel.DeviceKeyAllowed(key)) {
		msg := "The public key must be an ssh-ed25519 key in authorized_keys format."
		if legacyKey {
			msg = "The public key must be an ssh-ed25519 key, or an RSA key of 2048 to 8192 bits, in authorized_keys format."
		}
		return nil, apierr.BadRequest(apierr.CodeEnrollKeyInvalid, msg)
	}
	now := time.Now().UTC()
	d := &model.Device{
		Meta: model.Meta{ID: ids.New("dev"), CreatedAt: now, UpdatedAt: now, Version: 1},
		Name: name, GroupID: groupID, OS: osName, Status: model.DeviceActive, Transport: model.TransportScript,
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), KeyFingerprint: ssh.FingerprintSHA256(key),
		Notes: notes, Tags: []string{}, EnrollmentID: enrollmentID,
	}
	if d.OS == "" {
		d.OS = "unknown"
	}
	return d, nil
}

// CreateTyped makes a script-free device (ADR-0005): ssh-manual with an
// ed25519 or RSA key, ssh-attended without one (no key: it never logs
// in again).
func (s *Service) CreateTyped(ctx context.Context, name, groupID, pubKey, osName, enrollmentID string) (*model.Device, error) {
	if pubKey != "" {
		d, err := s.create(name, groupID, pubKey, osName, "", enrollmentID, true)
		if err == nil {
			d.Transport = model.TransportManual
		}
		return d, err
	}
	now := time.Now().UTC()
	d := &model.Device{
		Meta: model.Meta{ID: ids.New("dev"), CreatedAt: now, UpdatedAt: now, Version: 1},
		Name: name, GroupID: groupID, OS: osName, Status: model.DeviceActive, Transport: model.TransportAttended,
		Tags: []string{}, EnrollmentID: enrollmentID,
	}
	if d.OS == "" {
		d.OS = "unknown"
	}
	return d, nil
}

// ---- connect, probe, reconnect ------------------------------------------------

// ConnectResult is what the UI opens.
type ConnectResult struct {
	URL            string    `json:"url"`
	ExpiresAt      time.Time `json:"expires_at"`
	ConnectionName string    `json:"connection_name"`
}

// macSharingPath is where a Mac keeps its Sharing settings: System
// Preferences before macOS 13 (e.g. OS X 10.9), System Settings after. An
// unknown version gets the current name.
func macSharingPath(osVersion string) string {
	major, _, _ := strings.Cut(osVersion, ".")
	if n, err := strconv.Atoi(major); err == nil && n < 13 {
		return "System Preferences → Sharing"
	}
	return "System Settings → General → Sharing"
}

// sftpHome is the home folder of login user on a device running deviceOS,
// where guacd puts files dropped on an SSH session: "" (guacd's default)
// when the OS does not say where homes live (Windows, or another machine
// than the device) or the name is not a plain account name.
func sftpHome(deviceOS, user string) string {
	if user == "" || user == "." || user == ".." || user[0] == '-' {
		return ""
	}
	for _, c := range user {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return ""
		}
	}
	switch {
	case deviceOS == "macos" && user == "root":
		return "/var/root"
	case deviceOS == "macos":
		return "/Users/" + user
	case deviceOS == "linux" && user == "root":
		return "/root"
	case deviceOS == "linux":
		return "/home/" + user
	}
	return ""
}

// missingLogin explains why a session cannot start without a saved login, or
// returns "". guacd would ask the browser for these ("required"), but
// Guacamole's page never shows that form, so the tab would wait forever.
func missingLogin(kind, deviceOS, osVersion string, p map[string]string) string {
	hasUserPass := p["username"] != "" && p["password"] != ""
	switch {
	case kind == model.ServiceVNC && deviceOS == "macos" && !hasUserPass:
		return "Screen Sharing on a Mac asks for a macOS username and password. Save them with \"Use my own login\", then connect. The account must be allowed under " +
			macSharingPath(osVersion) + " → Screen Sharing."
	case kind == model.ServiceRDP && !hasUserPass:
		switch p["security"] {
		case "", "any", "nla", "nla-ext":
			return "Remote Desktop with Network Level Authentication (the Windows default) needs a username and password before it starts. Save them with \"Use my own login\", then connect."
		}
	}
	return ""
}

// splitRDPDomain turns a Windows-style "DOMAIN\user" login (".\admin" for a local
// account, "AzureAD\user@domain" for Entra) into RDP's separate domain and username.
// FreeRDP sends the username verbatim, so unsplit it never matches an account and the
// automatic sign-in always fails. An explicit domain option is left alone.
func splitRDPDomain(p map[string]string) {
	if p["domain"] != "" {
		return
	}
	dom, user, ok := strings.Cut(p["username"], `\`)
	if !ok || dom == "" || user == "" {
		return
	}
	p["domain"], p["username"] = dom, user
}

// connectTo is a device service that can be connected to now.
type connectTo struct {
	device   *model.Device
	service  *model.Service
	settings model.Settings
	port     int // the tunnel's internal port
	// postureOverride: the device is at risk and an admin connects anyway.
	postureOverride bool
}

// connectTarget makes every check a connection needs before its login is
// chosen: the person's access, then the device, its service and its tunnel.
// key names the service: a kind for the primary SSH/RDP/VNC, an ID for an
// extra one (ADR-0020), which must be approved.
func (s *Service) connectTarget(ctx context.Context, a *authz.Actor, id, key string) (connectTo, error) {
	d, err := s.Load(a, authz.DeviceConnect, id)
	if err != nil {
		return connectTo{}, err
	}
	kind := key
	if ex := d.ExtraService(key); ex != nil {
		kind = ex.Kind
	}
	var st model.Settings
	var atRisk bool
	s.Store.View(func(x *model.State) { st, atRisk = x.Settings, posture.AtRisk(x, id) })
	if kind == model.ServiceVNC && !st.VNCEnabled {
		return connectTo{}, apierr.Forbidden("VNC is turned off in Settings.")
	}
	if d.Status != model.DeviceActive {
		return connectTo{}, apierr.Conflict(apierr.CodeDeviceDisabled, "This device is disabled. Enable it first.")
	}
	// Quarantined (ADR-0015): no new sessions, except an admin who asked to
	// connect anyway (and confirmed a passkey for it in the HTTP layer).
	override := false
	if atRisk {
		if !postureOverride(ctx) {
			return connectTo{}, apierr.Conflict(apierr.CodeDeviceAtRisk, atRiskDetail(d.Name))
		}
		if !authz.Can(a, authz.DevicePosture, authz.Resource{GroupID: d.GroupID}) {
			return connectTo{}, apierr.Forbidden("Only admins can connect to a device that is at risk.")
		}
		override = true
	}
	svc := d.ServiceByKey(key)
	if svc == nil {
		return connectTo{}, apierr.Conflict(apierr.CodeServiceMissing, "This device has no "+strings.ToUpper(kind)+" service. Add it under Services.")
	}
	if svc.ID != "" && svc.State != model.ServiceApproved {
		return connectTo{}, apierr.Conflict(apierr.CodeServiceNotApproved, "This service is not approved. Approve it on the device's page first.")
	}
	if model.WebKind(svc.Kind) && s.WebDomain == "" {
		return connectTo{}, apierr.Conflict(apierr.CodeWebPagesOff, "Web pages on devices are off on this server: it has no service domain (RH_SERVICE_DOMAIN).")
	}
	if s.Tunnel == nil || !s.Tunnel.Online(id) {
		return connectTo{}, apierr.Conflict(apierr.CodeDeviceOffline, "The device is offline. It reconnects on its own; check its client log if it stays offline.")
	}
	internal, ok := s.Tunnel.Forwarded(id)[svc.RemotePort]
	if !ok {
		return connectTo{}, apierr.Conflict(apierr.CodeServiceNotFwd, "The device is online but is not forwarding "+strings.ToUpper(kind)+". Re-run the enrollment command or check the service on the device.")
	}
	return connectTo{device: d, service: svc, settings: st, port: internal, postureOverride: override}, nil
}

// auditRefusedOpen records a refused connection: no access to the device, or
// to signing in with a passkey.
func (s *Service) auditRefusedOpen(ctx context.Context, id, kind string, err error) {
	attrs := map[string]any{"service": kind}
	if e := apierr.As(err); e.Status != 404 {
		attrs["reason"] = e.Code
	}
	s.Audit.Record(ctx, "session.open", outcomeOf(err), "device:"+id, attrs)
}

// Connect mints a short-lived Guacamole connection for one service.
//
// passkeyConfirmed: PlanConnect chose a certificate and the person has just
// confirmed with a passkey. Then, and only then, the connection signs in with
// a certificate (ADR-0012). Everything is checked again here, and nothing
// falls back to a password; without it no certificate is ever made.
func (s *Service) Connect(ctx context.Context, a *authz.Actor, id, key string, passkeyConfirmed bool) (ConnectResult, error) {
	t, err := s.connectTarget(ctx, a, id, key)
	if err == nil && passkeyConfirmed {
		err = passkeyAllowed(a, t.device, key)
	}
	if err != nil {
		if e := apierr.As(err); passkeyConfirmed || e.Code == apierr.CodeDeviceNotFound || e.Status == 403 || e.Code == apierr.CodeDeviceAtRisk {
			s.auditRefusedOpen(ctx, id, key, err)
		}
		return ConnectResult{}, err
	}
	d, svc, st := t.device, t.service, t.settings
	if model.WebKind(svc.Kind) {
		return ConnectResult{}, apierr.Conflict(apierr.CodeValidation, "This service is a web page. Use Open.")
	}
	// key names the service (logins, sessions, the connection); kind is its
	// protocol. They differ only for an extra service (ADR-0020), whose
	// target may be another machine: the device's OS says nothing about it.
	kind, targetOS, targetOSVersion := svc.Kind, d.OS, d.OSVersion
	if !svc.LocalTarget() {
		targetOS, targetOSVersion = "", ""
	}
	ttl := time.Duration(st.ConnectTokenTTLSeconds) * time.Second
	connID := ids.New("gcn")

	params := map[string]string{"hostname": s.TunnelHost, "port": fmt.Sprint(t.port)}
	opened := map[string]any{"service": key, "recording": st.RecordingEnabled}
	if svc.ID != "" {
		opened["kind"], opened["target_host"], opened["target_port"] = kind, svc.TargetHost, svc.TargetPort
	}
	if t.postureOverride {
		opened["posture_override"] = true // an admin connected to a device at risk
	}
	// Credentials: the user's OWN saved login first (their own OS session);
	// else the device's shared login if an admin set one. Without either,
	// SSH asks in the terminal; RDP with NLA and macOS Screen Sharing are
	// refused below, because Guacamole's page never shows the login form
	// guacd asks for ("required"), so the session would hang for good.
	credSource := "prompt"
	if passkeyConfirmed {
		p, attrs, err := s.certificateParams(a, d, connID, ttl)
		if err != nil {
			return ConnectResult{}, err
		}
		maps.Copy(params, p)
		maps.Copy(opened, attrs)
		credSource = "certificate"
	} else if c := s.userCredential(a.UserID, id, key); c != nil {
		aad := credentialAAD(a.UserID, id, key)
		pw := ""
		if c.Sealed != "" {
			var err error
			if pw, err = s.Secrets.Open(c.Sealed, aad); err != nil {
				return ConnectResult{}, apierr.Internal(err)
			}
		}
		params["username"], credSource = c.Username, "personal"
		if c.SealedKey != "" {
			pk, err := s.Secrets.Open(c.SealedKey, aad+"/key")
			if err != nil {
				return ConnectResult{}, apierr.Internal(err)
			}
			params["private-key"] = pk
			if pw != "" {
				params["passphrase"] = pw
			}
		} else {
			params["password"] = pw
		}
	} else {
		if svc.Username != "" {
			params["username"] = svc.Username
		}
		if svc.CredentialSealed != "" {
			pw, err := s.Secrets.Open(svc.CredentialSealed, id+"/"+key)
			if err != nil {
				return ConnectResult{}, apierr.Internal(err)
			}
			params["password"], credSource = pw, "shared"
		}
	}
	for k, v := range svc.Options {
		if AllowedOptions[kind][k] {
			params[k] = v
		}
	}
	// A certificate session keeps the service's enable-sftp (ADR-0021 5d):
	// for SSH, guacd opens SFTP as a second login right after the first, with
	// the same user, so the same certificate (still valid then), and the
	// device's cert-authority line (restrict,pty) allows the sftp subsystem.
	// Certificate sign-in is SSH only, so RDP and VNC never get here.
	// Whatever the login, SFTP is dropped from a read-only session (guacd
	// gives the owner upload and download whatever read-only says) and from
	// an at-risk "connect anyway" (the override admits one connection, so
	// guacd's SFTP login would be refused and the whole session fail).
	if params["enable-sftp"] != "" && (params["read-only"] == "true" || t.postureOverride) {
		delete(params, "enable-sftp")
		opened["sftp_dropped"] = "posture_override"
		if params["read-only"] == "true" {
			opened["sftp_dropped"] = "read_only"
		}
	}
	if kind == model.ServiceSSH && params["enable-sftp"] == "true" {
		// guacd uploads a file dropped on the session to sftp-directory, "/"
		// when unset, which a normal login cannot write.
		if dir := sftpHome(targetOS, params["username"]); dir != "" {
			params["sftp-directory"] = dir
		}
	}
	if v, ok := params["security"]; ok {
		params["security"] = strings.ToLower(strings.TrimSpace(v)) // guacd's values are lowercase; older stored spellings too
	}
	if msg := missingLogin(kind, targetOS, targetOSVersion, params); msg != "" {
		s.Audit.Record(ctx, "session.open", audit.Denied, "device:"+id, map[string]any{"service": key, "reason": apierr.CodeCredsRequired})
		return ConnectResult{}, apierr.Conflict(apierr.CodeCredsRequired, msg)
	}
	if kind == model.ServiceRDP {
		splitRDPDomain(params)
		if err := rdpCertParams(params, st.RDPCertsFor(svc), svc.CertFingerprint); err != nil {
			s.Audit.Record(ctx, "session.open", audit.Denied, "device:"+id, map[string]any{"service": key, "reason": apierr.CodeRDPCertUnverifiable})
			return ConnectResult{}, err
		}
		if _, ok := params["resize-method"]; !ok {
			params["resize-method"] = "display-update"
		}
	}
	if st.RecordingEnabled {
		params["recording-path"] = s.GuacRecordingPath
		params["create-recording-path"] = "true"
		params["recording-name"] = sanitizeFile(d.Name) + "-" + kind + "-${GUAC_DATE}-${GUAC_TIME}"
		if kind == model.ServiceSSH {
			params["typescript-path"] = s.GuacRecordingPath
			params["create-typescript-path"] = "true"
			params["typescript-name"] = sanitizeFile(d.Name) + "-ssh-${GUAC_DATE}-${GUAC_TIME}"
		}
	}
	name := ConnectionName(d.Name, kind)
	if svc.ID != "" { // an extra service: name it, so it is not taken for the device's own
		name = ConnectionName(d.Name+" / "+svc.Name, kind)
	}
	sealed, err := guac.Seal(s.Secrets.GuacJSONKey.Bytes(), guac.AuthData{
		Username:    a.Email,
		Expires:     guac.Expiry(time.Now(), ttl),
		Connections: map[string]guac.Connection{name: {Protocol: kind, Parameters: params, ID: connID}},
	})
	if err != nil {
		return ConnectResult{}, apierr.Internal(err)
	}
	s.addPending(id, key, a.UserID, connID, ttl, t.postureOverride)
	if params["enable-sftp"] == "true" {
		// guacd's SFTP login is a second connection on the same forward:
		// give it its own pending entry, so it cannot use up someone else's
		// click (which would leave that person's session without an owner).
		// Never with an override, which drops SFTP above.
		s.addPending(id, key, a.UserID, connID, ttl, false)
	}
	opened["credentials"] = credSource
	s.Audit.Record(ctx, "session.open", audit.Success, "device:"+id, opened)
	return ConnectResult{URL: guac.ConnectURL(s.GuacPublicPath, name, sealed), ExpiresAt: time.Now().Add(ttl).UTC(), ConnectionName: name}, nil
}

// rdpCertParams sets guacd's certificate parameters (Guacamole 1.6.0, FreeRDP 2):
//   - ignore: ignore-cert=true, any certificate is accepted (the default; a
//     Windows RDP certificate is self-signed);
//   - verify: ignore-cert=false, and the pinned fingerprint, if any, as
//     cert-fingerprints="sha256:aa:bb:…". FreeRDP accepts a certificate that
//     matches it first (tls.c is_accepted_fingerprint), else one that is
//     CA-valid for the address guacd dials (the tunnel address, so in
//     practice only a pin works), else guacd refuses the connection.
//
// Exactly one well-formed entry is sent: FreeRDP 2.11 loops forever on an
// entry whose hash name it does not know. cert-tofu is never set (it would
// trust whatever answers first). Values from the options never reach here:
// the allow-list has no certificate keys, and they are overwritten anyway.
func rdpCertParams(params map[string]string, mode, fingerprint string) error {
	delete(params, "cert-tofu")
	delete(params, "cert-fingerprints")
	if mode != model.RDPCertVerify {
		params["ignore-cert"] = "true"
		return nil
	}
	// Only TLS-based security has a certificate to check. "any" (and unset)
	// lets the server pick standard RDP security, which has none, so verify
	// would silently verify nothing: pin NLA instead (Connect already refused
	// "any"/unset without a username and password, which NLA needs). "rdp"
	// itself, or anything unknown, is refused rather than connected unverified.
	switch sec := strings.ToLower(strings.TrimSpace(params["security"])); sec {
	case "", "any":
		params["security"] = "nla"
	case "nla", "nla-ext", "tls", "vmconnect":
		params["security"] = sec
	default:
		return apierr.Conflict(apierr.CodeRDPCertUnverifiable,
			"Certificate checking is on for this device, but its RDP security mode is \""+sec+"\", which has no certificate to check. Choose another security mode, or ask an admin to set this device's RDP certificate to ignore.")
	}
	params["ignore-cert"] = "false"
	if fp, ok := validate.CertFingerprint(fingerprint); ok {
		params["cert-fingerprints"] = "sha256:" + fp
	}
	return nil
}

// ConnectionName is the Guacamole connection key, which doubles as its
// identifier in the client URL. Guacamole decodes that identifier as
// Latin-1, so it must be printable ASCII (a "·" or an accented device name
// would not resolve). Non-ASCII runes become "_".
func ConnectionName(device, kind string) string {
	var b strings.Builder
	for _, r := range device {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return b.String() + " - " + strings.ToUpper(kind)
}

func sanitizeFile(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return b.String()
}

// Probe checks each service through the tunnel.
func (s *Service) Probe(ctx context.Context, a *authz.Actor, id string) ([]tunnel.ProbeResult, error) {
	d, err := s.Load(a, authz.DeviceUpdate, id)
	if err != nil {
		return nil, err
	}
	out := make([]tunnel.ProbeResult, 0, len(d.Services))
	for _, sv := range d.Services {
		out = append(out, s.Tunnel.Probe(ctx, id, sv.Kind, sv.RemotePort))
	}
	s.Audit.Record(ctx, "device.probe", audit.Success, "device:"+id, nil)
	return out, nil
}

// Reconnect asks the device to re-establish its tunnel.
func (s *Service) Reconnect(ctx context.Context, a *authz.Actor, id string) error {
	if _, err := s.Load(a, authz.DeviceUpdate, id); err != nil {
		return err
	}
	if !s.Tunnel.Kick(id, "reconnect") {
		return apierr.Conflict(apierr.CodeDeviceOffline, "The device is offline.")
	}
	s.Audit.Record(ctx, "device.reconnect", audit.Success, "device:"+id, nil)
	return nil
}
