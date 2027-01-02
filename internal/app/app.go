// Package app assembles RemoteHound: it loads config and secrets, opens the
// store and audit log, builds the domain services, the tunnel server, the
// HTTP server and the background jobs, and runs them until shutdown.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/docs"
	"github.com/jchirayath/remotehound/internal/api"
	"github.com/jchirayath/remotehound/internal/auth"
	"github.com/jchirayath/remotehound/internal/connections"
	"github.com/jchirayath/remotehound/internal/control"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/config"
	"github.com/jchirayath/remotehound/internal/core/httpx"
	"github.com/jchirayath/remotehound/internal/core/jobs"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/core/secrets"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/device"
	"github.com/jchirayath/remotehound/internal/enroll"
	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/geo"
	"github.com/jchirayath/remotehound/internal/geoblock"
	"github.com/jchirayath/remotehound/internal/guac"
	"github.com/jchirayath/remotehound/internal/health"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/notify"
	"github.com/jchirayath/remotehound/internal/posture"
	"github.com/jchirayath/remotehound/internal/presence"
	"github.com/jchirayath/remotehound/internal/rollout"
	"github.com/jchirayath/remotehound/internal/secscan"
	"github.com/jchirayath/remotehound/internal/services"
	"github.com/jchirayath/remotehound/internal/stepup"
	"github.com/jchirayath/remotehound/internal/svcproxy"
	"github.com/jchirayath/remotehound/internal/tasks"
	"github.com/jchirayath/remotehound/internal/tunnel"
	"github.com/jchirayath/remotehound/internal/web"
	uiweb "github.com/jchirayath/remotehound/web"
)

// Build metadata, set with -ldflags at release time.
var (
	Version = "0.1.0-dev"
	Commit  = "unknown"
)

// App is the assembled process.
type App struct {
	Cfg      *config.Config
	Store    *store.FileStore
	Audit    *audit.Log
	Secrets  *secrets.Set
	Tunnel   *tunnel.Server
	Devices  *device.Service
	Enroll   *enroll.Service
	Guac     *guac.Checker
	Jobs     *jobs.Registry
	Firewall *firewall.Service
	Notifier *notify.Notifier
	Tasks    *tasks.Service
	Rollouts *rollout.Service
	Health   *health.Service
	Posture  *posture.Service
	Scans    *secscan.Service
	Presence *presence.Watcher
	History  *connections.Recorder
	Geo      *geo.Service
	API      *api.Server
	Handler  http.Handler

	auditBroken auditBroken // ADR-0018: each broken audit chain reported once
}

// New builds the app from cfg without starting listeners.
func New(cfg *config.Config) (*App, error) {
	version := Version
	if cfg.Version != "" {
		version = cfg.Version
	}
	logx.Init(os.Stdout, logx.Resource{ServiceName: "remotehound", ServiceVersion: version, Environment: cfg.Env}, cfg.LogLevel)

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("data dir: %w", err)
	}
	sec, err := secrets.Load(cfg)
	if err != nil {
		return nil, err
	}
	sshHost := cfg.PublicURL.Hostname()
	sessions := &auth.Sessions{Key: sec.SessionKey.Bytes(), Secure: cfg.PublicURL.Scheme == "https"}
	st, err := store.Open(cfg.DataDir, func(s *model.State) {
		s.Settings = model.DefaultSettings(cfg.PublicURL.String(), sshHost, cfg.SSHPublicPort)
		s.Settings.LogLevel = cfg.LogLevel
	}, store.WithHistoryMAC(historyMAC(sessions)))
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if from := st.RecoveredFrom(); from != "" {
		logx.L().Error("State recovered from backup", logx.Event("store.recovered"), slog.String("app.file", from))
	}
	// ADR-0018: check state.json against the checksum the last write left
	// before anything writes it, then keep the checksum on every write.
	verified := st.VerifyMAC(stateMAC(sessions))
	if err := st.SetMAC(stateMAC(sessions)); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	// Settings added since this state file was created get their defaults.
	fill := false
	st.View(func(s *model.State) { cp := s.Settings; fill = cp.FillDefaults() })
	if fill {
		if err := st.Update(func(s *model.State) error { s.Settings.FillDefaults(); return nil }); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
	}
	var runtimeLevel string
	st.View(func(s *model.State) { runtimeLevel = s.Settings.LogLevel })
	if runtimeLevel != "" {
		logx.SetLevel(runtimeLevel)
	}
	aud, err := audit.Open(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	// Audit values redacted after a while become a hash under the session
	// key (purpose-bound), so the same value stays linkable across restarts.
	aud.SetRedactKey(func(b []byte) []byte { return sessions.MAC("audit-redact", b) })

	// The firewall service exists (unconfigured) before the tunnel, which
	// reports refused logins to its automatic bans.
	fw := &firewall.Service{Store: st, Secrets: sec, Audit: aud, NeverBan: cfg.TrustedProxies}
	// Country rules (ADR-0014). The gate is complete before Serve starts; the
	// tunnel and the knock service ask it through these closures.
	alwaysAllow, err := firewall.ParseCIDRList(cfg.AlwaysAllow)
	if err != nil {
		return nil, fmt.Errorf("RH_FIREWALL_ALWAYS_ALLOW: %w", err)
	}
	gate := &geoblock.Gate{Store: st, AlwaysAllow: alwaysAllow, Disabled: cfg.GeoDisable}
	if cfg.GeoDisable {
		logx.L().Warn("Country rules are off on this host (RH_GEO_DISABLE), whatever Settings say", logx.Event("geo.disabled"))
	}
	fw.KnockGeo = func(addr string) (string, bool) {
		d := gate.Check(geoblock.SurfaceKnock, addr)
		country := ""
		if d.Mode == model.GeoEnforce && d.Exempt == "knock bypass" { // let in only because of bypass: say so
			country = d.Country
		}
		return country, d.Block
	}
	devs := &device.Service{StartedAt: time.Now().UTC(), Store: st, Audit: aud, Secrets: sec, PortMin: cfg.TunnelPortMin, PortMax: cfg.TunnelPortMax,
		TunnelHost: cfg.TunnelAdvertiseHost, GuacPublicPath: cfg.GuacPublicPath, GuacRecordingPath: cfg.GuacRecordingPath,
		GuacdAddrs: guacdAddrs(cfg.GuacdAddr)}
	tun, err := tunnel.New(tunnel.Config{ListenAddr: cfg.SSHAddr, BindHost: cfg.TunnelBind,
		HostKeyPath: filepath.Join(cfg.DataDir, "ssh_host_ed25519_key"), Hooks: devs,
		OnAuthFailure: func(ip, retryKey string) { fw.SignalTunnelFailure(ip, retryKey) },
		Admit:         func(ip string) bool { return !gate.Check(geoblock.SurfaceTunnel, ip).Block }})
	if err != nil {
		return nil, fmt.Errorf("tunnel: %w", err)
	}
	devs.Tunnel = tun
	tun.SetLoginCA(devs) // SSH sign-in with certificates (ADR-0012)
	tun.SetJump(devs)    // terminal access (ADR-0020 §4); off until Settings turn it on
	// Online/offline alerts: presence changes become notices (Run starts it).
	pres := &presence.Watcher{Store: st, Audit: aud, Online: tun.Online}
	devs.Presence = pres
	// Connection history (ADR-0016): the same events, kept (Run starts it).
	blobs := store.NewBlobs(cfg.DataDir)
	hist := &connections.Recorder{Store: st, Blobs: blobs, Online: tun.Online, GoneAt: tun.GoneAt, Live: func() []connections.Live {
		infos := tun.Infos()
		out := make([]connections.Live, len(infos))
		for i, in := range infos {
			out[i] = connections.Live{DeviceID: in.DeviceID, RemoteAddress: in.RemoteAddress, ClientVersion: in.ClientVersion, Since: in.ConnectedSince}
		}
		return out
	}}
	devs.History = hist
	enr := &enroll.Service{Store: st, Audit: aud, Secrets: sec, Devices: devs, Tunnel: tun, AllowHTTP: cfg.Development(), StartedAt: time.Now().UTC()}
	enr.OnWrongCode = func(ip string) { fw.Signal(firewall.SignalWrongCode, ip) }
	tun.SetEnroller(enr) // script-free enrollment over SSH (ADR-0005)

	internalHTTP := httpx.New(httpx.Options{Timeout: 8 * time.Second, AllowPrivate: []string{cfg.GuacURL.Hostname()}})
	checker := &guac.Checker{GuacURL: cfg.GuacURL, GuacdAddr: cfg.GuacdAddr, Key: sec.GuacJSONKey.Bytes(), HTTP: internalHTTP,
		TunnelAdvertiseHost: cfg.TunnelAdvertiseHost, RecordingsDir: cfg.RecordingsDir,
		RecordingEnabled: func() bool {
			on := false
			st.View(func(s *model.State) { on = s.Settings.RecordingEnabled })
			return on
		}}

	authn := &auth.Authenticator{Mode: cfg.AuthMode, Store: st, Audit: aud, Sessions: sessions, BootstrapAdmin: cfg.BootstrapAdmin,
		TrustedProxies: cfg.TrustedProxies, ProxyEmail: cfg.ProxyEmailHeader, ProxyName: cfg.ProxyNameHeader,
		ProxyGroups: cfg.ProxyGroupsHeader, ProxySubject: cfg.ProxySubjectHeader, ProxySecret: sec.ProxySecret.Bytes()}
	switch cfg.AuthMode {
	case "oauth":
		var ps []auth.Provider
		for _, pc := range cfg.Providers {
			cs, key := sec.Provider(pc.ID)
			p, err := auth.Build(pc, auth.Credentials{ClientSecret: cs, AppleKeyPEM: key}, cfg.PublicURL.String())
			if err != nil {
				return nil, fmt.Errorf("auth provider %s: %w", pc.ID, err)
			}
			ps = append(ps, p)
		}
		if authn.Providers, err = auth.NewRegistry(ps...); err != nil {
			return nil, err
		}
		logx.L().Info("Sign-in providers enabled", logx.Event("auth.providers"), slog.String("app.providers", strings.Join(authn.Providers.IDs(), ",")))
	case "dev":
		authn.BootstrapAdmin = "dev@localhost"
	}

	reg := jobs.New()
	// Device tasks (ADR-0007): the broker behind task-fetch / task-result,
	// and the scheduler that sends `task` lines.
	tks := &tasks.Service{Store: st, Audit: aud, Secrets: sec, Blobs: blobs, Tunnel: tun,
		UpdateScript: enr.UpdateScript, Kick: func() { _ = reg.RunNow(tasks.SchedulerJob) }}
	tun.SetTasks(tks)
	// Automatic client updates (ADR-0023): waves of client.update through tks.
	rol := &rollout.Service{Store: st, Audit: aud, Tunnel: tun, Tasks: tks}
	devs.OnConnected = func(id string) {
		tks.Wake()
		geoDeviceLocation(st, gate, id)
	}
	// Device health (ADR-0010): system.inventory results are parsed and stored.
	hl := &health.Service{Store: st, Audit: aud, Tunnel: tun, Tasks: tks}
	tks.OnInventory = hl.Ingest
	// Device posture (ADR-0015): security.posture results are parsed, the
	// policy applied, and findings quarantine the device.
	pst := &posture.Service{Store: st, Audit: aud, Tasks: tks}
	tks.OnPosture = pst.Ingest
	// Security scans (ADR-0025): reports are parsed and stored; confirmed
	// malware goes to the posture policy, nothing else quarantines.
	scn := &secscan.Service{Store: st, Audit: aud, OnMalware: pst.IngestScan}
	tks.OnScan = scn.Ingest
	pst.OnClear = func(st *model.State, id string, now time.Time) {
		if sc := st.DeviceScans[id]; sc != nil {
			secscan.MalwareCleared(sc, now)
		}
	}
	if cfg.FirewallURL != "" {
		// Same shared-token loader as rh-control's (value or file, checked).
		tok, err := secrets.ControlToken(cfg.FirewallToken, cfg.FirewallTokenFile)
		if err != nil {
			return nil, fmt.Errorf("RH_FIREWALL_TOKEN: %w", err)
		}
		u, _ := url.Parse(cfg.FirewallURL) // validated by config.Load
		fw.Client = firewall.NewClient(u, tok.Bytes())
		logx.L().Info("Host firewall enabled", logx.Event("firewall.enabled"), slog.String("server.address", u.Host))
	}
	enr.Firewall = fw                   // the device's own knock credential at enrollment (ADR-0006 auto-knock)
	enr.OnEnrolled = fw.AllowEnrollment // optional: allowlist the enrollment address (Settings)
	nt, err := newNotifier(cfg, st, fw, sec)
	if err != nil {
		return nil, err
	}
	nt.LivePublicLinks = devs.LivePublicLinks // ADR-0020 §5: named in every security digest while any are live
	// IP location (internal/geo): off until an admin turns it on in Settings.
	// Country rules need the data too: it downloads while either is on.
	gs := &geo.Service{Blobs: blobs, Audit: aud, HTTP: geo.NewHTTP(), Wanted: func() (on, city bool) {
		st.View(func(x *model.State) {
			on, city = x.Settings.GeoEnabled || (x.Settings.GeoMode != model.GeoOff && x.Settings.GeoMode != ""), x.Settings.GeoCity
		})
		return on, city
	}}
	gs.Load()
	gate.Geo = gs
	fw.Geo, fw.GeoDisabled = gs, cfg.GeoDisable // the helper's country sets (ADR-0014)
	gate.Refresh()
	nt.Locate = func(addr string) string { // locations in emails only when IP location is on
		on := false
		st.View(func(x *model.State) { on = x.Settings.GeoEnabled })
		if !on {
			return ""
		}
		return gs.Describe(addr)
	}
	aud.Subscribe(nt.OnAudit)
	// After the notifier subscribed, so these reach email (ADR-0018).
	if err := startIntegrity(st, aud, verified, configMAC(sessions), version+" ("+Commit+")",
		map[string][]byte{"guacamole key (resolved)": sec.GuacJSONKey.Bytes(), "proxy secret (resolved)": sec.ProxySecret.Bytes()}); err != nil {
		return nil, fmt.Errorf("integrity: %w", err)
	}
	a := &App{Geo: gs, Cfg: cfg, Store: st, Audit: aud, Secrets: sec, Tunnel: tun, Devices: devs, Enroll: enr, Guac: checker, Jobs: reg, Firewall: fw, Notifier: nt, Tasks: tks, Rollouts: rol, Health: hl, Posture: pst, Scans: scn, Presence: pres, History: hist}
	a.registerJobs()

	srv := &api.Server{ClientFiles: blobs, Geo: gs, GeoGate: gate, Store: st, Audit: aud, Auth: authn, Devices: devs, Enroll: enr, Tunnel: tun, Guac: checker, Jobs: reg,
		TrustedProxies: cfg.TrustedProxies, UserRatePerMinute: cfg.UserRatePerMinute, RecordingsDir: cfg.RecordingsDir, Version: version, Commit: Commit,
		StartedAt: time.Now(), SSHListen: cfg.SSHAddr, Static: web.SPA(uiweb.UI()), Docs: web.Docs(docs.User),
		GuacProxy: web.GuacProxy(cfg.GuacURL, cfg.ProxyEmailHeader, cfg.ProxyNameHeader, cfg.ProxyGroupsHeader, cfg.ProxySubjectHeader), GuacPath: cfg.GuacPublicPath,
		GuacSessions: &guac.Sessions{GuacURL: cfg.GuacURL, HTTP: internalHTTP, Key: sec.GuacJSONKey.Bytes()}, AllowHTTPPublicURL: cfg.Development()}
	var ctl *control.Client
	if cfg.ControlURL != "" {
		u, _ := url.Parse(cfg.ControlURL) // validated by config.Load
		ctl = control.NewClient(u, sec.ControlToken.Bytes())
		logx.L().Info("Container control enabled", logx.Event("control.enabled"), slog.String("server.address", u.Host))
	}
	setting := func(f func(model.Settings) any) func() any {
		return func() any {
			var v any
			st.View(func(s *model.State) { v = f(s.Settings) })
			return v
		}
	}
	publicURL, sshPort := setting(func(s model.Settings) any { return s.PublicURL }), setting(func(s model.Settings) any { return s.SSHPublicPort })
	srv.Control = ctl
	srv.Firewall = fw
	srv.Notifier = nt
	srv.StepUp = &stepup.Service{Store: st, Audit: aud}
	if err := srv.StepUp.StartRecovery(context.Background(), cfg.StepUpRecovery); err != nil {
		return nil, fmt.Errorf("RH_STEPUP_RECOVERY: %w", err)
	}
	srv.Tasks = tks
	srv.Rollouts = rol
	srv.Health = hl
	srv.Posture = pst
	srv.Scans = scn
	srv.History = hist
	srv.ProxyLogoutURL, srv.IdPLogoutURL, srv.ProjectURL = cfg.ProxyLogoutURL, cfg.IdPLogoutURL, cfg.ProjectURL
	srv.Services = &services.Sources{
		Version: version, StartedAt: srv.StartedAt, HTTPAddr: cfg.HTTPAddr, SSHListen: cfg.SSHAddr,
		PublicURL:     func() string { return publicURL().(string) },
		SSHPublicPort: func() int { return sshPort().(int) },
		TunnelOnline:  tun.OnlineCount, TunnelUp: func() bool { return tun.Addr() != nil },
		TunnelPortMin: cfg.TunnelPortMin, TunnelPortMax: cfg.TunnelPortMax, TunnelBind: cfg.TunnelBind,
		StoreWritable: st.Writable, StorePath: st.Path(), StoreRecovered: st.RecoveredFrom,
		Guac: checker.Last, GuacURL: cfg.GuacURL, GuacPublicPath: cfg.GuacPublicPath, GuacdAddr: cfg.GuacdAddr,
		GuacKey: sec.GuacJSONKey.Bytes(), TunnelHost: cfg.TunnelAdvertiseHost, RecordingOn: checker.RecordingEnabled,
		RecordingPath: cfg.GuacRecordingPath, Logs: logx.GetRing().Query, Control: ctl,
	}
	if cfg.ServiceDomain != "" {
		srv.WebProxy = &svcproxy.Proxy{Domain: cfg.ServiceDomain, ConsoleURL: func() string { return publicURL().(string) }, Insecure: cfg.Development() && cfg.PublicURL.Scheme == "http",
			StripHeaders: webStripHeaders(cfg), MarkerMAC: func(b []byte) []byte { return sessions.MAC("svc-marker", b) }}
		srv.WebProxy.Hooks = api.WebHooks{S: srv}
		devs.WebDomain = cfg.ServiceDomain
		devs.EndWeb = srv.WebProxy.EndSession
	}
	if cfg.GuacHost != "" {
		// Guacamole on its own host name: sign-ins there by a one-time
		// handoff from the console, sealed with the master key.
		srv.GuacHost = &guac.Host{Name: cfg.GuacHost, Insecure: cfg.Development() && cfg.PublicURL.Scheme == "http", Seal: sec,
			ConsoleURL: func() string { return publicURL().(string) }}
		logx.L().Info("Guacamole served on its own host", logx.Event("guacamole.own_host"), slog.String("server.address", cfg.GuacHost))
	}
	authn.OnAccessChange = srv.EndUserAccess // IdP role-mapping changes end live sessions too
	a.API = srv
	a.Handler = srv.Routes()

	metrics.Default.GaugeFunc("remotehound_tunnels_online", "Devices with a live tunnel.", func() float64 { return float64(tun.OnlineCount()) })
	metrics.Default.GaugeFunc("remotehound_jobs_failing", "Jobs with consecutive failures.", func() float64 { return float64(reg.Failing()) })
	metrics.Default.GaugeFunc("remotehound_guacamole_up", "1 when the last Guacamole integration check passed.", func() float64 {
		if checker.Health() == "ok" {
			return 1
		}
		return 0
	})
	return a, nil
}

// Run starts every listener and job and blocks until ctx is canceled, then
// drains in-flight requests and jobs (OPS-1).
func (a *App) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 3)
	tunnelDone := make(chan struct{})
	a.Presence.Start() // before tunnels: the reconnect storm falls in its grace period
	a.History.Start()
	go func() {
		if err := a.Tunnel.Serve(ctx); err != nil {
			errc <- err
		}
		close(tunnelDone)
	}()

	httpSrv := &http.Server{Addr: a.Cfg.HTTPAddr, Handler: a.Handler, ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	go func() {
		logx.L().Info("HTTP server listening", logx.Event("http.listen"), slog.String("server.address", a.Cfg.HTTPAddr))
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()

	metricsSrv := &http.Server{Addr: a.Cfg.MetricsAddr, Handler: a.metricsHandler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logx.L().Error("Metrics listener failed", logx.Event("metrics.listen"), logx.Err(err))
		}
	}()

	a.Jobs.Start(ctx)
	a.Audit.Record(ctx, "system.start", audit.Success, "system", map[string]any{"version": a.API.Version})

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
		logx.L().Error("Listener failed; shutting down", logx.Event("system.listener_failed"), logx.Err(runErr))
	}
	a.Presence.Stop() // tunnels closing at shutdown are not devices going offline
	a.History.Stopping()
	cancel()
	shutCtx, done := context.WithTimeout(context.Background(), 20*time.Second)
	defer done()
	endWeb := func() {
		if a.API != nil && a.API.WebProxy != nil {
			a.API.WebProxy.EndAll()
		}
	}
	// Before Shutdown: a proxied stream (SSE, a long download) from a device page
	// would hold Shutdown for its whole 20 s; WebSockets are hijacked and never
	// closed by it. Again after, for anything opened in between (idempotent).
	endWeb()
	_ = httpSrv.Shutdown(shutCtx)
	endWeb()
	_ = metricsSrv.Shutdown(shutCtx)
	select { // tunnels close (devices reconnect to the next instance on their own)
	case <-tunnelDone:
	case <-shutCtx.Done():
	}
	a.Jobs.Wait()
	a.Audit.Record(context.Background(), "system.stop", audit.Success, "system", nil)
	_ = a.Audit.Close()
	return runErr
}

func (a *App) metricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		metrics.Default.Write(w)
	})
	if a.Cfg.DebugPprof {
		mux.HandleFunc("/debug/pprof/", pprof.Index)
		mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
		logx.L().Warn("pprof enabled on the metrics listener", logx.Event("debug.pprof"))
	}
	return mux
}

// Healthcheck probes the local HTTP listener (used by the container
// HEALTHCHECK; the distroless image has no curl).
func Healthcheck(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	if _, err := strconv.Atoi(port); err != nil {
		return err
	}
	// Loopback self-probe for the container HEALTHCHECK, not an outbound call.
	c := http.Client{Timeout: 3 * time.Second}                                // nosemgrep: std.go.default-http-client
	resp, err := c.Get("http://" + net.JoinHostPort(host, port) + "/healthz") // #nosec -- loopback self-probe, not outbound
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz returned %d", resp.StatusCode)
	}
	return nil
}

// geoDeviceLocation logs a device whose tunnel login came from a listed
// country (it got in through an exemption, or the rule only monitors):
// geo.device_location, no email — travel is not an incident (ADR-0014).
func geoDeviceLocation(st store.Store, gate *geoblock.Gate, deviceID string) {
	var country, addr, exempt, mode string
	st.View(func(x *model.State) {
		d, ok := x.Devices[deviceID]
		if !ok || d.LastIP == "" {
			return
		}
		dec := gate.Evaluate(geoblock.SurfaceTunnel, d.LastIP, x.Settings, x)
		country, addr, exempt, mode = dec.Country, d.LastIP, dec.Exempt, dec.Mode
	})
	if country == "" {
		return
	}
	logx.L().Warn("A device connected from a blocked country", logx.Event("geo.device_location"), slog.String("app.device.id", deviceID),
		slog.String("client.address", addr), slog.String("client.geo.country_iso_code", country), slog.String("app.exempt", exempt), slog.String("app.mode", mode))
}

// webStripHeaders are the request headers the web-page proxy never forwards
// to a device (ADR-0020 §2): the sign-in proxy's identity headers. Its shared
// secret (X-RemoteHound-Proxy-Secret) goes with every X-RemoteHound-* header.
func webStripHeaders(cfg *config.Config) []string {
	var out []string
	for _, h := range []string{cfg.ProxyEmailHeader, cfg.ProxyNameHeader, cfg.ProxyGroupsHeader, cfg.ProxySubjectHeader} {
		if h != "" {
			out = append(out, h)
		}
	}
	return out
}
