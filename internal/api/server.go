package api

import (
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jchirayath/remotehound/internal/auth"
	"github.com/jchirayath/remotehound/internal/connections"
	"github.com/jchirayath/remotehound/internal/control"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/jobs"
	"github.com/jchirayath/remotehound/internal/core/logx"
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
	"github.com/jchirayath/remotehound/internal/rollout"
	"github.com/jchirayath/remotehound/internal/secscan"
	"github.com/jchirayath/remotehound/internal/services"
	"github.com/jchirayath/remotehound/internal/stepup"
	"github.com/jchirayath/remotehound/internal/svcproxy"
	"github.com/jchirayath/remotehound/internal/tasks"
	"github.com/jchirayath/remotehound/internal/tunnel"
)

// Server holds the dependencies every handler needs.
type Server struct {
	Store          store.Store
	Audit          *audit.Log
	Auth           *auth.Authenticator
	Devices        *device.Service
	Enroll         *enroll.Service
	Tunnel         *tunnel.Server
	Guac           *guac.Checker
	Jobs           *jobs.Registry
	TrustedProxies []netip.Prefix
	// UserRatePerMinute: the per-user API limit (0 = 600; burst a fifth).
	UserRatePerMinute int
	RecordingsDir     string
	Version           string
	Commit            string
	StartedAt         time.Time
	SSHListen         string
	Static            http.Handler    // the SPA (index.html fallback)
	Docs              http.Handler    // /docs/{page}.md
	GuacProxy         http.Handler    // <GuacPath>/*
	GuacPath          string          // e.g. /guacamole
	GuacSessions      *guac.Sessions  // binds Guacamole tokens and connect blobs to users (nil: no binding)
	GuacHost          *guac.Host      // Guacamole on its own host name (RH_GUAC_HOST; nil: on the console's host)
	WebProxy          *svcproxy.Proxy // web pages on devices (ADR-0020 §2; nil: RH_SERVICE_DOMAIN unset)
	OnLogLevel        func(level string)
	Services          *services.Sources      // the Services screen's report builder
	Control           *control.Client        // nil when rh-control is not configured
	Firewall          *firewall.Service      // never nil; Configured() is false without rh-firewall
	Notifier          *notify.Notifier       // never nil; Configured() is false without RH_SMTP_HOST
	StepUp            *stepup.Service        // passkeys and step-up confirmation (ADR-0009); never nil
	Tasks             *tasks.Service         // device tasks (ADR-0007); nil answers 503
	Rollouts          *rollout.Service       // automatic client updates (ADR-0023); nil answers 503
	Health            *health.Service        // device health (ADR-0010); nil answers 503
	Posture           *posture.Service       // device posture (ADR-0015); nil answers 503
	Scans             *secscan.Service       // security scans (ADR-0025); nil answers 503
	History           *connections.Recorder  // connection history (ADR-0016); nil answers 503
	ClientFiles       *store.Blobs           // uploaded signed client versions (ADR-0013)
	Geo               *geo.Service           // IP location; nil: Settings show it as unavailable
	GeoGate           *geoblock.Gate         // country rules (ADR-0014); nil: none
	limits            atomic.Pointer[[2]int] // per-address public / sign-in limits per minute (refreshLimits)
	// webDenied bounds session.web_denied records per client address (refused
	// web-page links come from anyone who knows a host name); see WebHooks.Denied.
	webDeniedOnce sync.Once
	webDeniedLim  *limiter
	webDeniedLog  logx.Throttle
	// xferFailed bounds session.file_transfer failure records (one per
	// token and stream a minute; the next carries held_back).
	xferFailed logx.Throttle
	// ProxyLogoutURL (proxy mode): where Sign out sends the browser so the
	// proxy's own session ends too; IdPLogoutURL is offered on /signed-out.
	ProxyLogoutURL string
	IdPLogoutURL   string
	// ProjectURL is where Overview's "Learn more" link goes (RH_PROJECT_URL).
	ProjectURL string
	// AllowHTTPPublicURL permits an http public_url (development only): the
	// bootstrap pins the SSH host key from what it downloads, so production is https.
	AllowHTTPPublicURL bool
	// Now is the Guacamole session expiry job's clock (nil = time.Now; tests move it).
	Now func() time.Time
}

// Routes builds the HTTP handler. Patterns double as the http.route log
// attribute (LOG-1), so keep them templated.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	if s.GuacPath != "" {
		guacPrefix = s.GuacPath + "/"
	}
	// Per IP, tunable in Settings (ADR-0014): script fetch / redeem, and
	// login starts and callbacks.
	s.refreshLimits()
	public := newTunableLimiter(func() int { return s.limitsNow()[0] })
	login := newTunableLimiter(func() int { return s.limitsNow()[1] })
	perUser := s.UserRatePerMinute
	if perUser <= 0 {
		perUser = 600
	}
	authed := newLimiter(perUser, perUser/5) // per user (RH_RATE_LIMIT_USER_PER_MINUTE)
	connect := newLimiter(60, 20)            // connect mints per user
	fleet := newLimiter(60, 20)              // fleet timelines per user: up to 50 file reads each

	pub := func(h http.HandlerFunc) http.Handler { return s.limit(public, h) }
	priv := func(h http.HandlerFunc) http.Handler { return s.requireAuth(s.limit(authed, h)) }

	// Public.
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /readyz", s.readyz)
	mux.Handle("GET /e/{code}", pub(s.script))
	mux.Handle("GET /e", pub(s.scriptByHeader)) // code in X-RemoteHound-Code (ADR-0011)
	mux.Handle("POST /api/v1/enroll", pub(s.redeem))
	mux.Handle("GET /api/v1/enroll/status", s.limit(newLimiter(120, 40), http.HandlerFunc(s.enrollStatus)))

	// Auth.
	mux.HandleFunc("GET /auth/providers", s.providers)
	mux.Handle("GET /auth/login", s.limit(login, http.HandlerFunc(s.login)))
	mux.Handle("GET /auth/login/{provider}", s.limit(login, http.HandlerFunc(s.loginWith)))
	mux.Handle("GET /auth/link/{provider}", s.limit(login, http.HandlerFunc(s.linkWith)))
	mux.Handle("GET /auth/callback/{provider}", s.limit(login, http.HandlerFunc(s.callback)))
	mux.Handle("POST /auth/callback/{provider}", s.limit(login, http.HandlerFunc(s.callback))) // Apple form_post; state-checked, no session needed
	mux.Handle("POST /auth/logout", s.requireAuth(http.HandlerFunc(s.logout)))

	// Me.
	mux.Handle("GET /api/v1/me", priv(s.me))
	mux.Handle("PUT /api/v1/me/preferences", priv(s.preferences))
	mux.Handle("GET /api/v1/overview", priv(s.overview))

	// Devices.
	mux.Handle("GET /api/v1/devices", priv(s.listDevices))
	mux.Handle("POST /api/v1/devices", priv(s.createDevice))
	mux.Handle("GET /api/v1/devices/{id}", priv(s.getDevice))
	mux.Handle("PATCH /api/v1/devices/{id}", priv(s.patchDevice))
	mux.Handle("DELETE /api/v1/devices/{id}", priv(s.deleteDevice))
	mux.Handle("PUT /api/v1/devices/{id}/services/{kind}", priv(s.putService))
	mux.Handle("DELETE /api/v1/devices/{id}/services/{kind}", priv(s.deleteService))
	mux.Handle("PUT /api/v1/devices/{id}/services/rdp/certificate", priv(s.putRDPCertificate))
	mux.Handle("PUT /api/v1/devices/{id}/extra-services/{svc}", priv(s.putExtraService))
	mux.Handle("POST /api/v1/devices/{id}/extra-services/{svc}/approve", priv(s.decideExtraService(device.DecisionApprove)))
	mux.Handle("POST /api/v1/devices/{id}/extra-services/{svc}/refuse", priv(s.decideExtraService(device.DecisionRefuse)))
	mux.Handle("POST /api/v1/devices/{id}/extra-services/{svc}/open", s.requireAuth(s.limit(connect, http.HandlerFunc(s.openWebService))))
	// ADR-0021 5a: not requireAuth: a browser that is not signed in gets a page that says so, not a 401.
	mux.Handle("GET "+svcproxy.ConfirmPath, s.limit(connect, http.HandlerFunc(s.confirmWebOpen)))
	mux.Handle("PUT /api/v1/devices/{id}/extra-services/{svc}/certificate", priv(s.putExtraCertificate))
	mux.Handle("POST /api/v1/devices/{id}/extra-services/{svc}/public-links", priv(s.createPublicLink))
	mux.Handle("GET /api/v1/devices/{id}/public-links", priv(s.listPublicLinks))
	mux.Handle("DELETE /api/v1/devices/{id}/public-links/{link}", priv(s.revokePublicLink))
	mux.Handle("GET /api/v1/devices/{id}/login-moves", priv(s.loginMoves))
	mux.Handle("POST /api/v1/devices/{id}/login-moves", priv(s.moveLogins))
	mux.Handle("POST /api/v1/devices/{id}/reinstall", priv(s.reinstallDevice))
	mux.Handle("PUT /api/v1/devices/{id}/passkey-login", priv(s.putPasskeyLogin))
	mux.Handle("POST /api/v1/devices/{id}/connect", s.requireAuth(s.limit(connect, http.HandlerFunc(s.connectDevice))))
	mux.Handle("POST /api/v1/devices/{id}/reconnect", priv(s.reconnectDevice))
	mux.Handle("POST /api/v1/devices/{id}/disable", priv(s.disableDevice))
	mux.Handle("POST /api/v1/devices/{id}/enable", priv(s.enableDevice))
	mux.Handle("POST /api/v1/devices/{id}/probe", priv(s.probeDevice))
	mux.Handle("GET /api/v1/devices/{id}/logs", priv(s.deviceLogs))
	mux.Handle("PUT /api/v1/devices/{id}/tasks", priv(s.putDeviceTasks))
	mux.Handle("GET /api/v1/devices/{id}/health", priv(s.deviceHealth))
	mux.Handle("POST /api/v1/devices/{id}/health/mutes", priv(s.muteHealth))
	mux.Handle("DELETE /api/v1/devices/{id}/health/mutes/{rule}", priv(s.unmuteHealth))
	mux.Handle("GET /api/v1/devices/{id}/posture", priv(s.devicePosture))
	mux.Handle("GET /api/v1/devices/{id}/scan", priv(s.deviceScan))
	mux.Handle("GET /api/v1/security-scan/catalog", priv(s.scanCatalog))
	mux.Handle("POST /api/v1/devices/{id}/posture/clear", priv(s.clearPosture))
	mux.Handle("POST /api/v1/devices/{id}/posture/quarantine", priv(s.quarantinePosture))
	mux.Handle("PATCH /api/v1/devices/{id}/alerts", priv(s.patchDeviceAlerts))
	mux.Handle("GET /api/v1/devices/{id}/timeline", priv(s.deviceTimeline))
	mux.Handle("GET /api/v1/devices/{id}/connections", priv(s.deviceConnections))
	mux.Handle("GET /api/v1/connections/timeline", s.requireAuth(s.limit(fleet, http.HandlerFunc(s.fleetTimeline))))
	mux.Handle("GET /api/v1/health/summary", priv(s.healthSummary))

	// Device tasks (ADR-0007).
	mux.Handle("GET /api/v1/tasks/catalog", priv(s.taskCatalog))
	mux.Handle("POST /api/v1/tasks/preview", priv(s.taskPreview))
	mux.Handle("GET /api/v1/tasks/schedules", priv(s.listTaskSchedules))
	mux.Handle("POST /api/v1/tasks/schedules", priv(s.createTaskSchedule))
	mux.Handle("GET /api/v1/tasks/schedules/{id}", priv(s.getTaskSchedule))
	mux.Handle("DELETE /api/v1/tasks/schedules/{id}", priv(s.deleteTaskSchedule))
	mux.Handle("POST /api/v1/tasks/schedules/{id}/pause", priv(s.pauseTaskSchedule))
	mux.Handle("POST /api/v1/tasks/schedules/{id}/resume", priv(s.resumeTaskSchedule))
	mux.Handle("GET /api/v1/tasks/runs", priv(s.listTaskRuns))
	mux.Handle("GET /api/v1/tasks/runs/{id}", priv(s.getTaskRun))
	mux.Handle("POST /api/v1/tasks/runs/{id}/cancel", priv(s.cancelTaskRun))
	mux.Handle("POST /api/v1/tasks/runs/{id}/retry", priv(s.retryTaskRun))
	mux.Handle("GET /api/v1/tasks/scripts", priv(s.listTaskScripts))
	mux.Handle("POST /api/v1/tasks/scripts", priv(s.createTaskScript))
	mux.Handle("GET /api/v1/tasks/scripts/{id}", priv(s.getTaskScript))
	mux.Handle("DELETE /api/v1/tasks/scripts/{id}", priv(s.deleteTaskScript))
	mux.Handle("POST /api/v1/tasks/scripts/{id}/versions", priv(s.addTaskScriptVersion))
	mux.Handle("GET /api/v1/tasks/sets", priv(s.listTaskSets))
	mux.Handle("POST /api/v1/tasks/sets", priv(s.createTaskSet))
	mux.Handle("DELETE /api/v1/tasks/sets/{id}", priv(s.deleteTaskSet))

	// Enrollments.
	mux.Handle("GET /api/v1/enrollments", priv(s.listEnrollments))
	mux.Handle("POST /api/v1/enrollments", priv(s.createEnrollment))
	mux.Handle("GET /api/v1/enrollments/{id}", priv(s.getEnrollment))
	mux.Handle("DELETE /api/v1/enrollments/{id}", priv(s.revokeEnrollment))
	mux.Handle("PATCH /api/v1/enrollments/{id}", priv(s.updateEnrollment))
	mux.Handle("POST /api/v1/enrollments/cleanup", priv(s.cleanupEnrollments))

	// Provisioning codes (ADR-0011).
	mux.Handle("GET /api/v1/provisioning-codes", priv(s.listProvisioning))
	mux.Handle("POST /api/v1/provisioning-codes", priv(s.createProvisioning))
	mux.Handle("DELETE /api/v1/provisioning-codes/{id}", priv(s.revokeProvisioning))

	// Groups and users.
	mux.Handle("GET /api/v1/groups", priv(s.listGroups))
	mux.Handle("POST /api/v1/groups", priv(s.createGroup))
	mux.Handle("GET /api/v1/groups/{id}", priv(s.getGroup))
	mux.Handle("PATCH /api/v1/groups/{id}", priv(s.patchGroup))
	mux.Handle("DELETE /api/v1/groups/{id}", priv(s.deleteGroup))
	mux.Handle("GET /api/v1/users", priv(s.listUsers))
	mux.Handle("POST /api/v1/users", priv(s.createUser))
	mux.Handle("GET /api/v1/users/{id}", priv(s.getUser))
	mux.Handle("PATCH /api/v1/users/{id}", priv(s.patchUser))
	mux.Handle("DELETE /api/v1/users/{id}", priv(s.deleteUser))

	// Sessions and recordings.
	mux.Handle("GET /api/v1/sessions", priv(s.listSessions))
	mux.Handle("POST /api/v1/sessions/{id}/terminate", priv(s.terminateSession))
	mux.Handle("POST /api/v1/sessions/{id}/shares", priv(s.shareSession))
	mux.Handle("DELETE /api/v1/sessions/{id}/shares/{user_id}", priv(s.unshareSession))
	mux.Handle("POST /api/v1/sessions/{id}/join", s.requireAuth(s.limit(connect, http.HandlerFunc(s.joinSession))))
	mux.Handle("GET /api/v1/directory", priv(s.directory))
	mux.Handle("GET /api/v1/me/credentials", priv(s.myCredentials))
	mux.Handle("PUT /api/v1/me/credentials/{device_id}/{service}", priv(s.saveCredential))
	mux.Handle("DELETE /api/v1/me/credentials/{device_id}/{service}", priv(s.deleteCredential))
	mux.Handle("DELETE /api/v1/me/identities/{provider}", priv(s.unlinkIdentity))
	passkey := newLimiter(60, 20) // registration and step-up ceremonies per user
	pk := func(h http.HandlerFunc) http.Handler { return s.requireAuth(s.limit(passkey, h)) }
	mux.Handle("GET /api/v1/me/passkeys", priv(s.listPasskeys))
	mux.Handle("POST /api/v1/me/passkeys/options", pk(s.passkeyOptions))
	mux.Handle("POST /api/v1/me/passkeys", pk(s.createPasskey))
	mux.Handle("PATCH /api/v1/me/passkeys/{id}", priv(s.renamePasskey))
	mux.Handle("DELETE /api/v1/me/passkeys/{id}", priv(s.deletePasskey))
	mux.Handle("POST /api/v1/me/stepup", pk(s.verifyStepUp))
	// Terminal access (ADR-0020 §4).
	mux.Handle("GET /api/v1/me/terminal", priv(s.myTerminal))
	mux.Handle("POST /api/v1/me/terminal", priv(s.openTerminal))
	mux.Handle("DELETE /api/v1/me/terminal", priv(s.closeTerminal))
	mux.Handle("POST /api/v1/me/terminal/certificates", priv(s.issueSSHCert))
	mux.Handle("POST /api/v1/me/ssh-keys", priv(s.addSSHKey))
	mux.Handle("DELETE /api/v1/me/ssh-keys/{id}", priv(s.deleteSSHKey))
	mux.Handle("DELETE /api/v1/users/{id}/passkeys", priv(s.resetUserPasskeys))
	mux.Handle("GET /api/v1/recordings", priv(s.listRecordings))
	mux.Handle("GET /api/v1/recordings/{name}", priv(s.getRecording))

	// Settings and integration.
	mux.Handle("GET /api/v1/settings", priv(s.getSettings))
	mux.Handle("PATCH /api/v1/settings", priv(s.patchSettings))
	mux.Handle("GET /api/v1/integration", priv(s.getIntegration))
	mux.Handle("POST /api/v1/integration/test", priv(s.testIntegration))
	mux.Handle("GET /api/v1/services", priv(s.listServices))
	mux.Handle("GET /api/v1/services/{id}/logs", priv(s.serviceLogs))
	mux.Handle("POST /api/v1/services/{id}/actions/{action}", s.requireAuth(s.limit(newLimiter(30, 10), http.HandlerFunc(s.serviceAction))))

	// Observability and debugging.
	mux.Handle("GET /api/v1/notifications", priv(s.notificationStatus))
	mux.Handle("POST /api/v1/notifications/test", s.requireAuth(s.limit(newLimiter(10, 3), http.HandlerFunc(s.testNotification))))
	mux.Handle("PUT /api/v1/me/notifications", priv(s.myNotifications))
	mux.Handle("GET /api/v1/notifications/channels", priv(s.listChannels))
	mux.Handle("POST /api/v1/notifications/channels", priv(s.createChannel))
	mux.Handle("DELETE /api/v1/notifications/channels/{id}", priv(s.deleteChannel))
	mux.Handle("POST /api/v1/notifications/channels/{id}/test", s.requireAuth(s.limit(newLimiter(10, 3), http.HandlerFunc(s.testChannel))))
	mux.Handle("GET /api/v1/client-updates", priv(s.getClientUpdates))
	mux.Handle("PUT /api/v1/client-updates/keys", priv(s.putClientUpdateKeys))
	mux.Handle("POST /api/v1/client-updates/versions", s.requireAuth(s.limit(newLimiter(10, 10), http.HandlerFunc(s.uploadSignedClient))))
	mux.Handle("DELETE /api/v1/client-updates/versions/{id}", priv(s.deleteSignedClient))
	mux.Handle("GET /api/v1/client-updates/rollouts", priv(s.getRollouts))
	mux.Handle("POST /api/v1/client-updates/rollouts/{id}/pause", priv(s.pauseRollout))
	mux.Handle("POST /api/v1/client-updates/rollouts/{id}/resume", priv(s.resumeRollout))
	mux.Handle("GET /api/v1/firewall", priv(s.firewallStatus))
	mux.Handle("POST /api/v1/firewall/sync", s.requireAuth(s.limit(newLimiter(30, 10), http.HandlerFunc(s.firewallSync))))
	mux.Handle("GET /api/v1/firewall/entries", priv(s.listFirewallEntries))
	mux.Handle("POST /api/v1/firewall/entries", priv(s.createFirewallEntry))
	mux.Handle("GET /api/v1/firewall/entries/{id}", priv(s.getFirewallEntry))
	mux.Handle("PATCH /api/v1/firewall/entries/{id}", priv(s.patchFirewallEntry))
	mux.Handle("DELETE /api/v1/firewall/entries/{id}", priv(s.deleteFirewallEntry))
	mux.Handle("GET /api/v1/firewall/knocks", priv(s.listKnocks))
	mux.Handle("POST /api/v1/firewall/knocks", priv(s.createKnock))
	mux.Handle("DELETE /api/v1/firewall/knocks/{id}", priv(s.deleteKnock))
	mux.Handle("GET /api/v1/firewall/openings", priv(s.listOpenings))
	mux.Handle("DELETE /api/v1/firewall/openings/{id}", priv(s.closeOpening))
	mux.Handle("GET /api/v1/firewall/bans", priv(s.listBans))
	mux.Handle("DELETE /api/v1/firewall/bans/{id}", priv(s.unban))
	mux.Handle("GET /api/v1/geo/status", priv(s.geoStatus))
	mux.Handle("GET /api/v1/geo/blocked", priv(s.geoBlocked))
	mux.Handle("GET /api/v1/geo/lookup", priv(s.geoLookup))

	mux.Handle("GET /api/v1/audit", priv(s.listAudit))
	mux.Handle("GET /api/v1/logs", priv(s.queryLogs))
	mux.Handle("GET /api/v1/logs/stream", s.requireAuth(http.HandlerFunc(s.streamLogs)))
	mux.Handle("GET /api/v1/jobs", priv(s.listJobs))
	mux.Handle("POST /api/v1/jobs/{name}/run", priv(s.runJob))
	mux.Handle("GET /api/v1/debug/runtime", priv(s.runtime))
	mux.Handle("GET /api/v1/debug/tunnels", priv(s.tunnels))
	mux.Handle("PUT /api/v1/debug/log-level", priv(s.setLogLevel))
	mux.Handle("GET /api/v1/debug/bundle", priv(s.bundle))

	// Unknown API paths are problem+json, not the SPA.
	mux.Handle("/api/", http.HandlerFunc(s.notFound))

	// Guacamole (authenticated: our session is checked before Guacamole's token).
	// With its own host (RH_GUAC_HOST) the console only sends page loads there,
	// and confirms whose browser it is for the handoff.
	guacElsewhere := s.GuacProxy != nil && s.GuacHost != nil
	mux.Handle("GET "+guac.ConsolePath, s.limit(connect, http.HandlerFunc(s.guacHandoff))) // 404 without RH_GUAC_HOST
	if guacElsewhere {
		mux.Handle(s.GuacPath+"/", http.HandlerFunc(s.guacToHost))
	} else if s.GuacProxy != nil {
		mux.Handle(s.GuacPath+"/", s.requireGuacSession(s.guacGate(s.GuacProxy)))
	}
	if s.Docs != nil {
		mux.Handle("GET /docs/{page}", s.Docs)
	}
	if s.Static != nil {
		mux.Handle("/", s.Static)
	}
	mux.HandleFunc("GET /internal/tls-ask", s.TLSAsk) // 404 unless web pages are on
	console := s.observe(securityHeaders(s.geoGate(s.authenticate(mux)), !guacElsewhere))
	// Guacamole's own host: its paths and the handoff, never the console's
	// routes or cookie.
	var guacHost http.Handler
	if guacElsewhere {
		guacHost = s.guacHostRoutes()
	}
	if s.WebProxy == nil && guacHost == nil {
		return console
	}
	// Web pages on devices (ADR-0020 §2): every host under the service
	// domain goes to the proxy, never to the console's routes, cookies or
	// security headers (the page brings its own). Country rules apply.
	var web http.Handler
	if s.WebProxy != nil {
		web = s.observe(s.geoGate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Pattern = "WEB"
			s.WebProxy.ServeHTTP(w, r)
		})))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if guacHost != nil && s.GuacHost.Handles(r.Host) {
			guacHost.ServeHTTP(w, r)
			return
		}
		if web != nil && s.WebProxy.Handles(r.Host) {
			web.ServeHTTP(w, r)
			return
		}
		console.ServeHTTP(w, r)
	})
}

// refreshLimits caches the per-address limits from Settings (at start and
// after a change), so a request reads them without the store lock.
func (s *Server) refreshLimits() {
	var l [2]int
	s.Store.View(func(st *model.State) {
		l = [2]int{st.Settings.RateLimitPublicPerMinute, st.Settings.RateLimitLoginPerMinute}
	})
	for i, def := range [2]int{30, 20} {
		if l[i] <= 0 {
			l[i] = def
		}
	}
	s.limits.Store(&l)
}

func (s *Server) limitsNow() [2]int {
	if l := s.limits.Load(); l != nil {
		return *l
	}
	return [2]int{30, 20}
}
