// Package config is CORE-1: the ONLY place the process environment is read.
//
// Contract: Load() reads every RH_* key listed in Keys, validates it, and
// returns a typed Config or an error that names every bad key at once (fail
// fast at boot). Keys documents itself: `remotehound config-doc` prints the
// table and a unit test checks deploy/.env.example lists every key.
//
// Infrastructure settings live here and need a restart. Behavior settings
// (enrollment TTL, recording, role mapping, …) are runtime settings in the
// store, edited from the UI — see docs/ARCHITECTURE.md §3.6.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/jchirayath/remotehound/internal/core/validate"
)

// Key documents one environment variable.
type Key struct {
	Name     string
	Default  string
	Secret   bool
	Required string // "", "always", or a condition in words
	Help     string
}

// Keys is the complete, documented list of environment variables.
var Keys = []Key{
	{Name: "RH_ENV", Default: "production", Help: "production | development. Development enables RH_AUTH_MODE=dev on loopback only."},
	{Name: "RH_HTTP_ADDR", Default: ":8080", Help: "Listen address for the UI, API and Guacamole proxy (plain HTTP; put TLS in front)."},
	{Name: "RH_METRICS_ADDR", Default: "127.0.0.1:9090", Help: "Listener for /metrics (Prometheus) and, if enabled, pprof. Loopback by default and in the bundle: nothing on the bundle networks scrapes it. Never publish it; to scrape from another container, bind an address on a network only the scraper shares (pprof then refuses to start)."},
	{Name: "RH_SSH_ADDR", Default: ":2222", Help: "Listen address of the embedded SSH tunnel server devices connect to."},
	{Name: "RH_SSH_PUBLIC_PORT", Default: "2222", Help: "Port devices dial (as published on the host). Initial value for the ssh_public_port setting."},
	{Name: "RH_TUNNEL_BIND", Default: "127.0.0.1", Help: "Address tunnel listeners bind on (a device's raw RDP/SSH/VNC). Must be reachable by guacd and nothing else: the bundle uses remotehound's address on the internal guac network."},
	{Name: "RH_TUNNEL_BIND_ALLOW_ANY", Default: "false", Help: "Set true to allow binding tunnel listeners on 0.0.0.0/:: (exposes every device's desktop to anything that reaches the host — only behind a firewall you control)."},
	{Name: "RH_TUNNEL_ADVERTISE_HOST", Default: "remotehound", Help: "Hostname guacd uses to reach tunnel listeners (the container name in the bundle)."},
	{Name: "RH_TUNNEL_PORT_MIN", Default: "20000", Help: "First port of the tunnel listener range."},
	{Name: "RH_TUNNEL_PORT_MAX", Default: "20999", Help: "Last port of the tunnel listener range (inclusive)."},
	{Name: "RH_DATA_DIR", Default: "/data", Help: "State, audit log, SSH host key and backups. Back this volume up."},
	{Name: "RH_RECORDINGS_DIR", Default: "/recordings", Help: "Where guacd writes session recordings (mounted read-only into remotehound)."},
	{Name: "RH_GUAC_RECORDING_PATH", Default: "/recordings", Help: "The same directory as guacd sees it (recording-path parameter)."},
	{Name: "RH_BUNDLE_LOG", Default: "", Help: "Optional JSONL file of container logs written by the vector profile; shown as source=bundle in Logs."},
	{Name: "RH_PUBLIC_URL", Default: "", Required: "always", Help: "External https URL of RemoteHound, e.g. https://rh.example.com. Initial value for the public_url setting."},
	{Name: "RH_AUTH_MODE", Default: "oauth", Help: "oauth (sign in with the providers in RH_AUTH_PROVIDERS) | proxy (trusted authenticating proxy) | dev (loopback development only)."},
	{Name: "RH_AUTH_PROVIDERS", Default: "", Required: "when RH_AUTH_MODE=oauth", Help: "Comma-separated sign-in providers, shown in this order: entra, google, apple, facebook, github, oidc."},
	{Name: "RH_PROXY_EMAIL_HEADER", Default: "X-Forwarded-Email", Help: "proxy mode: header carrying the authenticated user's email."},
	{Name: "RH_PROXY_NAME_HEADER", Default: "X-Forwarded-User", Help: "proxy mode: header carrying the display name / user."},
	{Name: "RH_PROXY_GROUPS_HEADER", Default: "X-Forwarded-Groups", Help: "proxy mode: comma-separated groups (mapped through the roles_map setting)."},
	{Name: "RH_PROXY_SUBJECT_HEADER", Default: "", Help: "proxy mode, optional: header carrying the IdP's stable subject (e.g. X-Auth-Request-User from oauth2-proxy). When set, it is the identity key and the email header is for display and first-time matching only, so an email change or reuse at the IdP cannot move an account. Empty = identity keyed on the email header. On first sign-in after enabling it, a user's existing email-keyed proxy identity is converted to the subject."},
	{Name: "RH_TRUSTED_PROXIES", Default: "", Help: "Comma-separated CIDRs allowed to set X-Forwarded-For and (proxy mode) identity headers, e.g. 172.18.0.0/16."},
	{Name: "RH_PROXY_SECRET", Secret: true, Required: "when RH_AUTH_MODE=proxy", Help: "proxy mode: value the proxy must send in X-RemoteHound-Proxy-Secret on every request (generate with: remotehound gen-secret). Required: a trusted CIDR alone would admit anything else on that network."},
	{Name: "RH_PROXY_LOGOUT_URL", Default: "", Help: "proxy mode, optional: where Sign out sends the browser so the PROXY's session ends too, e.g. https://sso.example.com/oauth2/sign_out?rd=https%3A%2F%2Frh.example.com%2Fsigned-out. Without it Sign out only ends RemoteHound's session and the proxy signs you straight back in."},
	{Name: "RH_PROJECT_URL", Default: "https://github.com/jchirayath/remotehound", Help: "Where Overview's \"Learn more about RemoteHound\" link goes: the project site, or your own page about this install."},
	{Name: "RH_IDP_LOGOUT_URL", Default: "", Help: "Optional: identity provider sign-out page offered on the signed-out screen (e.g. https://login.microsoftonline.com/common/oauth2/v2.0/logout), for shared computers."},
	{Name: "RH_CONTROL_URL", Default: "", Help: "Optional: internal URL of the rh-control helper (e.g. http://rh-control:9091). Enables start/stop/restart and container logs on the Services screen. Empty = status only."},
	{Name: "RH_CONTROL_TOKEN", Secret: true, Help: "Shared token between remotehound and rh-control (64 hex chars; remotehound gen-secret prints one). Or RH_CONTROL_TOKEN_FILE."},
	{Name: "RH_CONTROL_TOKEN_FILE", Help: "File holding RH_CONTROL_TOKEN."},
	{Name: "RH_CONTROL_LISTEN", Default: ":9091", Help: "rh-control only: listen address. Put it on a network only remotehound can reach; never publish it."},
	{Name: "RH_CONTROL_DOCKER_SOCKET", Default: "/var/run/docker.sock", Help: "rh-control only: path of the Docker Engine socket mounted into the helper."},
	{Name: "RH_FIREWALL_URL", Default: "", Help: "Optional: URL of the rh-firewall helper (e.g. http://172.29.0.1:9092, the edge network's gateway where the helper listens). Enables the Firewall screen: per-device IP allowlist applied to the host's packet filter (ADR-0006). Empty = feature off."},
	{Name: "RH_FIREWALL_TOKEN", Secret: true, Help: "Shared token between remotehound and rh-firewall (64 hex chars; remotehound gen-secret prints one). Or RH_FIREWALL_TOKEN_FILE."},
	{Name: "RH_FIREWALL_TOKEN_FILE", Help: "File holding RH_FIREWALL_TOKEN."},
	{Name: "RH_FIREWALL_LISTEN", Default: "172.29.0.1:9092", Help: "rh-firewall only: API listen address. The helper runs in the host network, so this must be a specific internal address (the bundle's edge-network gateway), never 0.0.0.0/::."},
	{Name: "RH_FIREWALL_ALLOW_FROM", Default: "172.29.0.10", Help: "rh-firewall only: comma-separated client addresses its API answers (RemoteHound's own address; the bundle pins 172.29.0.10). Every other container on the host is refused, token or not."},
	{Name: "RH_FIREWALL_KNOCK_PORTS", Default: "", Help: "rh-firewall only: UDP port range for knocking, e.g. 40000-41023 (64 to 4096 ports). The helper listens there and never replies; the cloud firewall and the host firewall (ufw) must let this range in. Empty = knocking off."},
	{Name: "RH_FIREWALL_PROFILES", Default: "tunnel=tcp/2222", Help: "rh-firewall only: protected ports, as name=proto/port[,proto/port];… e.g. tunnel=tcp/2222;admin-ssh=tcp/22. Only these ports are filtered; inbound mail (tcp/25) is refused."},
	{Name: "RH_FIREWALL_ALWAYS_ALLOW", Default: "", Help: "rh-firewall and remotehound: comma-separated addresses/CIDRs always allowed on every protected port (break-glass, e.g. your admin address), and never blocked by country rules (ADR-0014) on the tunnel or the console. Set the same value on both. The console cannot remove them."},
	{Name: "RH_GEO_DISABLE", Default: "false", Help: "Set true to turn every country rule (Settings → Location and rate limits, ADR-0014) off at the next start, whatever Settings say: the way back in for someone who can reach the host but is locked out of the console."},
	{Name: "RH_FIREWALL_MODE", Default: "monitor", Help: "rh-firewall only: monitor (count and list would-be-blocked addresses, block nothing) | enforce (drop protected-port traffic from addresses not allowed). Start in monitor."},
	{Name: "RH_FIREWALL_NFT", Default: "/usr/sbin/nft", Help: "rh-firewall only: path of the nft binary in the helper image."},
	{Name: "RH_SMTP_HOST", Default: "", Help: "Optional: SMTP submission server for admin e-mail notifications (new devices, firewall changes, security digest; ADR-0008). TLS is always required: STARTTLS, or implicit TLS on port 465. Empty = notifications off."},
	{Name: "RH_SMTP_PORT", Default: "587", Help: "SMTP port: 587 (STARTTLS) or 465 (implicit TLS)."},
	{Name: "RH_SMTP_USER", Default: "", Help: "SMTP login (usually the sending address)."},
	{Name: "RH_SMTP_PASSWORD", Secret: true, Help: "SMTP password. Prefer RH_SMTP_PASSWORD_FILE."},
	{Name: "RH_SMTP_PASSWORD_FILE", Help: "File holding the SMTP password (e.g. a compose secret)."},
	{Name: "RH_SMTP_FROM", Default: "", Required: "when RH_SMTP_HOST is set", Help: "Sender, e.g. RemoteHound <remotehound@example.com>."},
	{Name: "RH_STEPUP_RECOVERY", Secret: true, Default: "", Help: "Break-glass for passkey step-up (ADR-0009): any new value turns step-up confirmation off for one start, for at most 1 hour, audited. The same value never works twice. Remove it once you are back in."},
	{Name: "RH_BOOTSTRAP_ADMIN", Default: "", Help: "Email that becomes admin on first sign-in while no admin exists."},
	{Name: "RH_SECRET_KEY", Secret: true, Help: "64 hex chars (32 bytes): master key for session signing and credential sealing. Or RH_SECRET_KEY_FILE."},
	{Name: "RH_SECRET_KEY_FILE", Help: "File holding RH_SECRET_KEY."},
	{Name: "RH_GUAC_URL", Default: "http://guacamole:8080/guacamole", Help: "Internal URL of the Guacamole web app."},
	{Name: "RH_SERVICE_DOMAIN", Default: "", Help: "Domain for web pages on devices (ADR-0020), e.g. rh-services.net: each approved http/https service gets <random>.<domain>. Must be a separate registrable domain from RH_PUBLIC_URL's host, with wildcard DNS to this server and on-demand TLS in Caddy. Empty: web services stay hidden."},
	{Name: "RH_GUAC_HOST", Default: "", Help: "Optional: a host name of its own for Guacamole's web app, e.g. guac.example.com (https, port 443, like RH_PUBLIC_URL). Set, Guacamole's pages are served only there, signed in by a one-time handoff from the console, so a script flaw in Guacamole cannot act as the console user; the console's own /guacamole path then only redirects. Needs DNS and a TLS site for the name (see deploy/Caddyfile). A separate registrable domain (guac-rh.net for rh.example.com) is strongest; a sibling name works too. Empty: Guacamole stays on the console's own host, as before."},
	{Name: "RH_GUAC_PUBLIC_PATH", Default: "/guacamole", Help: "Path under RH_PUBLIC_URL where RemoteHound proxies Guacamole. Must equal the path of RH_GUAC_URL."},
	{Name: "RH_GUAC_JSON_SECRET", Secret: true, Help: "32 hex chars: the JSON_SECRET_KEY given to the guacamole container. Or RH_GUAC_JSON_SECRET_FILE."},
	{Name: "RH_GUAC_JSON_SECRET_FILE", Help: "File holding RH_GUAC_JSON_SECRET."},
	{Name: "RH_GUACD_ADDR", Default: "guacd:4822", Help: "guacd host:port, used by integration checks."},
	{Name: "RH_LOG_LEVEL", Default: "INFO", Help: "Initial log level; change it at runtime on the Debug screen."},
	{Name: "RH_DEBUG_PPROF", Default: "false", Help: "Expose net/http/pprof on RH_METRICS_ADDR. Off in production unless you are debugging; refused unless RH_METRICS_ADDR is a loopback address."},
	{Name: "RH_RATE_LIMIT_USER_PER_MINUTE", Default: "600", Help: "API requests one signed-in user may make per minute (60–100000); short bursts of a fifth of it are allowed. Over it: 429. Raise it only for automation (the e2e overlay uses 6000)."},
	{Name: "RH_VERSION", Default: "", Help: "Overrides the reported service.version (set by the image build)."},
}

// ProviderIDs are the supported sign-in providers.
var ProviderIDs = []string{"entra", "google", "apple", "facebook", "github", "oidc"}

// providerKeys documents RH_AUTH_<ID>_<FIELD> for every provider.
var providerKeys = []struct {
	field, help string
	secret      bool
	only        []string
}{
	{field: "CLIENT_ID", help: "client / application ID"},
	{field: "CLIENT_SECRET", help: "client secret (or use _CLIENT_SECRET_FILE)", secret: true, only: []string{"entra", "google", "facebook", "github", "oidc"}},
	{field: "CLIENT_SECRET_FILE", help: "file holding the client secret", only: []string{"entra", "google", "facebook", "github", "oidc"}},
	{field: "SCOPES", help: "override the default scopes (space-separated)"},
	{field: "TENANT", help: "REQUIRED: your directory (tenant) ID; or organizations / common for multi-tenant (then ALLOWED_TENANTS is required)", only: []string{"entra"}},
	{field: "ALLOWED_TENANTS", help: "multi-tenant only: comma-separated tenant IDs whose users may sign in (any other tenant is refused)", only: []string{"entra"}},
	{field: "TRUST_EMAIL", help: "true if emails from this issuer are verified by you (single-tenant directory) even without email_verified", only: []string{"entra", "oidc"}},
	{field: "ISSUER", help: "issuer URL (https), e.g. https://keycloak.example.com/realms/main", only: []string{"oidc"}},
	{field: "NAME", help: "button label on the login page", only: []string{"oidc"}},
	{field: "TEAM_ID", help: "Apple developer team ID", only: []string{"apple"}},
	{field: "KEY_ID", help: "Apple Sign in with Apple key ID", only: []string{"apple"}},
	{field: "PRIVATE_KEY_FILE", help: "path to the Apple .p8 private key", only: []string{"apple"}},
}

func init() {
	for _, id := range ProviderIDs {
		for _, pk := range providerKeys {
			if pk.only != nil && !contains(pk.only, id) {
				continue
			}
			Keys = append(Keys, Key{Name: "RH_AUTH_" + strings.ToUpper(id) + "_" + pk.field, Secret: pk.secret,
				Help: id + ": " + pk.help + "."})
		}
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// ProviderConfig is one configured sign-in provider (secrets resolved by core/secrets).
type ProviderConfig struct {
	ID               string
	ClientID         string
	ClientSecret     string
	ClientSecretFile string
	Scopes           []string
	Tenant           string
	AllowedTenants   []string
	TrustEmail       bool
	Issuer           string
	DisplayName      string
	TeamID           string
	KeyID            string
	PrivateKeyFile   string
}

// Config is the validated, typed result of Load.
type Config struct {
	Env                 string
	HTTPAddr            string
	MetricsAddr         string
	SSHAddr             string
	SSHPublicPort       int
	TunnelBind          string
	TunnelAdvertiseHost string
	TunnelPortMin       int
	TunnelPortMax       int
	DataDir             string
	RecordingsDir       string
	GuacRecordingPath   string
	BundleLog           string
	PublicURL           *url.URL
	AuthMode            string
	Providers           []ProviderConfig
	ProxyEmailHeader    string
	ProxyNameHeader     string
	ProxyGroupsHeader   string
	ProxySubjectHeader  string
	TrustedProxies      []netip.Prefix
	ProxySecret         string
	ProxyLogoutURL      string
	IdPLogoutURL        string
	ProjectURL          string
	ControlURL          string
	ControlToken        string
	ControlTokenFile    string
	FirewallURL         string
	FirewallToken       string
	FirewallTokenFile   string
	AlwaysAllow         string // RH_FIREWALL_ALWAYS_ALLOW, parsed by internal/firewall at start
	GeoDisable          bool
	SMTPHost            string
	SMTPPort            int
	SMTPUser            string
	SMTPPassword        string
	SMTPPasswordFile    string
	SMTPFrom            string
	BootstrapAdmin      string
	StepUpRecovery      string
	SecretKey           string
	SecretKeyFile       string
	GuacURL             *url.URL
	GuacPublicPath      string
	ServiceDomain       string // RH_SERVICE_DOMAIN, lower case ("" = web services off)
	GuacHost            string // RH_GUAC_HOST, lower case host[:port] ("" = Guacamole on the console's host)
	GuacJSONSecret      string
	GuacJSONSecretFile  string
	GuacdAddr           string
	LogLevel            string
	DebugPprof          bool
	UserRatePerMinute   int
	Version             string
}

// Names lists every documented environment key.
func Names() []string {
	out := make([]string, len(Keys))
	for i, k := range Keys {
		out[i] = k.Name
	}
	return out
}

// Lookup reads one environment key as the process sees it (for the start
// fingerprint, ADR-0018: values are fingerprinted there, never kept).
func Lookup(name string) (string, bool) { return os.LookupEnv(name) }

// Development reports whether the process runs in development mode.
func (c *Config) Development() bool { return c.Env == "development" }

// guacHostProblem says what is wrong with RH_GUAC_HOST ("" = nothing): a host
// name (an optional :port for development), never the console's own name nor
// one the web-pages proxy (RH_SERVICE_DOMAIN) would answer for.
func guacHostProblem(host, console, serviceDomain string) string {
	name := host
	if h, p, err := net.SplitHostPort(host); err == nil {
		name = h
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return "the port must be a number from 1 to 65535"
		}
	}
	if !validate.HostnameOK(name) || !strings.Contains(name, ".") || strings.Contains(name, "..") || net.ParseIP(name) != nil {
		return "must be a host name such as guac.example.com (no scheme, path or IP address)"
	}
	if strings.EqualFold(name, console) {
		// Cookies ignore the port: another port on the console's name is not
		// a separate origin for them.
		return "must be another host name than RH_PUBLIC_URL's (another port is not enough): the point is a separate origin for Guacamole"
	}
	if serviceDomain != "" && (name == serviceDomain || strings.HasSuffix(name, "."+serviceDomain)) {
		return "must not be under RH_SERVICE_DOMAIN (those names belong to device web pages)"
	}
	return ""
}

// Load reads and validates the environment. lookup is os.LookupEnv in
// production and a map in tests.
func Load(lookup func(string) (string, bool)) (*Config, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	get := func(name string) string {
		if v, ok := lookup(name); ok {
			return strings.TrimSpace(v)
		}
		for _, k := range Keys {
			if k.Name == name {
				return k.Default
			}
		}
		return ""
	}
	var errs []string
	bad := func(name, why string) { errs = append(errs, name+": "+why) }
	atoi := func(name string, lo, hi int) int {
		v, err := strconv.Atoi(get(name))
		if err != nil || v < lo || v > hi {
			bad(name, fmt.Sprintf("must be an integer between %d and %d", lo, hi))
		}
		return v
	}

	c := &Config{
		Env:                 get("RH_ENV"),
		HTTPAddr:            get("RH_HTTP_ADDR"),
		MetricsAddr:         get("RH_METRICS_ADDR"),
		SSHAddr:             get("RH_SSH_ADDR"),
		TunnelBind:          get("RH_TUNNEL_BIND"),
		TunnelAdvertiseHost: get("RH_TUNNEL_ADVERTISE_HOST"),
		DataDir:             get("RH_DATA_DIR"),
		RecordingsDir:       get("RH_RECORDINGS_DIR"),
		GuacRecordingPath:   get("RH_GUAC_RECORDING_PATH"),
		BundleLog:           get("RH_BUNDLE_LOG"),
		AuthMode:            get("RH_AUTH_MODE"),
		ProxyEmailHeader:    get("RH_PROXY_EMAIL_HEADER"),
		ProxyNameHeader:     get("RH_PROXY_NAME_HEADER"),
		ProxyGroupsHeader:   get("RH_PROXY_GROUPS_HEADER"),
		ProxySubjectHeader:  get("RH_PROXY_SUBJECT_HEADER"),
		ProxySecret:         get("RH_PROXY_SECRET"),
		ProxyLogoutURL:      get("RH_PROXY_LOGOUT_URL"),
		IdPLogoutURL:        get("RH_IDP_LOGOUT_URL"),
		ProjectURL:          get("RH_PROJECT_URL"),
		ControlURL:          get("RH_CONTROL_URL"),
		ControlToken:        get("RH_CONTROL_TOKEN"),
		ControlTokenFile:    get("RH_CONTROL_TOKEN_FILE"),
		FirewallURL:         get("RH_FIREWALL_URL"),
		FirewallToken:       get("RH_FIREWALL_TOKEN"),
		FirewallTokenFile:   get("RH_FIREWALL_TOKEN_FILE"),
		AlwaysAllow:         get("RH_FIREWALL_ALWAYS_ALLOW"),
		SMTPHost:            get("RH_SMTP_HOST"),
		SMTPUser:            get("RH_SMTP_USER"),
		SMTPPassword:        get("RH_SMTP_PASSWORD"),
		SMTPPasswordFile:    get("RH_SMTP_PASSWORD_FILE"),
		SMTPFrom:            get("RH_SMTP_FROM"),
		BootstrapAdmin:      strings.ToLower(get("RH_BOOTSTRAP_ADMIN")),
		StepUpRecovery:      get("RH_STEPUP_RECOVERY"),
		SecretKey:           get("RH_SECRET_KEY"),
		SecretKeyFile:       get("RH_SECRET_KEY_FILE"),
		GuacPublicPath:      strings.TrimRight(get("RH_GUAC_PUBLIC_PATH"), "/"),
		ServiceDomain:       strings.TrimSuffix(strings.ToLower(get("RH_SERVICE_DOMAIN")), "."),
		GuacHost:            strings.TrimSuffix(strings.ToLower(strings.TrimSpace(get("RH_GUAC_HOST"))), "."),
		GuacJSONSecret:      get("RH_GUAC_JSON_SECRET"),
		GuacJSONSecretFile:  get("RH_GUAC_JSON_SECRET_FILE"),
		GuacdAddr:           get("RH_GUACD_ADDR"),
		LogLevel:            strings.ToUpper(get("RH_LOG_LEVEL")),
		Version:             get("RH_VERSION"),
	}
	c.SSHPublicPort = atoi("RH_SSH_PUBLIC_PORT", 1, 65535)
	c.TunnelPortMin = atoi("RH_TUNNEL_PORT_MIN", 1024, 65535)
	c.TunnelPortMax = atoi("RH_TUNNEL_PORT_MAX", 1024, 65535)
	c.UserRatePerMinute = atoi("RH_RATE_LIMIT_USER_PER_MINUTE", 60, 100000)
	if c.TunnelPortMax < c.TunnelPortMin {
		bad("RH_TUNNEL_PORT_MAX", "must be >= RH_TUNNEL_PORT_MIN")
	}
	switch get("RH_DEBUG_PPROF") {
	case "true", "1":
		c.DebugPprof = true
	case "false", "0", "":
	default:
		bad("RH_DEBUG_PPROF", "must be true or false")
	}
	switch get("RH_GEO_DISABLE") {
	case "true", "1":
		c.GeoDisable = true
	case "false", "0", "":
	default:
		bad("RH_GEO_DISABLE", "must be true or false")
	}

	if c.Env != "production" && c.Env != "development" {
		bad("RH_ENV", "must be production or development")
	}
	for _, a := range []struct{ name, v string }{{"RH_HTTP_ADDR", c.HTTPAddr}, {"RH_METRICS_ADDR", c.MetricsAddr}, {"RH_SSH_ADDR", c.SSHAddr}} {
		if _, _, err := net.SplitHostPort(a.v); err != nil {
			bad(a.name, "must be host:port or :port")
		}
	}
	// pprof hands out heap contents and CPU/trace profiles that stall the
	// process: never on an address another container or host can reach.
	if c.DebugPprof && !LoopbackAddr(c.MetricsAddr) {
		bad("RH_DEBUG_PPROF", "pprof is served only on a loopback RH_METRICS_ADDR (e.g. 127.0.0.1:9090); this one is reachable from the network")
	}
	if ip := net.ParseIP(c.TunnelBind); ip == nil {
		bad("RH_TUNNEL_BIND", "must be an IP address")
	} else if ip.IsUnspecified() && get("RH_TUNNEL_BIND_ALLOW_ANY") != "true" {
		bad("RH_TUNNEL_BIND", "0.0.0.0/:: would expose every device's desktop to the network; bind the guac-network address, or set RH_TUNNEL_BIND_ALLOW_ANY=true")
	}
	if c.TunnelAdvertiseHost == "" {
		bad("RH_TUNNEL_ADVERTISE_HOST", "required")
	}
	if c.DataDir == "" {
		bad("RH_DATA_DIR", "required")
	}
	if u, err := parseHTTPURL(get("RH_PUBLIC_URL"), c.Development()); err != nil {
		bad("RH_PUBLIC_URL", err.Error())
	} else if !validate.PublicURL(get("RH_PUBLIC_URL"), c.Development()) {
		// It seeds settings.public_url, which is substituted into the bootstrap scripts.
		bad("RH_PUBLIC_URL", "use only letters, digits and . - / _ ~ (e.g. https://rh.example.com); no quotes, spaces, query or non-ASCII")
	} else {
		c.PublicURL = u
	}
	if c.ServiceDomain != "" && c.PublicURL != nil && !validate.ServiceDomainSeparate(c.ServiceDomain, c.PublicURL.Hostname()) {
		bad("RH_SERVICE_DOMAIN", "must be a host name on a separate registrable domain from RH_PUBLIC_URL (e.g. rh-services.net for rh.example.com), never the console's host, a domain under it or its parent")
	}
	if c.GuacHost != "" && c.PublicURL != nil {
		if msg := guacHostProblem(c.GuacHost, c.PublicURL.Hostname(), c.ServiceDomain); msg != "" {
			bad("RH_GUAC_HOST", msg)
		}
	}
	if u, err := parseHTTPURL(get("RH_GUAC_URL"), true); err != nil {
		bad("RH_GUAC_URL", err.Error())
	} else {
		c.GuacURL = u
		if strings.TrimRight(u.Path, "/") != c.GuacPublicPath {
			bad("RH_GUAC_PUBLIC_PATH", "must equal the path of RH_GUAC_URL ("+u.Path+") — the proxy does not rewrite paths")
		}
	}
	// Sign-out targets are navigated to by the browser: https only (or a
	// same-origin absolute path for the proxy logout), never javascript: etc.
	if v := c.ProxyLogoutURL; v != "" && !(strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "//")) {
		if _, err := parseHTTPURL(v, c.Development()); err != nil {
			bad("RH_PROXY_LOGOUT_URL", err.Error()+" (or a path such as /oauth2/sign_out)")
		}
	}
	if v := c.IdPLogoutURL; v != "" {
		if _, err := parseHTTPURL(v, false); err != nil {
			bad("RH_IDP_LOGOUT_URL", err.Error())
		}
	}
	if v := c.ProjectURL; v != "" {
		if _, err := parseHTTPURL(v, false); err != nil {
			bad("RH_PROJECT_URL", err.Error())
		}
	}
	if c.ControlURL != "" {
		if u, err := parseHTTPURL(c.ControlURL, true); err != nil {
			bad("RH_CONTROL_URL", err.Error())
		} else if u.Path != "" && u.Path != "/" {
			bad("RH_CONTROL_URL", "must be a base URL with no path, e.g. http://rh-control:9091")
		}
	}
	c.SMTPPort = atoi("RH_SMTP_PORT", 1, 65535)
	if c.SMTPHost != "" {
		if strings.ContainsAny(c.SMTPHost, " /:@") {
			bad("RH_SMTP_HOST", "must be a host name or IP address (no scheme, port or user)")
		}
		if a, err := mail.ParseAddress(c.SMTPFrom); err != nil || strings.ContainsAny(c.SMTPFrom, "\r\n") || a.Address == "" {
			bad("RH_SMTP_FROM", "required when RH_SMTP_HOST is set: a sender such as RemoteHound <remotehound@example.com>")
		}
	}
	if c.FirewallURL != "" {
		if u, err := parseHTTPURL(c.FirewallURL, true); err != nil {
			bad("RH_FIREWALL_URL", err.Error())
		} else if u.Path != "" && u.Path != "/" {
			bad("RH_FIREWALL_URL", "must be a base URL with no path, e.g. http://172.29.0.1:9092")
		}
		if c.FirewallToken == "" && c.FirewallTokenFile == "" {
			bad("RH_FIREWALL_TOKEN", "required when RH_FIREWALL_URL is set (or RH_FIREWALL_TOKEN_FILE)")
		}
	}
	if !strings.HasPrefix(c.GuacPublicPath, "/") || c.GuacPublicPath == "/" {
		bad("RH_GUAC_PUBLIC_PATH", "must be a sub-path such as /guacamole")
	}
	switch c.LogLevel {
	case "DEBUG", "INFO", "WARN", "ERROR":
	default:
		bad("RH_LOG_LEVEL", "must be DEBUG, INFO, WARN or ERROR")
	}

	switch c.AuthMode {
	case "oauth":
		ids := splitList(strings.ToLower(get("RH_AUTH_PROVIDERS")))
		if len(ids) == 0 {
			bad("RH_AUTH_PROVIDERS", "list at least one of: "+strings.Join(ProviderIDs, ", "))
		}
		seen := map[string]bool{}
		for _, id := range ids {
			if !contains(ProviderIDs, id) {
				bad("RH_AUTH_PROVIDERS", fmt.Sprintf("%q is not supported (use %s)", id, strings.Join(ProviderIDs, ", ")))
				continue
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			k := func(f string) string { return "RH_AUTH_" + strings.ToUpper(id) + "_" + f }
			pc := ProviderConfig{ID: id, ClientID: get(k("CLIENT_ID")), ClientSecret: get(k("CLIENT_SECRET")),
				ClientSecretFile: get(k("CLIENT_SECRET_FILE")), Scopes: strings.Fields(get(k("SCOPES"))),
				Tenant: get(k("TENANT")), AllowedTenants: splitList(strings.ToLower(get(k("ALLOWED_TENANTS")))), TrustEmail: get(k("TRUST_EMAIL")) == "true", Issuer: get(k("ISSUER")),
				DisplayName: get(k("NAME")), TeamID: get(k("TEAM_ID")), KeyID: get(k("KEY_ID")), PrivateKeyFile: get(k("PRIVATE_KEY_FILE"))}
			if pc.ClientID == "" {
				bad(k("CLIENT_ID"), "required for provider "+id)
			}
			switch id {
			case "apple":
				if pc.TeamID == "" || pc.KeyID == "" || pc.PrivateKeyFile == "" {
					bad(k("PRIVATE_KEY_FILE"), "apple needs TEAM_ID, KEY_ID and PRIVATE_KEY_FILE")
				}
			default:
				if pc.ClientSecret == "" && pc.ClientSecretFile == "" {
					bad(k("CLIENT_SECRET"), "set it or "+k("CLIENT_SECRET_FILE"))
				}
			}
			if id == "entra" {
				switch strings.ToLower(pc.Tenant) {
				case "":
					bad(k("TENANT"), "required: your tenant ID (or organizations/common together with "+k("ALLOWED_TENANTS")+")")
				case "consumers":
					bad(k("TENANT"), "consumers (personal Microsoft accounts) is not supported; use the google/apple/oidc providers for public sign-in")
				case "organizations", "common":
					if len(pc.AllowedTenants) == 0 {
						bad(k("ALLOWED_TENANTS"), "required for multi-tenant: otherwise an admin of ANY Microsoft tenant could sign in")
					}
				}
			}
			if id == "oidc" {
				if _, err := parseHTTPURL(pc.Issuer, false); err != nil {
					bad(k("ISSUER"), err.Error())
				}
			}
			c.Providers = append(c.Providers, pc)
		}
	case "proxy":
		if get("RH_TRUSTED_PROXIES") == "" {
			bad("RH_TRUSTED_PROXIES", "required when RH_AUTH_MODE=proxy (identity headers are only trusted from these networks)")
		}
		if c.ProxySecret == "" {
			bad("RH_PROXY_SECRET", "required when RH_AUTH_MODE=proxy: configure the proxy to send it in X-RemoteHound-Proxy-Secret (generate with: remotehound gen-secret); a trusted network alone admits anything else on it")
		}
	case "dev":
		if !c.Development() {
			bad("RH_AUTH_MODE", "dev is only allowed with RH_ENV=development")
		}
		if host, _, _ := net.SplitHostPort(c.HTTPAddr); !isLoopback(host) {
			bad("RH_AUTH_MODE", "dev requires RH_HTTP_ADDR on a loopback address, e.g. 127.0.0.1:8080")
		}
	default:
		bad("RH_AUTH_MODE", "must be oidc, proxy or dev")
	}

	for _, raw := range splitList(get("RH_TRUSTED_PROXIES")) {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			bad("RH_TRUSTED_PROXIES", fmt.Sprintf("%q is not a CIDR", raw))
			continue
		}
		c.TrustedProxies = append(c.TrustedProxies, p)
	}

	if c.SecretKey == "" && c.SecretKeyFile == "" && !c.Development() {
		bad("RH_SECRET_KEY", "set it or RH_SECRET_KEY_FILE (generate with: remotehound gen-secret)")
	}
	if c.GuacJSONSecret == "" && c.GuacJSONSecretFile == "" && !c.Development() {
		bad("RH_GUAC_JSON_SECRET", "set it or RH_GUAC_JSON_SECRET_FILE (must equal guacamole's JSON_SECRET_KEY)")
	}

	if len(errs) > 0 {
		sort.Strings(errs)
		return nil, errors.New("invalid configuration:\n  " + strings.Join(errs, "\n  "))
	}
	return c, nil
}

// ControlConfig is the rh-control helper's configuration (`remotehound control`).
// It deliberately reads only its own keys: the helper holds the Docker socket
// and must not need — or be able to read — RemoteHound's master key.
type ControlConfig struct {
	Env          string
	Listen       string
	DockerSocket string
	Token        string
	TokenFile    string
	LogLevel     string
}

// LoadControl reads and validates the helper's environment.
func LoadControl(lookup func(string) (string, bool)) (*ControlConfig, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	get := func(name string) string {
		if v, ok := lookup(name); ok {
			return strings.TrimSpace(v)
		}
		for _, k := range Keys {
			if k.Name == name {
				return k.Default
			}
		}
		return ""
	}
	c := &ControlConfig{Env: get("RH_ENV"), Listen: get("RH_CONTROL_LISTEN"), DockerSocket: get("RH_CONTROL_DOCKER_SOCKET"),
		Token: get("RH_CONTROL_TOKEN"), TokenFile: get("RH_CONTROL_TOKEN_FILE"), LogLevel: strings.ToUpper(get("RH_LOG_LEVEL"))}
	var errs []string
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		errs = append(errs, "RH_CONTROL_LISTEN: must be host:port or :port")
	}
	if !strings.HasPrefix(c.DockerSocket, "/") {
		errs = append(errs, "RH_CONTROL_DOCKER_SOCKET: must be an absolute path")
	}
	if c.Token == "" && c.TokenFile == "" {
		errs = append(errs, "RH_CONTROL_TOKEN: required (or RH_CONTROL_TOKEN_FILE) — the helper refuses to run unauthenticated")
	}
	switch c.LogLevel {
	case "DEBUG", "INFO", "WARN", "ERROR":
	default:
		errs = append(errs, "RH_LOG_LEVEL: must be DEBUG, INFO, WARN or ERROR")
	}
	if len(errs) > 0 {
		return nil, errors.New("invalid configuration:\n  " + strings.Join(errs, "\n  "))
	}
	return c, nil
}

// FirewallConfig is the rh-firewall helper's configuration (`remotehound
// firewall`, ADR-0006). Like rh-control it reads only its own keys. Profiles
// and the always-allow list stay as strings here; internal/firewall parses
// and validates them (config must not import feature packages).
type FirewallConfig struct {
	Env         string
	Listen      string
	AllowFrom   string
	KnockPorts  string
	Profiles    string
	AlwaysAllow string
	Mode        string
	NFT         string
	Token       string
	TokenFile   string
	LogLevel    string
}

// LoadFirewall reads and validates the helper's environment.
func LoadFirewall(lookup func(string) (string, bool)) (*FirewallConfig, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	get := func(name string) string {
		if v, ok := lookup(name); ok {
			return strings.TrimSpace(v)
		}
		for _, k := range Keys {
			if k.Name == name {
				return k.Default
			}
		}
		return ""
	}
	c := &FirewallConfig{Env: get("RH_ENV"), Listen: get("RH_FIREWALL_LISTEN"), AllowFrom: get("RH_FIREWALL_ALLOW_FROM"), KnockPorts: get("RH_FIREWALL_KNOCK_PORTS"), Profiles: get("RH_FIREWALL_PROFILES"),
		AlwaysAllow: get("RH_FIREWALL_ALWAYS_ALLOW"), Mode: get("RH_FIREWALL_MODE"), NFT: get("RH_FIREWALL_NFT"),
		Token: get("RH_FIREWALL_TOKEN"), TokenFile: get("RH_FIREWALL_TOKEN_FILE"), LogLevel: strings.ToUpper(get("RH_LOG_LEVEL"))}
	var errs []string
	// The helper shares the host's network namespace: a wildcard listener
	// would put its API on every host interface, including the public one.
	if host, _, err := net.SplitHostPort(c.Listen); err != nil {
		errs = append(errs, "RH_FIREWALL_LISTEN: must be ip:port")
	} else if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() || !(ip.IsPrivate() || ip.IsLoopback()) {
		errs = append(errs, "RH_FIREWALL_LISTEN: must be a specific private or loopback IP address (e.g. 172.29.0.1:9092), never 0.0.0.0, ::, a public address or a host name")
	}
	for _, f := range strings.Split(c.AllowFrom, ",") {
		if f = strings.TrimSpace(f); f != "" && net.ParseIP(f) == nil {
			errs = append(errs, "RH_FIREWALL_ALLOW_FROM: "+f+" is not an IP address")
		}
	}
	if c.Mode != "monitor" && c.Mode != "enforce" {
		errs = append(errs, "RH_FIREWALL_MODE: must be monitor or enforce")
	}
	if !strings.HasPrefix(c.NFT, "/") {
		errs = append(errs, "RH_FIREWALL_NFT: must be an absolute path")
	}
	if c.Token == "" && c.TokenFile == "" {
		errs = append(errs, "RH_FIREWALL_TOKEN: required (or RH_FIREWALL_TOKEN_FILE) — the helper refuses to run unauthenticated")
	}
	switch c.LogLevel {
	case "DEBUG", "INFO", "WARN", "ERROR":
	default:
		errs = append(errs, "RH_LOG_LEVEL: must be DEBUG, INFO, WARN or ERROR")
	}
	if len(errs) > 0 {
		return nil, errors.New("invalid configuration:\n  " + strings.Join(errs, "\n  "))
	}
	return c, nil
}

// LoadFirewallRender reads the helper's environment for `firewall-render`,
// which only prints the boot table and so needs no token.
func LoadFirewallRender() (*FirewallConfig, error) {
	return LoadFirewall(func(k string) (string, bool) {
		if k == "RH_FIREWALL_TOKEN" {
			return "render-needs-no-token", true
		}
		return os.LookupEnv(k)
	})
}

// LoopbackAddr reports whether a host:port listen address binds only the
// loopback interface (":9090" and "0.0.0.0:9090" bind every interface).
func LoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func parseHTTPURL(raw string, allowHTTP bool) (*url.URL, error) {
	if raw == "" {
		return nil, errors.New("required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, errors.New("must be an absolute URL")
	}
	if u.Scheme != "https" && !(allowHTTP && u.Scheme == "http") {
		return nil, errors.New("must use https")
	}
	return u, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Markdown renders Keys as a documentation table (secrets show no default).
func Markdown() string {
	var b strings.Builder
	b.WriteString("| Variable | Default | Required | Description |\n|---|---|---|---|\n")
	for _, k := range Keys {
		def := k.Default
		if k.Secret {
			def = "*(secret)*"
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | %s | %s |\n", k.Name, def, k.Required, k.Help)
	}
	return b.String()
}
