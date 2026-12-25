// Package setup is the first-run wizard behind `remotehound setup`: a few
// questions, then a ready bundle directory (.env with fresh secrets, compose.yml,
// Caddyfile, the Guacamole build context) that `docker compose up -d --wait`
// starts. The bundle files come from the binary itself (package deploy), so a new
// install needs no git clone and always matches the image's version.
//
// Contract:
//   - Nothing is written until every answer is in and the result passes the
//     server's own configuration check (config.Load with the bundle's compose
//     environment), so a half-answered run leaves no .env behind.
//   - An existing .env is never replaced without Force; the bundle files are
//     written when missing, left alone when unchanged, and written as
//     <name>.new when the operator edited them.
//   - .env is created 0600 through a temp file and rename.
//   - Secrets typed in are read with echo off where the terminal allows it.
package setup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/deploy"
	"github.com/jchirayath/remotehound/internal/core/config"
	"github.com/jchirayath/remotehound/internal/core/secrets"
)

// Answers are what the wizard asks. Fields given beforehand (flags) are not asked.
type Answers struct {
	Domain       string
	Admin        string
	Provider     string // google | entra | github | oidc
	ClientID     string
	ClientSecret string
	Tenant       string // entra
	TrustEmail   string // entra, one tenant: "yes" | "no" (asked; required with NonInteractive)
	Issuer       string // oidc
	IssuerName   string // oidc
	SSHPort      string
	SMTPHost     string // empty = no e-mail alerts
	SMTPPort     string
	SMTPUser     string
	SMTPPassword string
	SMTPFrom     string
}

// Options configure one run.
type Options struct {
	Dir            string
	In             io.Reader
	Out            io.Writer
	Answers        Answers
	NonInteractive bool // fail instead of asking for a missing answer
	Force          bool // replace an existing .env
	Version        string
	// HideInput turns terminal echo off for a secret; nil or an error = echo stays on.
	HideInput func() (restore func(), err error)
	// LookupHost resolves the domain (default: the system resolver, 5 s).
	LookupHost func(ctx context.Context, host string) ([]string, error)
}

// Providers the wizard sets up; Apple and Facebook need more than a client ID
// and secret and are added in .env afterwards (docs/AUTH_PROVIDERS.md).
var Providers = []struct{ ID, Name, Guide string }{
	{"google", "Google", "Google Cloud console → APIs & Services → Credentials → Create credentials → OAuth client ID.\n" +
		"  Application type: Web application. Authorized redirect URI:"},
	{"entra", "Microsoft Entra ID (Microsoft 365 / Azure AD)", "Entra admin center → App registrations → New registration. Platform: Web. Redirect URI:"},
	{"github", "GitHub", "GitHub → Settings → Developer settings → OAuth Apps → New OAuth App. Authorization callback URL:"},
	{"oidc", "Another OpenID Connect provider (Okta, Keycloak, Authentik, Auth0…)", "In your provider, create a confidential web client with the redirect URI:"},
}

var (
	hostRE   = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)
	emailRE  = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	semver   = regexp.MustCompile(`^v?\d+\.\d+\.\d+$`)
	plainRE  = regexp.MustCompile(`^[A-Za-z0-9._@:/,+=-]*$`)
	tenantRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$|^(organizations|common|consumers)$`)
	envRef   = regexp.MustCompile(`\$\{([A-Z0-9_]+)(:-([^}]*))?\}`)
)

type run struct {
	Options
	br *bufio.Reader
}

// Run asks what is missing, checks it, and writes the bundle into o.Dir.
func Run(ctx context.Context, o Options) error {
	if o.LookupHost == nil {
		o.LookupHost = func(ctx context.Context, host string) ([]string, error) {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			return net.DefaultResolver.LookupHost(ctx, host)
		}
	}
	r := &run{Options: o, br: bufio.NewReader(o.In)}
	envPath := filepath.Join(o.Dir, ".env")
	// A directory or file someone else can change would hand them the
	// configuration (and, through compose, the host): refuse it.
	check := []string{o.Dir, envPath, filepath.Join(o.Dir, "guacamole"), filepath.Join(o.Dir, "guacamole", "clipboard")}
	for _, f := range deploy.BundleFiles {
		check = append(check, filepath.Join(o.Dir, filepath.FromSlash(f)))
	}
	for _, p := range check {
		if err := ownedByCaller(p); err != nil {
			return err
		}
	}
	if _, err := os.Stat(envPath); err == nil && !o.Force {
		r.say("Reusing the existing .env in this directory as it is (run with --force to start over). Refreshing the bundle files.")
		if err := r.writeBundle(); err != nil {
			return err
		}
		r.say("\nStart or update it:  docker compose up -d --wait")
		return nil
	}
	env, err := r.ask(ctx)
	if err != nil {
		return err
	}
	text := Render(envTemplate(), env)
	if err := Validate(text); err != nil {
		return fmt.Errorf("the answers do not make a working configuration: %w", err)
	}
	if err := writeAtomic(envPath, []byte(text), 0o600); err != nil {
		return err
	}
	r.say("Wrote .env (readable only by you; it holds the secrets — back it up).")
	if err := r.writeBundle(); err != nil {
		return err
	}
	a := r.Answers
	r.say("\nNext:")
	r.say("  1. Make sure TCP 80, 443 and " + a.SSHPort + " reach this machine (cloud firewall / router).")
	r.say("  2. Start it:  docker compose up -d --wait   (the first start builds Guacamole: a few minutes)")
	r.say("  3. Open https://" + a.Domain + " and sign in with " + providerName(a.Provider) + " as " + a.Admin + ".")
	r.say("     The Overview's checklist walks you through enrolling the first device.")
	return nil
}

func (r *run) say(s string) { _, _ = io.WriteString(r.Out, s+"\n") }

// line asks one question; def is used for an empty answer.
func (r *run) line(prompt, def string, hide bool) (string, error) {
	if r.NonInteractive {
		if def != "" {
			return def, nil
		}
		return "", fmt.Errorf("%s: missing (non-interactive)", strings.TrimSuffix(prompt, "?"))
	}
	p := prompt
	if def != "" {
		p += " [" + def + "]"
	}
	_, _ = fmt.Fprint(r.Out, p+" ")
	if hide && r.HideInput != nil {
		if restore, err := r.HideInput(); err == nil {
			defer func() { restore(); r.say("") }()
		}
	}
	s, err := r.br.ReadString('\n')
	if err != nil && (s == "" || !errors.Is(err, io.EOF)) {
		return "", errors.New("setup ended before every question was answered")
	}
	if s = strings.TrimSpace(s); s == "" {
		s = def
	}
	return s, nil
}

// until asks until check passes (interactive) or fails once (non-interactive).
func (r *run) until(field *string, prompt, def string, hide bool, check func(string) (string, error)) error {
	have := *field
	for {
		v := have
		if v == "" {
			var err error
			if v, err = r.line(prompt, def, hide); err != nil {
				return err
			}
		}
		have = ""
		out, err := check(v)
		if err == nil {
			*field = out
			return nil
		}
		if r.NonInteractive {
			return fmt.Errorf("%s %w", strings.TrimSuffix(prompt, "?"), err)
		}
		r.say("  " + err.Error())
	}
}

func required(v string) (string, error) {
	if v == "" || strings.ContainsAny(v, "\r\n'") {
		return "", errors.New("is needed, and cannot contain a single quote (') — use the *_FILE setting in .env for such a value.")
	}
	return v, nil
}

// envValue writes v so compose reads it back unchanged: bare when it is plain,
// else single-quoted (compose expands $ and ends a value at " #" in bare
// values, and reads a leading quote as quoting). required refuses a single
// quote, so a quoted value cannot be closed early.
func envValue(v string) string {
	if plainRE.MatchString(v) {
		return v
	}
	return "'" + v + "'"
}

func (r *run) ask(ctx context.Context) (map[string]string, error) {
	a := &r.Answers
	r.say("RemoteHound setup — a few questions, then the service is ready to start.\n")
	if err := r.until(&a.Domain, "Domain name for the console (e.g. remote.example.com)?", "", false, func(v string) (string, error) {
		v = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(v), "https://"), "http://"), "/")
		if !hostRE.MatchString(v) {
			return "", errors.New("must be a DNS name like remote.example.com (no port or path).")
		}
		return v, nil
	}); err != nil {
		return nil, err
	}
	r.checkDNS(ctx, a.Domain)
	if err := r.until(&a.Admin, "Your e-mail address (you become the first admin)?", "", false, func(v string) (string, error) {
		if !emailRE.MatchString(v) {
			return "", errors.New("must be an e-mail address the sign-in provider confirms for you.")
		}
		if strings.Contains(v, "'") { // the env file single-quotes such a value; a quote inside would end it early
			return "", errors.New("cannot contain a single quote (') here — set RH_BOOTSTRAP_ADMIN yourself after setup (docs/CONFIG.md).")
		}
		return strings.ToLower(v), nil
	}); err != nil {
		return nil, err
	}
	if a.Provider == "" && !r.NonInteractive {
		r.say("\nHow will people sign in?")
		for i, p := range Providers {
			r.say(fmt.Sprintf("  %d. %s", i+1, p.Name))
		}
		r.say("  (Apple, Facebook or several providers: pick one now, add the others in .env — docs/AUTH_PROVIDERS.md)")
	}
	if err := r.until(&a.Provider, "Choose 1-4?", "1", false, func(v string) (string, error) {
		for i, p := range Providers {
			if v == strconv.Itoa(i+1) || strings.EqualFold(v, p.ID) {
				return p.ID, nil
			}
		}
		return "", errors.New("pick a number from the list.")
	}); err != nil {
		return nil, err
	}
	env := map[string]string{"RH_DOMAIN": a.Domain, "RH_PUBLIC_URL": "https://" + a.Domain, "RH_AUTH_MODE": "oauth",
		"RH_AUTH_PROVIDERS": a.Provider, "RH_BOOTSTRAP_ADMIN": a.Admin}
	if !r.NonInteractive {
		for _, p := range Providers {
			if p.ID == a.Provider {
				r.say("\n" + p.Guide)
			}
		}
		r.say("    https://" + a.Domain + "/auth/callback/" + a.Provider)
		r.say("  Then copy its client ID and secret here.\n")
	}
	pfx := "RH_AUTH_" + strings.ToUpper(a.Provider) + "_"
	switch a.Provider {
	case "entra":
		if err := r.until(&a.Tenant, "Directory (tenant) ID?", "", false, func(v string) (string, error) {
			if !tenantRE.MatchString(v) {
				return "", errors.New("is the GUID on the app's Overview page (or organizations / common).")
			}
			return strings.ToLower(v), nil
		}); err != nil {
			return nil, err
		}
		env[pfx+"TENANT"] = a.Tenant
		if strings.Contains(a.Tenant, "-") { // one tenant: are its directory e-mails verified?
			if !r.NonInteractive && a.TrustEmail == "" {
				r.say("\nRemoteHound matches people by a verified e-mail (you, as first admin, included). Entra does not")
				r.say("mark e-mails verified, so for a tenant only your organization controls, RemoteHound can trust them.")
				r.say("Say no if guests or others can set an e-mail in this directory; then add people by role mapping.")
			}
			def := "yes"
			if r.NonInteractive {
				def = "" // a decision: --entra-trust-email yes|no, never assumed
			}
			if err := r.until(&a.TrustEmail, "Trust this tenant's e-mail addresses?", def, false, func(v string) (string, error) {
				switch strings.ToLower(v) {
				case "y", "yes", "true":
					return "yes", nil
				case "n", "no", "false":
					return "no", nil
				}
				return "", errors.New("answer yes or no.")
			}); err != nil {
				return nil, err
			}
			if a.TrustEmail == "yes" {
				env[pfx+"TRUST_EMAIL"] = "true"
				r.say("  Set RH_AUTH_ENTRA_TRUST_EMAIL=true.")
			}
		}
	case "oidc":
		if err := r.until(&a.Issuer, "Issuer URL (serves /.well-known/openid-configuration)?", "", false, func(v string) (string, error) {
			if !strings.HasPrefix(v, "https://") || strings.ContainsAny(v, " \t?#'\r\n") {
				return "", errors.New("must be an https:// URL.")
			}
			return strings.TrimRight(v, "/"), nil
		}); err != nil {
			return nil, err
		}
		if err := r.until(&a.IssuerName, "Name on the sign-in button?", "Company SSO", false, required); err != nil {
			return nil, err
		}
		env[pfx+"ISSUER"], env[pfx+"NAME"] = a.Issuer, a.IssuerName
	}
	if err := r.until(&a.ClientID, "Client ID?", "", false, required); err != nil {
		return nil, err
	}
	if err := r.until(&a.ClientSecret, "Client secret (not shown as you type)?", "", true, required); err != nil {
		return nil, err
	}
	env[pfx+"CLIENT_ID"], env[pfx+"CLIENT_SECRET"] = a.ClientID, a.ClientSecret
	if err := r.until(&a.SSHPort, "\nPort devices connect to?", "2222", false, func(v string) (string, error) {
		if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 65535 || n == 80 || n == 443 {
			return "", errors.New("must be a free TCP port (not 80 or 443).")
		}
		return v, nil
	}); err != nil {
		return nil, err
	}
	env["RH_SSH_PUBLISH"], env["RH_SSH_PUBLIC_PORT"] = a.SSHPort, a.SSHPort
	if err := r.askSMTP(env); err != nil {
		return nil, err
	}
	key, err1 := secrets.GenerateHex(32)
	guac, err2 := secrets.GenerateHex(16)
	if err1 != nil || err2 != nil {
		return nil, errors.New("no entropy available for the secrets")
	}
	env["RH_SECRET_KEY"], env["RH_GUAC_JSON_SECRET"] = key, guac
	env["REMOTEHOUND_VERSION"] = "latest"
	if semver.MatchString(r.Version) {
		env["REMOTEHOUND_VERSION"] = strings.TrimPrefix(r.Version, "v")
	}
	return env, nil
}

func (r *run) askSMTP(env map[string]string) error {
	a := &r.Answers
	if a.SMTPHost == "" {
		if r.NonInteractive {
			return nil
		}
		h, err := r.line("E-mail alerts to admins: SMTP server (Enter to skip; add it later in .env)?", "", false)
		if err != nil || h == "" {
			return err
		}
		a.SMTPHost = h
	}
	if _, err := required(a.SMTPHost); err != nil || strings.ContainsAny(a.SMTPHost, " /:") {
		return errors.New("SMTP server must be a host name")
	}
	if err := r.until(&a.SMTPPort, "SMTP port (587 STARTTLS, 465 TLS)?", "587", false, func(v string) (string, error) {
		if v != "587" && v != "465" {
			return "", errors.New("must be 587 or 465 (TLS is required).")
		}
		return v, nil
	}); err != nil {
		return err
	}
	if err := r.until(&a.SMTPUser, "SMTP user name?", "", false, required); err != nil {
		return err
	}
	if err := r.until(&a.SMTPPassword, "SMTP password (not shown)?", "", true, required); err != nil {
		return err
	}
	if err := r.until(&a.SMTPFrom, "From address?", "RemoteHound <"+a.SMTPUser+">", false, required); err != nil {
		return err
	}
	env["RH_SMTP_HOST"], env["RH_SMTP_PORT"], env["RH_SMTP_USER"] = a.SMTPHost, a.SMTPPort, a.SMTPUser
	env["RH_SMTP_PASSWORD"], env["RH_SMTP_FROM"] = a.SMTPPassword, a.SMTPFrom
	return nil
}

// checkDNS warns (never fails: DNS may be set up next) when the name does not
// resolve to a public address, because Caddy then cannot get a certificate.
func (r *run) checkDNS(ctx context.Context, host string) {
	addrs, err := r.LookupHost(ctx, host)
	if err != nil || len(addrs) == 0 {
		r.say("  Note: " + host + " does not resolve yet. Point an A/AAAA record at this server before starting,")
		r.say("  or the HTTPS certificate cannot be issued.")
		return
	}
	public := false
	for _, s := range addrs {
		if ip, err := netip.ParseAddr(s); err == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			public = true
		}
	}
	r.say("  " + host + " resolves to " + strings.Join(addrs, ", ") + ".")
	if !public {
		r.say("  Note: that is not a public address; the certificate needs the name reachable from the internet on port 80.")
	}
}

func providerName(id string) string {
	for _, p := range Providers {
		if p.ID == id {
			return strings.SplitN(p.Name, " (", 2)[0]
		}
	}
	return id
}

func envTemplate() string {
	b, err := deploy.Bundle.ReadFile(".env.example")
	if err != nil {
		panic("setup: .env.example not embedded: " + err.Error())
	}
	return string(b)
}

// Render fills the template: each key's first line ("KEY=…" or "# KEY=…") gets
// the value, keeping any trailing comment; keys not in the template are added
// at the end. Values are written bare (the compose env-file format: no quoting).
func Render(tmpl string, env map[string]string) string {
	done := map[string]bool{}
	lines := strings.Split(tmpl, "\n")
	for i, l := range lines {
		t := strings.TrimPrefix(l, "# ")
		k, rest, ok := strings.Cut(t, "=")
		if !ok || done[k] || strings.ContainsAny(k, " #") {
			continue
		}
		v, want := env[k]
		if !want {
			continue
		}
		done[k] = true
		comment := ""
		if j := strings.Index(rest, "  #"); j >= 0 {
			comment = "   " + strings.TrimSpace(rest[j:])
		}
		lines[i] = k + "=" + envValue(v) + comment
	}
	out := strings.Join(lines, "\n")
	var extra []string
	for k, v := range env {
		if !done[k] {
			extra = append(extra, k+"="+envValue(v))
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		out = strings.TrimRight(out, "\n") + "\n\n# ---- added by remotehound setup ----\n" + strings.Join(extra, "\n") + "\n"
	}
	return out
}

// ParseEnv reads KEY=value lines the way compose's env_file does for the values
// setup writes: bare (an inline " #" comment dropped) or single-quoted
// (literal); comments and blank lines are skipped.
func ParseEnv(text string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		if strings.HasPrefix(v, "'") {
			if j := strings.Index(v[1:], "'"); j >= 0 {
				m[strings.TrimSpace(k)] = v[1 : 1+j]
				continue
			}
		}
		if j := strings.Index(v, " #"); j >= 0 {
			v = v[:j]
		}
		m[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return m
}

// ComposeEnv returns the environment compose.yml gives the remotehound
// service, with ${VAR:-default} filled from env.
func ComposeEnv(compose string, env map[string]string) map[string]string {
	out := map[string]string{}
	indent := func(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }
	in, inEnv := false, false
	for _, l := range strings.Split(compose, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		switch n := indent(l); {
		case n <= 2:
			in, inEnv = l == "  remotehound:", false
			continue
		case !in:
			continue
		case n == 4:
			inEnv = t == "environment:"
			continue
		case !inEnv || n != 6:
			continue
		}
		k, v, ok := strings.Cut(t, ":")
		if !ok {
			continue
		}
		if j := strings.Index(v, " #"); j >= 0 {
			v = v[:j]
		}
		v = strings.Trim(strings.TrimSpace(v), `"`)
		out[k] = envRef.ReplaceAllStringFunc(v, func(m string) string {
			p := envRef.FindStringSubmatch(m)
			if x := env[p[1]]; x != "" {
				return x
			}
			return p[3]
		})
	}
	return out
}

// Validate runs the server's own configuration check on an .env text, with the
// environment compose.yml adds, so setup never writes a file the server refuses.
func Validate(envText string) error {
	compose, err := deploy.Bundle.ReadFile("compose.yml")
	if err != nil {
		return err
	}
	env := ParseEnv(envText)
	for k, v := range ComposeEnv(string(compose), env) {
		env[k] = v
	}
	_, err = config.Load(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	return err
}

func (r *run) writeBundle() error {
	for _, name := range deploy.BundleFiles {
		want, err := fs.ReadFile(deploy.Bundle, name)
		if err != nil {
			return err
		}
		p := filepath.Join(r.Dir, filepath.FromSlash(name))
		have, err := os.ReadFile(p) // #nosec G304 -- a fixed name under the operator's bundle directory
		switch {
		case err == nil && string(have) == string(want):
			continue
		case err == nil:
			if err := writeAtomic(p+".new", want, 0o644); err != nil {
				return err
			}
			r.say("  " + name + " was changed by hand: kept it, wrote this version's copy as " + name + ".new to compare.")
		case errors.Is(err, fs.ErrNotExist):
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { // #nosec G301 -- compose files are not secret
				return err
			}
			if err := writeAtomic(p, want, 0o644); err != nil {
				return err
			}
		default:
			return err
		}
	}
	r.say("Bundle files (compose.yml, Caddyfile, guacamole/ …) are in place next to .env.")
	return nil
}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".setup-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
