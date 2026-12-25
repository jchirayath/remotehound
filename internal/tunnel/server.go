// Package tunnel is the embedded SSH server devices dial with `ssh -R`
// (ADR-0002, docs/specs/CLIENT_PROTOCOL.md).
//
// Policy, enforced here and nowhere else:
//   - Authentication: public key only. The SSH username is the device ID and
//     the key must equal the one stored at enrollment (constant-time compare).
//     Disabled or unknown devices are refused.
//   - Allowed: "tcpip-forward" for ports that are the device's declared
//     services (the port is the service identity — the server binds its own
//     internal port), "cancel-tcpip-forward", keepalives, and ONE "session"
//     channel running exactly `agent v1 …` or `agent v2 … tasks=<level>`.
//   - Device tasks (ADR-0007), the only server-to-device request: the control
//     line `task <run-id>` to a live agent v2 tunnel whose level is not off,
//     and the separate `<device ID>+task` login (task-fetch v1 / task-result
//     v1 for this device's own runs only). Its policy is in tasks.go.
//   - Certificate sign-in (ADR-0012): the separate `<device ID>+login` login
//     (login-ca v1 enable|disable for this device's own CA only). Its policy
//     is in login.go.
//   - Refused: shell, pty, X11, agent forwarding, env, subsystems, any other
//     exec, and every "direct-tcpip" (local forward) — a device key can never
//     be used to reach anything on the server side.
//   - Terminal access (ADR-0020 §4): the separate `<user ID>+jump` login is a
//     PERSON's (admin) SSH key, never a device's, and may open only
//     "direct-tcpip" to an approved service of a device. Its policy is in
//     jump.go.
//   - One live connection per device: a new login replaces the old one, which
//     heals half-open sessions after NAT/network changes.
//
// Script-free enrollment (ADR-0005), enforced here too:
//   - A username that is an enrollment code logs in through the Enroller (the
//     same wrong-code limiter as HTTP): attended codes with "none" only,
//     persistent codes with an ed25519 or RSA (≥ 2048-bit) "publickey" only
//     (RSA for OS X 10.9–10.10, whose OpenSSH 6.2 is built without ECC). "none"
//     is refused for every other username.
//   - A code login is no device until it sends `hello v1 …` (or a bare shell
//     request) within helloTimeout; every global request is held
//     (at most maxHeldForwards) and answered in order once the device exists.
//   - Manual devices (ssh-manual, ssh-attended) may run `hello v1 …` or ask for
//     a shell (answered as hello, no shell runs) — never `agent v1`; script
//     devices the reverse. Attended devices never log in again.
//   - A manual device's -R for a conventional port (22, 3389, 5900) it has not
//     declared yet is declared, then bound (the typed equivalent of the
//     watchdog's services= fact). Any other undeclared port is refused.
//
// Making a typed device permanent without HTTPS, enforced here too:
//   - Username `<device ID>+install` logs in with that device's key (same
//     checks as a device login). It is never registered as the device's
//     tunnel, so it cannot replace a live one; one per device at a time. It
//     may open ONE session and run ONE command: `install v1` (the install
//     script from the Enroller, which refuses all but ssh-manual macOS/Linux
//     devices) or `rekey v1 <ssh-ed25519|ssh-rsa key>` (the Enroller
//     binds the script's fresh root-owned key in place of the typed one, only
//     after the fetch). Every global request, other channel and other command
//     is refused; the connection ends after the answer or installTimeout.
//   - A manual device may send `agent v1` (the watchdog) only after that
//     rekey; Hooks.PromoteTyped then makes it a script device.
package tunnel

import (
	"bufio"
	"container/list"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/model"
)

// Facts are what a device reports in its `agent v1 …` command.
type Facts struct {
	OS            string
	ClientVersion string
	Hostname      string
	Services      []model.Service // kind + remote port only
	// Extra and ExtraReported: an `agent v2` line's svc= (ADR-0020,
	// CLIENT_PROTOCOL §14.2): Kind, RemotePort (the identity), TargetHost
	// and TargetPort of each valid entry. ExtraReported is false when the
	// line had no svc= (an older client), which must change nothing.
	Extra         []model.Service
	ExtraReported bool
	// Macs only (older-Mac command, macOS watchdog): hw.model, the account
	// signed in at the screen, and sw_vers -productVersion.
	Model, ConsoleUser, OSVersion string
	// Product and Serial: the machine's product name ("Mac Studio (2025)",
	// "Dell Inc. XPS 13 9310") and serial number, from macOS and Linux
	// watchdogs (protocol section 4, client 9). Placeholders are dropped here.
	Product, Serial string
	// Protocol is the agent line's version (1 or 2; 0 for a typed hello).
	// TaskLevel is what an `agent v2` line reported (ADR-0007): "off" for
	// v1, hello, and any value that is not a level.
	Protocol  int
	TaskLevel string
	// LoginAccount is the account an `agent v2` line says accepts this
	// server's certificates (ADR-0012); "" = none. Never root.
	LoginAccount string
	// UpdateKeys is an `agent v2` line's updates=: "off", "none" or the IDs of
	// the keys the device checks client updates with (ADR-0013).
	UpdateKeys string
}

// Hooks is how the tunnel server reads and updates the device registry.
// Implemented by internal/device; faked in tests.
type Hooks interface {
	// Device returns a snapshot of the device or nil.
	Device(id string) *model.Device
	// AllocatePort returns the stable internal port for (device, service key),
	// assigning and persisting one from the range if needed. avoid lists ports
	// that just failed to bind.
	AllocatePort(deviceID, key string, avoid []int) (int, error)
	// Connected / Disconnected update presence facts (last seen, IP, version).
	Connected(deviceID, remoteIP string, f Facts)
	Disconnected(deviceID, reason string) // reason: why the tunnel closed
	// SessionOpened / SessionClosed record a remote-desktop connection through a
	// tunnel listener. SessionOpened returns a session ID ("" to skip recording,
	// e.g. probes).
	SessionOpened(deviceID, kind, clientAddr string) string
	SessionClosed(sessionID string, bytesIn, bytesOut int64)
	// ClientLog stores the device's piped log tail.
	ClientLog(deviceID string, lines []string)
	// AddService declares a conventional service (kind at its default port)
	// on a typed device that forwards it before the registry has it — the
	// typed equivalent of the watchdog's services= fact (ADR-0005).
	AddService(deviceID, kind string, remotePort int) error
	// PromoteTyped makes an ssh-manual device a script device when its
	// watchdog first logs in. keyFP is the SHA256 fingerprint of the key this
	// connection authenticated with: it must be the key the install rekey
	// bound. An error refuses that `agent v1`.
	PromoteTyped(deviceID, keyFP string) error
}

// Enroller lets a person enroll by typing an ssh command whose username is an
// enrollment code (ADR-0005). Implemented by internal/enroll; faked in tests.
type Enroller interface {
	// CodeLogin checks code for a login from ip without consuming it. A wrong
	// code counts against the shared wrong-code limiter; false also when the
	// code is used, expired or the caller is throttled.
	CodeLogin(code, ip string) (CodeInfo, bool)
	// RedeemSSH consumes the code and creates the device. The error's message
	// is shown to the person in their terminal.
	RedeemSSH(enrollmentID string, r SSHEnrollment) (Redeemed, error)
	// InstallScript renders the install script for an ssh-manual device and
	// records that it was fetched. The error's message is shown to the person.
	InstallScript(deviceID string) (string, error)
	// RekeyInstall binds key (allowed type, checked here) to a device that
	// fetched its install script, retiring its typed key.
	RekeyInstall(deviceID string, key ssh.PublicKey) error
}

// CodeInfo is an open enrollment code as a login sees it.
type CodeInfo struct {
	EnrollmentID string
	Mode         string // model.EnrollModeAttended | model.EnrollModePersistent
}

// SSHEnrollment is what a code login reported before the device exists.
type SSHEnrollment struct {
	IP        string
	Banner    string // the client's SSH version string
	PublicKey string // authorized_keys line (persistent codes); "" for attended
	Facts     Facts  // from hello, with Services taken from the held -R requests
}

// Redeemed is the device a code login created.
type Redeemed struct {
	DeviceID, DeviceName string
	// Reconnect is the command for the next login without a code ("" for attended).
	Reconnect string
	// Install makes the device permanent over SSH ("" when it cannot be).
	Install string
}

// Config for the server.
type Config struct {
	ListenAddr  string
	BindHost    string // where tunnel listeners bind (internal network)
	HostKeyPath string // ed25519
	// RSAHostKeyPath is the RSA host key for clients without ed25519 or ECC
	// (OS X 10.9–10.10's OpenSSH 6.2). Default: ssh_host_rsa_key next to HostKeyPath.
	RSAHostKeyPath string
	Keepalive      time.Duration // default 30s
	Hooks          Hooks
	// OnAuthFailure, when set, is told the source address of every handshake
	// that ended without a login after a credential was refused (wrong key,
	// unknown device, refused enrollment code): the automatic bans' tunnel
	// signal. It only observes — it changes nothing about what a login may
	// do — and is not called for policy refusals of a correct key (disabled
	// or attended devices), timeouts, scans or a later successful key.
	// retryKey is non-empty only for the one benign shape a retry loop has —
	// exactly one refused attempt in the handshake, for the username of an
	// existing device (a watchdog with a stale key) — so the receiver may
	// count repeats of it once; every other failure has retryKey "" and must
	// always count.
	OnAuthFailure func(ip, retryKey string)
	// Admit, when set, is asked about every accepted connection's source
	// address before anything else (country rules, ADR-0014); false closes
	// the connection before the SSH handshake. It can only refuse: an
	// admitted connection meets every check that follows unchanged.
	Admit func(ip string) bool
}

// Server is the tunnel endpoint.
type Server struct {
	cfg     Config
	sshCfg  *ssh.ServerConfig
	hostKey ssh.Signer                   // ed25519
	rsaKey  ssh.Signer                   // RSA, for OpenSSH without ed25519/ECC (OS X 10.9–10.10)
	ln      atomic.Pointer[net.Listener] // set by Serve, read by Addr from other goroutines

	mu    sync.RWMutex
	conns map[string]*deviceConn // deviceID -> live connection
	gone  map[string]time.Time   // deviceID -> when its live tunnel was last removed (since start; cleared on reconnect)

	pending        *pending      // unauthenticated handshakes
	preauthTimeout time.Duration // pre-auth budget (tests shorten it)
	helloTimeout   time.Duration // a code login's budget to send hello (tests shorten it)
	enroller       atomic.Pointer[enrollerBox]

	codeMu     sync.Mutex
	codeLogins map[string]int // enrollment ID -> code logins waiting for hello
	codeTotal  int
	codeChecks map[string]int       // remote addr -> code lookups during its handshake
	keyFails   map[string]int       // remote addr -> keys refused during its handshake
	denied     map[string]*refusals // remote addr -> credentials refused during its handshake

	installTimeout time.Duration   // an install login's budget (tests shorten it)
	rekeyGrace     time.Duration   // how long an old-key tunnel may outlive an install rekey
	installing     map[string]bool // device ID -> an install login is open

	tasks       atomic.Pointer[tasksBox] // device tasks (ADR-0007); nil: task logins refused
	taskTimeout time.Duration            // a task login's budget (tests shorten it)
	taskLogins  map[string]bool          // device ID -> a task login is open
	taskStarts  map[string][]time.Time   // device ID -> task logins in the last minute

	loginCA      atomic.Pointer[loginCABox] // certificate sign-in (ADR-0012); nil: refused
	loginTimeout time.Duration              // a +login connection's budget (tests shorten it)
	loginLogins  map[string]bool            // device ID -> a +login connection is open
	loginStarts  map[string][]time.Time     // device ID -> +login connections in the last minute

	jump     atomic.Pointer[jumpBox]           // terminal access (ADR-0020 §4); nil: jump logins refused
	jumpMu   sync.Mutex                        //
	jumps    map[string]map[*jumpConn]struct{} // user ID -> open jump logins
	jumpTick time.Duration                     // how often an open jump login is checked again (tests shorten it)

	refusedLog refusedLog // rate limit for tunnel.refused lines (detection only)
}

type enrollerBox struct{ e Enroller }

// SetEnroller enables code logins (ADR-0005). Without one they are refused.
// A nil Enroller is ignored: once enabled, code logins stay enabled.
func (s *Server) SetEnroller(e Enroller) {
	if e != nil {
		s.enroller.Store(&enrollerBox{e})
	}
}

func (s *Server) getEnroller() Enroller {
	if b := s.enroller.Load(); b != nil {
		return b.e
	}
	return nil
}

const (
	installTimeout  = 30 * time.Second // an install login's whole budget
	rekeyGrace      = 10 * time.Minute // see closeAfterRekey
	helloTimeout    = 10 * time.Second
	maxHeldForwards = 8
)

// New loads or creates the host key and prepares the server.
func New(cfg Config) (*Server, error) {
	if cfg.Keepalive == 0 {
		cfg.Keepalive = 30 * time.Second
	}
	if cfg.RSAHostKeyPath == "" {
		cfg.RSAHostKeyPath = filepath.Join(filepath.Dir(cfg.HostKeyPath), "ssh_host_rsa_key")
	}
	signer, err := loadOrCreateHostKey(cfg.HostKeyPath, ssh.KeyAlgoED25519, newEd25519)
	if err != nil {
		return nil, err
	}
	legacy, err := loadOrCreateHostKey(cfg.RSAHostKeyPath, ssh.KeyAlgoRSA, newRSA)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, hostKey: signer, rsaKey: legacy, conns: map[string]*deviceConn{}, gone: map[string]time.Time{},
		pending: newPending(maxHandshakesPerClient, maxHandshakesPerIPv6Net, maxHandshakesTotal), preauthTimeout: preauthTimeout,
		helloTimeout: helloTimeout, codeLogins: map[string]int{}, codeChecks: map[string]int{}, keyFails: map[string]int{}, denied: map[string]*refusals{},
		installTimeout: installTimeout, rekeyGrace: rekeyGrace, installing: map[string]bool{},
		taskTimeout: taskTimeout, taskLogins: map[string]bool{}, taskStarts: map[string][]time.Time{},
		loginTimeout: loginTimeout, loginLogins: map[string]bool{}, loginStarts: map[string][]time.Time{},
		jumps: map[string]map[*jumpConn]struct{}{}, jumpTick: jumpTick}
	s.sshCfg = &ssh.ServerConfig{
		// No SHA-1 key exchange or MAC. Every client the bootstrap supports
		// (OpenSSH ≥ 7.4, incl. Windows 10's 7.7) offers curve25519-sha256 and
		// AES-GCM / chacha20 / hmac-sha2-*-etm. Apple's OpenSSH 6.2 (OS X
		// 10.9–10.10) has no ECC, so it gets diffie-hellman-group-exchange-sha256,
		// aes128-ctr (its first choice) and hmac-sha2-256(-etm), with the RSA host
		// key signed as ssh-rsa (SHA-1, the only RSA signature it knows; see
		// THREAT_MODEL S4b). Ciphers stay at the x/crypto defaults (no CBC/RC4);
		// strict-kex is added by x/crypto regardless.
		Config: ssh.Config{
			KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519, ssh.KeyExchangeECDHP256,
				ssh.KeyExchangeECDHP384, ssh.KeyExchangeECDHP521, ssh.KeyExchangeDH14SHA256, ssh.KeyExchangeDHGEXSHA256},
			MACs: []string{ssh.HMACSHA256ETM, ssh.HMACSHA512ETM, ssh.HMACSHA256, ssh.HMACSHA512},
		},
		// Only what DeviceKeyAllowed can admit, so server-sig-algs advertises
		// nothing the policy refuses. ssh-rsa (SHA-1) is for Apple's OpenSSH 6.2,
		// which has no rsa-sha2-*; x/crypto only takes it for RSA keys.
		PublicKeyAuthAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA},
		ServerVersion:           "SSH-2.0-RemoteHound",
		MaxAuthTries:            2,
		PublicKeyCallback:       s.checkKey,
		// "none" only for attended enrollment codes (authNone refuses the rest).
		// No password or keyboard-interactive: unset callbacks are refused.
		NoClientAuth:         true,
		NoClientAuthCallback: s.authNone,
		// Observes refusals for OnAuthFailure; decides nothing.
		AuthLogCallback: s.authLog,
	}
	s.sshCfg.AddHostKey(signer)
	s.sshCfg.AddHostKey(legacy)
	return s, nil
}

// HostKey returns the ed25519 host key (pinned by bootstrap scripts).
func (s *Server) HostKey() ssh.PublicKey { return s.hostKey.PublicKey() }

// LegacyHostKey returns the RSA host key (pinned by the older-Mac command).
func (s *Server) LegacyHostKey() ssh.PublicKey { return s.rsaKey.PublicKey() }

// KnownHostsLine renders the ed25519 line a client pins for host:port.
func (s *Server) KnownHostsLine(host string, port int) string {
	return knownHostsLine(host, port, s.hostKey.PublicKey())
}

// LegacyKnownHostsLine renders the RSA line for clients without ed25519 or ECC.
func (s *Server) LegacyKnownHostsLine(host string, port int) string {
	return knownHostsLine(host, port, s.rsaKey.PublicKey())
}

func knownHostsLine(host string, port int, key ssh.PublicKey) string {
	h := host
	if port != 22 {
		h = "[" + host + "]:" + strconv.Itoa(port)
	}
	return h + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func newEd25519() (any, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

func newRSA() (any, error) { return rsa.GenerateKey(rand.Reader, 3072) }

// minDeviceRSABits / maxDeviceRSABits bound RSA device keys (the older-Mac
// command makes 3072-bit keys); minHostRSABits is the smallest RSA host key
// served (one made here is 3072-bit; a restored or hand-placed one is checked).
const (
	minDeviceRSABits = 2048
	maxDeviceRSABits = 8192
	minHostRSABits   = 3072
)

// DeviceKeyAllowed is the device key policy: ed25519, or RSA of at least
// minDeviceRSABits for OS X 10.9–10.10, whose OpenSSH 6.2 has neither ed25519
// nor ECDSA (Apple builds it without ECC). Nothing else: no ECDSA, no DSA.
func DeviceKeyAllowed(key ssh.PublicKey) bool {
	switch key.Type() {
	case ssh.KeyAlgoED25519:
		return true
	case ssh.KeyAlgoRSA:
		ck, ok := key.(ssh.CryptoPublicKey)
		if !ok {
			return false
		}
		pk, ok := ck.CryptoPublicKey().(*rsa.PublicKey)
		return ok && pk.N.BitLen() >= minDeviceRSABits && pk.N.BitLen() <= maxDeviceRSABits
	}
	return false
}

// loadOrCreateHostKey reads the host key at path, or makes one with gen. A
// stored key of another type is refused (an ed25519 path holding an RSA key
// would be a configuration mistake, not a choice).
func loadOrCreateHostKey(path, wantType string, gen func() (any, error)) (ssh.Signer, error) {
	if b, err := os.ReadFile(path); err == nil { // #nosec G304 -- fixed path under the data dir
		k, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, err
		}
		if k.PublicKey().Type() != wantType {
			return nil, fmt.Errorf("host key %s is %s, want %s", filepath.Base(path), k.PublicKey().Type(), wantType)
		}
		if ck, ok := k.PublicKey().(ssh.CryptoPublicKey); ok {
			if pk, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok && pk.N.BitLen() < minHostRSABits {
				return nil, fmt.Errorf("host key %s is %d-bit RSA, want at least %d", filepath.Base(path), pk.N.BitLen(), minHostRSABits)
			}
		}
		return k, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	priv, err := gen()
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "remotehound host key")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

// errDenied: a refused credential (counts towards OnAuthFailure);
// errRefused: a correct key refused by policy (a disabled or attended
// device), which does not.
var (
	errDenied  = errors.New("denied")
	errRefused = errors.New("refused")
)

func authFail(meta ssh.ConnMetadata, reason string) (*ssh.Permissions, error) {
	logRefusal(meta, reason)
	return nil, errDenied
}

// authRefuse refuses a login whose key is right but whose device may not log
// in (disabled, attended): the same answer, but not a failure signal.
func authRefuse(meta ssh.ConnMetadata, reason string) (*ssh.Permissions, error) {
	logRefusal(meta, reason)
	return nil, errRefused
}

func logRefusal(meta ssh.ConnMetadata, reason string) {
	metrics.Default.Inc("remotehound_tunnel_auth_total", "Tunnel authentication attempts.", "outcome", "denied")
	logx.L().Warn("Tunnel login refused", logx.Event("tunnel.auth"), slog.String("app.outcome", "denied"),
		slog.String("app.reason", reason), slog.String("app.device.id", safeID(meta.User())), slog.String("client.address", hostOnly(meta.RemoteAddr())))
}

// authLog records that a handshake had a credential refused (errDenied), for
// OnAuthFailure. It never changes an authentication decision.
func (s *Server) authLog(meta ssh.ConnMetadata, _ string, err error) {
	if !errors.Is(err, errDenied) || s.cfg.OnAuthFailure == nil {
		return
	}
	s.codeMu.Lock()
	k := meta.RemoteAddr().String()
	r := s.denied[k]
	if r == nil && len(s.denied) < maxHandshakesTotal*2 { // bounded; live handshakes are capped below this
		r = &refusals{user: meta.User()}
		s.denied[k] = r
	}
	if r != nil { // an existing record is always updated, so it never keeps a stale n==1
		r.n++
		if meta.User() != r.user {
			r.mixed = true
		}
	}
	s.codeMu.Unlock()
}

// refusals counts one handshake's refused credentials.
type refusals struct {
	n     int
	user  string // the first refused username
	mixed bool   // more than one username was refused
}

// takeDenied forgets addr's refusals and returns them (nil: none).
func (s *Server) takeDenied(addr string) *refusals {
	s.codeMu.Lock()
	defer s.codeMu.Unlock()
	r := s.denied[addr]
	delete(s.denied, addr)
	return r
}

// retryKey is the device ID when r is a single refused login for an
// existing device (the benign retry-loop shape), else "".
func (s *Server) retryKey(r *refusals) string {
	if r.n != 1 || r.mixed || !idRe.MatchString(r.user) || s.cfg.Hooks.Device(r.user) == nil {
		return ""
	}
	return r.user
}

// codeUser returns the enrollment code a username spells, or "".
func codeUser(user string) string {
	c := strings.ToLower(user)
	if ids.ValidCode(c) {
		return c
	}
	return ""
}

// errNotNone is the quiet refusal of "none": OpenSSH tries it before every
// key login, so refusing it is routine, not an event.
var errNotNone = errors.New("none not allowed")

// authNone admits an attended enrollment code with the "none" method, and
// nothing else.
func (s *Server) authNone(meta ssh.ConnMetadata) (*ssh.Permissions, error) {
	code := codeUser(meta.User())
	e := s.getEnroller()
	if code == "" || e == nil {
		return nil, errNotNone
	}
	if !s.allowCodeCheck(meta) {
		return authFail(meta, "too many code checks on one connection")
	}
	ci, ok := e.CodeLogin(code, hostOnly(meta.RemoteAddr()))
	if !ok {
		return authFail(meta, "enrollment code refused")
	}
	if ci.Mode != model.EnrollModeAttended {
		return nil, errNotNone // a persistent code needs a key: the client tries publickey next
	}
	metrics.Default.Inc("remotehound_tunnel_auth_total", "Tunnel authentication attempts.", "outcome", "enrol_attended")
	return &ssh.Permissions{Extensions: map[string]string{"enrollment_id": ci.EnrollmentID}}, nil
}

// authCodeKey admits a persistent enrollment code with an ed25519 or RSA key
// (DeviceKeyAllowed). x/crypto
// verifies the signature before the login succeeds, so the key bound later is
// one the client holds.
func (s *Server) authCodeKey(meta ssh.ConnMetadata, code string, key ssh.PublicKey) (*ssh.Permissions, error) {
	e := s.getEnroller()
	if e == nil {
		return authFail(meta, "code logins disabled")
	}
	if !DeviceKeyAllowed(key) {
		return authFail(meta, "enrollment key is not ed25519 or RSA (2048+ bits)")
	}
	if !s.allowCodeCheck(meta) {
		return authFail(meta, "too many code checks on one connection")
	}
	ci, ok := e.CodeLogin(code, hostOnly(meta.RemoteAddr()))
	if !ok {
		return authFail(meta, "enrollment code refused")
	}
	if ci.Mode != model.EnrollModePersistent {
		return authFail(meta, "attended code offered a key")
	}
	metrics.Default.Inc("remotehound_tunnel_auth_total", "Tunnel authentication attempts.", "outcome", "enrol_key")
	return &ssh.Permissions{Extensions: map[string]string{"enrollment_id": ci.EnrollmentID,
		"public_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))}}, nil
}

// errTooManyKeys refuses a key once its connection used up maxKeyFailsPerConn.
var errTooManyKeys = errors.New("too many keys refused on this connection")

// checkKey is the PublicKeyCallback: authenticate, at most maxKeyFailsPerConn
// refused keys per connection (the key is not even looked up past that).
func (s *Server) checkKey(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	k := meta.RemoteAddr().String()
	s.codeMu.Lock()
	over := s.keyFails[k] >= maxKeyFailsPerConn
	s.codeMu.Unlock()
	if over {
		metrics.Default.Inc("remotehound_tunnel_auth_total", "Tunnel authentication attempts.", "outcome", "too_many_keys")
		return nil, errTooManyKeys
	}
	perms, err := s.authenticate(meta, key)
	if err != nil {
		s.codeMu.Lock()
		s.keyFails[k]++
		s.codeMu.Unlock()
	}
	return perms, err
}

func (s *Server) authenticate(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	id := meta.User()
	if code := codeUser(id); code != "" {
		return s.authCodeKey(meta, code, key)
	}
	if user, ok := strings.CutSuffix(id, jumpSuffix); ok {
		return s.authJump(meta, user, key) // a person, never a device (jump.go)
	}
	install, task, login := false, false, false
	if dev, ok := strings.CutSuffix(id, installSuffix); ok {
		if !idRe.MatchString(dev) {
			return authFail(meta, "malformed install login")
		}
		id, install = dev, true
	} else if dev, ok := strings.CutSuffix(id, taskSuffix); ok {
		if !idRe.MatchString(dev) {
			return authFail(meta, "malformed task login")
		}
		id, task = dev, true
	} else if dev, ok := strings.CutSuffix(id, loginSuffix); ok {
		if !idRe.MatchString(dev) {
			return authFail(meta, "malformed setup login")
		}
		id, login = dev, true
	}
	d := s.cfg.Hooks.Device(id)
	fail := func(reason string) (*ssh.Permissions, error) { return authFail(meta, reason) }
	if d == nil {
		return fail("unknown device")
	}
	if d.Status != model.DeviceActive || d.Transport == model.TransportAttended {
		// The stored public key is compared first: a matching public key gets
		// the policy refusal (not a failure signal); any other key is a
		// failure as usual. (This runs on the unsigned query, so it shows the
		// key matches, not that the client holds the private key.)
		stored, _, _, _, err := ssh.ParseAuthorizedKey([]byte(d.PublicKey))
		if err != nil || subtle.ConstantTimeCompare(stored.Marshal(), key.Marshal()) != 1 {
			return fail("key mismatch")
		}
		if d.Status != model.DeviceActive {
			return authRefuse(meta, "device "+d.Status)
		}
		return authRefuse(meta, "attended device: one session only")
	}
	stored, _, _, _, err := ssh.ParseAuthorizedKey([]byte(d.PublicKey))
	if err != nil {
		return fail("stored key unreadable")
	}
	if subtle.ConstantTimeCompare(stored.Marshal(), key.Marshal()) != 1 {
		return fail("key mismatch")
	}
	if task && d.Transport != model.TransportScript {
		return fail("task login from a device without a runner") // typed devices never run tasks (ADR-0007)
	}
	if login && d.Transport != model.TransportScript {
		return fail("certificate sign-in setup from a typed device") // ADR-0012
	}
	metrics.Default.Inc("remotehound_tunnel_auth_total", "Tunnel authentication attempts.", "outcome", "success")
	ext := map[string]string{"device_id": d.ID, "key_fp": ssh.FingerprintSHA256(key)}
	if install {
		ext["install"] = "1"
	}
	if task {
		ext["task"] = "1"
	}
	if login {
		ext["login"] = "1"
	}
	return &ssh.Permissions{Extensions: ext}, nil
}

// installSuffix marks the login that fetches a typed device's install script;
// taskSuffix the device task runner's login (ADR-0007, tasks.go); loginSuffix
// the one that sets up certificate sign-in (ADR-0012, login.go).
const (
	installSuffix = "+install"
	taskSuffix    = "+task"
	loginSuffix   = "+login"
)

var idRe = regexp.MustCompile(`^dev_[a-z0-9]{6,40}$`)

func safeID(s string) string {
	if idRe.MatchString(s) {
		return s
	}
	return "invalid"
}

func hostOnly(a net.Addr) string {
	if a == nil {
		return ""
	}
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return h
}

// Serve accepts device connections until ctx is canceled.
func (s *Server) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("ssh listen %s: %w", s.cfg.ListenAddr, err)
	}
	s.ln.Store(&ln)
	logx.L().Info("Tunnel SSH server listening", logx.Event("tunnel.listen"), slog.String("server.address", ln.Addr().String()))
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				s.closeAll()
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		go s.handshake(ctx, c)
	}
}

// Addr returns the bound listener address (useful when ListenAddr used :0).
func (s *Server) Addr() net.Addr {
	ln := s.ln.Load()
	if ln == nil {
		return nil
	}
	return (*ln).Addr()
}

// Pre-auth limits. A client is ids.ClientKey (IPv4 address, IPv6 /64); an
// IPv6 /48 (ids.ClientNetKey) is capped too, so rotating /64s inside one site
// allocation does not multiply the budget. A real device finishes its
// handshake in well under a second, so a short budget plus "evict from the
// busiest client" when full means a flood of slow handshakes delays devices by
// at most a retry instead of locking them out: a client holding one pending
// handshake is evicted only once every pending client holds just one.
const (
	maxHandshakesPerClient  = 8
	maxHandshakesPerIPv6Net = 64
	maxHandshakesTotal      = 1024
	preauthTimeout          = 5 * time.Second
)

// Handshake start rate (token buckets), per client and per IPv6 /48 like the
// concurrency caps. Those bound how many handshakes run at once, not how many
// start per second, and one costs the server real CPU before any
// authentication: up to ~30 ms for a 4096-bit diffie-hellman-group-exchange
// (which a client may demand) plus an RSA-3072 host signature. A device starts
// one per reconnect; a NAT with many devices spends its burst after an outage
// and then reconnects at the refill rate.
const (
	handshakeBurst        = 20
	handshakeRefillPer    = 500 * time.Millisecond // 2 per second per client
	netHandshakeBurst     = 64
	netHandshakeRefillPer = 125 * time.Millisecond // 8 per second per /48
	maxRateBuckets        = 16384                  // per table, a hard cap
	rateEvictScan         = 32                     // buckets looked at per eviction
)

// pending tracks unauthenticated handshakes per client, oldest first.
type pending struct {
	mu        sync.Mutex
	perClient int
	perNet    int
	total     int
	n         int
	seq       uint64
	byClient  map[string]int // pending per client key (mirrors len(lists[key]))
	byNet     map[string]int // pending per IPv6 /48
	lists     map[string]*list.List
	rate      *rateTable       // handshake starts per client key
	netRate   *rateTable       // handshake starts per IPv6 /48
	now       func() time.Time // tests move the clock
}

type rateBucket struct {
	tokens float64
	last   time.Time
}

// rateTable is a set of token buckets with a hard size cap.
type rateTable struct {
	burst  float64
	refill time.Duration
	max    int
	m      map[string]*rateBucket
}

func newRateTable(burst int, refill time.Duration, max int) *rateTable {
	return &rateTable{burst: float64(burst), refill: refill, max: max, m: map[string]*rateBucket{}}
}

func (r *rateTable) level(b *rateBucket, now time.Time) float64 {
	return min(r.burst, b.tokens+float64(now.Sub(b.last))/float64(r.refill))
}

// peek reports whether key has a token now (without spending it).
func (r *rateTable) peek(key string, now time.Time) bool {
	b := r.m[key]
	return b == nil || r.level(b, now) >= 1
}

// take spends one token for key; peek must have said yes. At the cap it
// looks at up to rateEvictScan buckets (map order is random), drops those
// that have refilled completely (idle clients), and if none had, drops the
// first one seen: the work per insert is bounded, and an evicted busy client
// only gets a fresh burst back, which the /48 table and the concurrency caps
// still bound.
func (r *rateTable) take(key string, now time.Time) {
	b := r.m[key]
	if b == nil {
		if len(r.m) >= r.max {
			var first string
			freed, seen := false, 0
			for k, o := range r.m {
				if seen == 0 {
					first = k
				}
				if r.level(o, now) >= r.burst {
					delete(r.m, k)
					freed = true
				}
				if seen++; seen >= rateEvictScan {
					break
				}
			}
			if !freed {
				delete(r.m, first)
			}
		}
		b = &rateBucket{tokens: r.burst, last: now}
		r.m[key] = b
	}
	b.tokens = r.level(b, now) - 1
	b.last = now
}

// takeLocked spends one handshake start for the client key and its /48 (nk,
// "" for IPv4), or reports that either is over its rate (nothing is spent).
func (p *pending) takeLocked(key, nk string) bool {
	now := p.now()
	if !p.rate.peek(key, now) || (nk != "" && !p.netRate.peek(nk, now)) {
		return false
	}
	p.rate.take(key, now)
	if nk != "" {
		p.netRate.take(nk, now)
	}
	return true
}

type pendingConn struct {
	c        net.Conn
	key, net string
	seq      uint64
	el       *list.Element // nil once released or evicted
}

func newPending(perClient, perNet, total int) *pending {
	return &pending{perClient: perClient, perNet: perNet, total: total,
		byClient: map[string]int{}, byNet: map[string]int{}, lists: map[string]*list.List{},
		rate:    newRateTable(handshakeBurst, handshakeRefillPer, maxRateBuckets),
		netRate: newRateTable(netHandshakeBurst, netHandshakeRefillPer, maxRateBuckets), now: time.Now}
}

// admit registers a handshake from ip. It refuses when that client (or its
// IPv6 /48) is at its cap or over its start rate; when the table is full it closes the oldest pending
// handshake of the client holding the most (ties: the oldest overall) instead
// of refusing the new one.
func (p *pending) admit(ip string, c net.Conn) (*pendingConn, bool) {
	key, nk := ids.ClientKey(ip), ids.ClientNetKey(ip)
	p.mu.Lock()
	if p.byClient[key] >= p.perClient || (nk != "" && p.byNet[nk] >= p.perNet) {
		p.mu.Unlock()
		metrics.Default.Inc("remotehound_tunnel_preauth_refused_total", "Unauthenticated SSH handshakes refused at the per-client or per-/48 cap.")
		return nil, false
	}
	if !p.takeLocked(key, nk) {
		p.mu.Unlock()
		metrics.Default.Inc("remotehound_tunnel_preauth_rate_limited_total", "Unauthenticated SSH handshakes refused because the client started too many per second.")
		return nil, false
	}
	var evicted net.Conn
	if p.n >= p.total {
		var victim *pendingConn
		for _, l := range p.lists {
			old := l.Front().Value.(*pendingConn)
			if victim == nil || l.Len() > p.byClient[victim.key] || (l.Len() == p.byClient[victim.key] && old.seq < victim.seq) {
				victim = old
			}
		}
		p.removeLocked(victim)
		evicted = victim.c
	}
	p.seq++
	pc := &pendingConn{c: c, key: key, net: nk, seq: p.seq}
	l := p.lists[key]
	if l == nil {
		l = list.New()
		p.lists[key] = l
	}
	pc.el = l.PushBack(pc)
	p.byClient[key]++
	if nk != "" {
		p.byNet[nk]++
	}
	p.n++
	p.mu.Unlock()
	if evicted != nil {
		metrics.Default.Inc("remotehound_tunnel_preauth_evicted_total", "Unauthenticated SSH handshakes closed to make room when the table was full.")
		evicted.Close() // its NewServerConn fails, and done reports the eviction
	}
	return pc, true
}

// done releases pc and reports whether it still owned its slot: false means
// it was evicted (its conn is closed) and the handshake must be abandoned even
// if it completed. Idempotent.
func (p *pending) done(pc *pendingConn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if pc.el == nil {
		return false
	}
	p.removeLocked(pc)
	return true
}

// removeLocked drops pc; maps lose a key with its last handshake (bounded).
func (p *pending) removeLocked(pc *pendingConn) {
	l := p.lists[pc.key]
	l.Remove(pc.el)
	pc.el = nil
	p.n--
	if l.Len() == 0 {
		delete(p.lists, pc.key)
	}
	if p.byClient[pc.key]--; p.byClient[pc.key] <= 0 {
		delete(p.byClient, pc.key)
	}
	if pc.net != "" {
		if p.byNet[pc.net]--; p.byNet[pc.net] <= 0 {
			delete(p.byNet, pc.net)
		}
	}
}

func (p *pending) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.n
}

func (s *Server) handshake(ctx context.Context, c net.Conn) {
	ip := hostOnly(c.RemoteAddr())
	if s.cfg.Admit != nil && !s.cfg.Admit(ip) {
		c.Close()
		return
	}
	pc, ok := s.pending.admit(ip, c)
	if !ok {
		c.Close()
		return
	}
	_ = c.SetDeadline(time.Now().Add(s.preauthTimeout))
	sconn, chans, reqs, err := ssh.NewServerConn(c, s.sshCfg)
	s.forgetCodeChecks(c.RemoteAddr().String())
	if r := s.takeDenied(c.RemoteAddr().String()); r != nil && err != nil && s.cfg.OnAuthFailure != nil {
		s.cfg.OnAuthFailure(ip, s.retryKey(r))
	}
	owned := s.pending.done(pc)
	if err == nil && !owned {
		// Evicted just as authentication completed: the conn is already closed,
		// so finish cleanly rather than register a dead tunnel.
		sconn.Close()
		err = net.ErrClosed
	}
	if err != nil {
		c.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	ext := sconn.Permissions.Extensions
	dc := &deviceConn{
		srv: s, id: ext["device_id"], keyFP: ext["key_fp"], conn: sconn, remoteIP: ip,
		since:     time.Now(),
		forwards:  map[int]*forward{},
		done:      make(chan struct{}),
		lastAlive: time.Now(),
	}
	if user := ext["jump_user"]; user != "" {
		s.serveJump(ctx, sconn, chans, reqs, user, ext["jump_key"], ip) // a person: never a device tunnel (jump.go)
		return
	}
	if enr := ext["enrollment_id"]; enr != "" {
		// A code login: no device, not registered, until hello (ADR-0005).
		if !s.acquireCodeLogin(enr) {
			logx.L().Warn("Too many logins with one enrollment code", logx.Event("tunnel.enrol"), slog.String("app.outcome", "denied"),
				slog.String("app.enrollment.id", enr), slog.String("client.address", ip))
			sconn.Close()
			return
		}
		dc.enroll = &codeLogin{enrollmentID: enr, publicKey: ext["public_key"]}
		dc.releaseCode = sync.OnceFunc(func() { s.releaseCodeLogin(enr) })
		defer dc.releaseCode()
		timer := time.AfterFunc(s.helloTimeout, func() {
			if dc.pendingEnroll() {
				dc.close("no hello")
			}
		})
		defer timer.Stop()
	} else if ext["install"] == "1" {
		if !s.acquireInstall(dc.id) {
			logx.L().Warn("Install login refused: one is already open", logx.Event("tunnel.install"), slog.String("app.outcome", "denied"),
				slog.String("app.device.id", dc.id), slog.String("client.address", ip))
			sconn.Close()
			return
		}
		defer s.releaseInstall(dc.id)
		s.serveInstall(ctx, sconn, chans, reqs, dc.id, ip) // never registered: a live tunnel stays
		return
	} else if ext["task"] == "1" {
		if !s.acquireTaskLogin(dc.id) {
			logx.L().Warn("Task login refused: one is already open", logx.Event("tunnel.task"), slog.String("app.outcome", "denied"),
				slog.String("app.device.id", dc.id), slog.String("client.address", ip))
			sconn.Close()
			return
		}
		defer s.releaseTaskLogin(dc.id)
		s.serveTask(ctx, sconn, chans, reqs, dc.id, ip) // never registered: the live tunnel stays
		return
	} else if ext["login"] == "1" {
		if !s.acquireLoginLogin(dc.id) {
			logx.L().Warn("Certificate sign-in setup refused: one is already open, or too many in a minute", logx.Event("tunnel.login_ca"),
				slog.String("app.outcome", "denied"), slog.String("app.device.id", dc.id), slog.String("client.address", ip))
			sconn.Close()
			return
		}
		defer s.releaseLoginLogin(dc.id)
		s.serveLogin(ctx, sconn, chans, reqs, dc.id, ip) // never registered: the live tunnel stays
		return
	} else {
		if d := s.cfg.Hooks.Device(dc.id); d != nil && manualTransport(d.Transport) {
			dc.manual = true
		}
		s.replace(dc)
		// Re-check after registering: a device deleted or disabled between
		// this login's auth and its registration (those kick only
		// the tunnels registered at that moment — e.g. an entry a
		// provisioning code replaced, ADR-0011) must not keep a tunnel.
		if d := s.cfg.Hooks.Device(dc.id); d == nil || d.Status != model.DeviceActive {
			dc.close("revoked")
			return
		}
	}
	dc.run(ctx, chans, reqs)
}

// closeAfterRekey: a tunnel logged in with the device's old (typed) key is
// not cut at the rekey — a person may be installing through it — but it may
// not outlive rekeyGrace either. Normally the installed watchdog replaces it
// long before; if not (or if something else held the typed key), it closes.
func (s *Server) closeAfterRekey(deviceID string) {
	s.mu.RLock()
	old := s.conns[deviceID]
	s.mu.RUnlock()
	if old == nil {
		return
	}
	time.AfterFunc(s.rekeyGrace, func() {
		s.mu.RLock()
		cur := s.conns[deviceID]
		s.mu.RUnlock()
		if cur == old {
			old.log().Info("Closing a tunnel that logged in with the key retired by the install", logx.Event("tunnel.install"))
			old.close("old key after install")
		}
	})
}

func (s *Server) acquireInstall(deviceID string) bool {
	s.codeMu.Lock()
	defer s.codeMu.Unlock()
	if s.installing[deviceID] {
		return false
	}
	s.installing[deviceID] = true
	return true
}

func (s *Server) releaseInstall(deviceID string) {
	s.codeMu.Lock()
	delete(s.installing, deviceID)
	s.codeMu.Unlock()
}

// serveInstall answers an install login: one session, one command, then
// close. Nothing else is allowed (package comment).
func (s *Server) serveInstall(ctx context.Context, sconn *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request, deviceID, ip string) {
	defer sconn.Close()
	t := time.AfterFunc(s.installTimeout, func() { sconn.Close() })
	defer t.Stop()
	go func() {
		for r := range reqs { // tcpip-forward, keepalives, …: all refused
			_ = r.Reply(false, nil)
		}
	}()
	log := logx.L().With(slog.String("app.device.id", deviceID), slog.String("client.address", ip))
	served := false
	for nc := range chans {
		if served || nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.Prohibited, "install login: one session, one command")
			continue
		}
		served = true
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		// Served aside, so more channels are refused at once; the loop then
		// waits for the client to hang up (or installTimeout), so ssh exits
		// cleanly instead of "closed by remote host".
		go s.installSession(ctx, ch, creqs, deviceID, log)
	}
}

func (s *Server) installSession(ctx context.Context, ch ssh.Channel, reqs <-chan *ssh.Request, deviceID string, log *slog.Logger) {
	defer ch.Close()
	for req := range reqs {
		var m struct{ Command string }
		if req.Type != "exec" || ssh.Unmarshal(req.Payload, &m) != nil {
			_ = req.Reply(false, nil) // pty-req, env, shell, …
			continue
		}
		fields := strings.Fields(m.Command)
		install := len(fields) == 2 && fields[0] == "install" && fields[1] == "v1"
		var key ssh.PublicKey
		if len(fields) == 4 && fields[0] == "rekey" && fields[1] == "v1" {
			if k, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(fields[2] + " " + fields[3])); err == nil && len(rest) == 0 && k.Type() == fields[2] && DeviceKeyAllowed(k) {
				key = k
			}
		}
		if !install && key == nil {
			_ = req.Reply(false, nil) // any other command, or a rekey to a refused key
			log.WarnContext(ctx, "Refused exec on an install login", logx.Event("tunnel.install"), slog.String("app.outcome", "denied"))
			return // one command per install login, refused or not
		}
		_ = req.Reply(true, nil)
		status := uint32(0)
		e := s.getEnroller()
		switch {
		case e == nil:
			status = 1
			_, _ = io.WriteString(ch.Stderr(), "RemoteHound: this server does not take ssh enrollment, so it cannot install this way.\n")
		case install:
			if script, err := e.InstallScript(deviceID); err != nil {
				status = 1
				_, _ = io.WriteString(ch.Stderr(), "RemoteHound: "+cleanLogLine(err.Error())+"\n")
				log.WarnContext(ctx, "Install script refused", logx.Event("tunnel.install"), slog.String("app.outcome", "denied"), slog.String("app.reason", err.Error()))
			} else {
				_, _ = io.WriteString(ch, script)
				log.InfoContext(ctx, "Install script served", logx.Event("tunnel.install"), slog.String("app.outcome", "success"))
			}
		default:
			if err := e.RekeyInstall(deviceID, key); err != nil {
				status = 1
				_, _ = io.WriteString(ch.Stderr(), "RemoteHound: "+cleanLogLine(err.Error())+"\n")
				log.WarnContext(ctx, "Install rekey refused", logx.Event("tunnel.install"), slog.String("app.outcome", "denied"), slog.String("app.reason", err.Error()))
			} else {
				_, _ = io.WriteString(ch, "ok\n")
				log.InfoContext(ctx, "Install key bound", logx.Event("tunnel.install"), slog.String("app.outcome", "success"))
				s.closeAfterRekey(deviceID)
			}
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
		return
	}
}

// manualTransport: a tunnel typed by a person (ADR-0005), not the watchdog.
func manualTransport(t string) bool {
	return t == model.TransportManual || t == model.TransportAttended
}

// Code-login limits. A valid code costs nothing against the wrong-code
// limiter (it is refunded), so what a code holder can open is capped here:
// logins waiting for hello per code and in total, and code checks per TCP
// connection (none + publickey queries).
const (
	maxCodeLoginsPerCode = 2
	maxCodeLoginsTotal   = 64
	maxCodeChecksPerConn = 3
	// maxKeyFailsPerConn keys may be refused on one TCP connection; later keys are
	// refused without being looked up. x/crypto 0.60+ does not count the first
	// MaxAuthTries refused key queries, so MaxAuthTries alone allows twice as many.
	maxKeyFailsPerConn = 2
)

func (s *Server) acquireCodeLogin(enrollmentID string) bool {
	s.codeMu.Lock()
	defer s.codeMu.Unlock()
	if s.codeLogins[enrollmentID] >= maxCodeLoginsPerCode || s.codeTotal >= maxCodeLoginsTotal {
		return false
	}
	s.codeLogins[enrollmentID]++
	s.codeTotal++
	return true
}

func (s *Server) releaseCodeLogin(enrollmentID string) {
	s.codeMu.Lock()
	defer s.codeMu.Unlock()
	if s.codeLogins[enrollmentID]--; s.codeLogins[enrollmentID] <= 0 {
		delete(s.codeLogins, enrollmentID)
	}
	s.codeTotal--
}

// allowCodeCheck counts one code lookup for the TCP connection behind meta.
func (s *Server) allowCodeCheck(meta ssh.ConnMetadata) bool {
	k := meta.RemoteAddr().String()
	s.codeMu.Lock()
	defer s.codeMu.Unlock()
	s.codeChecks[k]++
	return s.codeChecks[k] <= maxCodeChecksPerConn
}

// forgetCodeChecks drops a connection's count once its handshake ended.
func (s *Server) forgetCodeChecks(remoteAddr string) {
	s.codeMu.Lock()
	delete(s.codeChecks, remoteAddr)
	delete(s.keyFails, remoteAddr)
	s.codeMu.Unlock()
}

// codeLogin is a login with an enrollment code, before its device exists.
type codeLogin struct {
	enrollmentID string
	publicKey    string
	redeeming    bool           // RedeemSSH is running: the hello timer must not close it
	done         bool           // hello handled (device created or refused)
	draining     bool           // held requests are being answered in order
	held         []*ssh.Request // every global request, in arrival order
}

// replace registers dc and closes any previous connection for the device.
func (s *Server) replace(dc *deviceConn) {
	s.mu.Lock()
	old := s.conns[dc.id]
	s.conns[dc.id] = dc
	delete(s.gone, dc.id)
	s.mu.Unlock()
	if old != nil {
		logx.L().Info("Replacing previous tunnel for device", logx.Event("tunnel.replace"), slog.String("app.device.id", dc.id))
		old.close("replaced")
	}
}

func (s *Server) remove(dc *deviceConn) {
	s.mu.Lock()
	if s.conns[dc.id] == dc {
		delete(s.conns, dc.id)
		s.gone[dc.id] = time.Now().UTC()
	}
	s.mu.Unlock()
}

func (s *Server) closeAll() {
	s.mu.RLock()
	all := make([]*deviceConn, 0, len(s.conns))
	for _, dc := range s.conns {
		all = append(all, dc)
	}
	s.mu.RUnlock()
	for _, dc := range all {
		dc.close("shutdown")
	}
}

// Online reports whether a device has a live tunnel.
func (s *Server) Online(deviceID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.conns[deviceID]
	return ok
}

// GoneAt returns when the device's live tunnel was last removed since this
// server started (zero if it was not, or it is online again). It is set in
// the same critical section that makes Online false, before the
// Disconnected hook records LastSeenAt, so a reader never sees a device that
// just dropped as offline since its last login (the provisioning pool trim's
// recent-activity guard, ADR-0011 addendum).
func (s *Server) GoneAt(deviceID string) time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.gone[deviceID]
}

// Forwarded returns the remote ports the device is currently forwarding.
func (s *Server) Forwarded(deviceID string) map[int]int {
	s.mu.RLock()
	dc := s.conns[deviceID]
	s.mu.RUnlock()
	if dc == nil {
		return nil
	}
	return dc.forwardMap()
}

// ConnectedSince returns when the live tunnel started (zero if offline).
func (s *Server) ConnectedSince(deviceID string) time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if dc := s.conns[deviceID]; dc != nil {
		return dc.since
	}
	return time.Time{}
}

// OnlineCount returns the number of live tunnels.
func (s *Server) OnlineCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.conns)
}

// Kick sends a control line ("reconnect" or "revoked") then closes the tunnel.
func (s *Server) Kick(deviceID, control string) bool {
	s.mu.RLock()
	dc := s.conns[deviceID]
	s.mu.RUnlock()
	if dc == nil {
		return false
	}
	// The control write can block if the client stops reading (zero window);
	// close unconditionally after 500 ms regardless.
	go dc.control(control)
	time.AfterFunc(500*time.Millisecond, func() { dc.close(control) })
	return true
}

// TerminateSession closes one proxied connection by session ID.
func (s *Server) TerminateSession(sessionID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, dc := range s.conns {
		if dc.terminate(sessionID) {
			return true
		}
	}
	return false
}

// ErrNoForward is DialService's answer when the device is offline or has no
// bound forward for the service (not approved, refused, or removed).
var ErrNoForward = errors.New("service not forwarded")

// DialService opens one connection to an approved, bound service of a live
// device without a listener: the web-page proxy's way in (ADR-0020 §2). It is
// the in-process twin of a listener connection: the same session gate
// (posture, approval) is asked first, the connection counts in the forward's
// figures, and refusing or removing the service, or the tunnel ending, closes
// it. No session is recorded here; the caller records one per sign-in.
func (s *Server) DialService(ctx context.Context, deviceID, svcKey, origin string) (net.Conn, error) {
	c, err := s.dialService(ctx, deviceID, svcKey, origin, "web_", "", nil)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// dialService is DialService returning the channel itself. It is filed in
// the forward's connections under id, or idPrefix and a random suffix when id
// is "". admit, when set, replaces the SessionGate (the jump login's own).
func (s *Server) dialService(ctx context.Context, deviceID, svcKey, origin, idPrefix, id string, admit func(deviceID, svcKey string) bool) (*chanConn, error) {
	s.mu.RLock()
	dc := s.conns[deviceID]
	s.mu.RUnlock()
	if dc == nil {
		return nil, ErrNoForward
	}
	var f *forward
	dc.mu.Lock()
	for _, fw := range dc.forwards {
		if fw.key == svcKey {
			f = fw
			break
		}
	}
	dc.mu.Unlock()
	if f == nil || f.closed.Load() {
		return nil, ErrNoForward
	}
	if admit == nil {
		if g, ok := s.cfg.Hooks.(SessionGate); ok {
			admit = g.AdmitSession
		}
	}
	if admit != nil && !admit(deviceID, svcKey) {
		metrics.Default.Inc("remotehound_tunnel_sessions_refused_total", "Listener connections refused before reaching the device (ADR-0015).", "service", f.kind)
		return nil, ErrNoForward
	}
	payload := ssh.Marshal(forwardedTCPPayload{Addr: f.bindAddr, Port: uint32(f.remotePort), OriginAddr: origin, OriginPort: 1}) // 0 is refused by some clients
	type opened struct {
		ch   ssh.Channel
		reqs <-chan *ssh.Request
		err  error
	}
	res := make(chan opened, 1)
	go func() {
		ch, reqs, err := dc.conn.OpenChannel("forwarded-tcpip", payload)
		res <- opened{ch, reqs, err}
	}()
	var o opened
	select {
	case o = <-res:
	case <-ctx.Done():
		go func() {
			if late := <-res; late.err == nil {
				go ssh.DiscardRequests(late.reqs)
				late.ch.Close()
			}
		}()
		return nil, ctx.Err()
	}
	if o.err != nil {
		return nil, o.err
	}
	go ssh.DiscardRequests(o.reqs)
	if id == "" {
		id = idPrefix + ids.Hex(8)
	}
	c := &chanConn{Channel: o.ch, f: f, id: id}
	f.connMu.Lock()
	f.conns[c.id] = c
	f.connMu.Unlock()
	f.active.Add(1)
	if f.closed.Load() { // refused or changed while it opened
		c.Close()
		return nil, ErrNoForward
	}
	metrics.Default.Inc("remotehound_tunnel_streams_total", "Connections proxied through tunnels.", "service", f.kind)
	return c, nil
}

// chanConn is an SSH channel as a net.Conn for DialService. Deadlines are not
// supported (the caller bounds its own waits); Close is idempotent.
type chanConn struct {
	ssh.Channel
	f        *forward
	id       string
	in, out  atomic.Int64
	closeOne sync.Once
}

func (c *chanConn) Read(b []byte) (int, error) {
	n, err := c.Channel.Read(b)
	c.in.Add(int64(n))
	return n, err
}

func (c *chanConn) Write(b []byte) (int, error) {
	n, err := c.Channel.Write(b)
	c.out.Add(int64(n))
	return n, err
}

func (c *chanConn) Close() error {
	c.closeOne.Do(func() {
		// In the background: closing sends a message the device may never make
		// room for, and callers (sign out, refuse, shutdown) must not wait on it.
		go c.Channel.Close() //nolint:errcheck // best effort
		c.f.connMu.Lock()
		delete(c.f.conns, c.id)
		c.f.connMu.Unlock()
		c.f.active.Add(-1)
		in, out := c.in.Load(), c.out.Load()
		c.f.bytesIn.Add(in)
		c.f.bytesOut.Add(out)
		metrics.Default.Add("remotehound_tunnel_bytes_total", "Bytes proxied through tunnels.", float64(in+out), "service", c.f.kind)
	})
	return nil
}

// Bytes reports what passed so far: in from the device, out to it.
func (c *chanConn) Bytes() (in, out int64) { return c.in.Load(), c.out.Load() }

func (c *chanConn) LocalAddr() net.Addr              { return chanAddr{} }
func (c *chanConn) RemoteAddr() net.Addr             { return chanAddr{} }
func (c *chanConn) SetDeadline(time.Time) error      { return nil }
func (c *chanConn) SetReadDeadline(time.Time) error  { return nil }
func (c *chanConn) SetWriteDeadline(time.Time) error { return nil }

type chanAddr struct{}

func (chanAddr) Network() string { return "ssh-channel" }
func (chanAddr) String() string  { return "tunnel" }

// Info describes a live tunnel for the Debug screen.
type Info struct {
	DeviceID        string        `json:"device_id"`
	RemoteAddress   string        `json:"remote_address"`
	ConnectedSince  time.Time     `json:"connected_since"`
	ClientVersion   string        `json:"client_version"`
	LastKeepaliveAt time.Time     `json:"last_keepalive_at"`
	Forwards        []ForwardInfo `json:"forwards"`
	// ConnectionCode is set for typed (script-free) tunnels (ADR-0005).
	ConnectionCode string `json:"connection_code,omitempty"`
}

// ForwardInfo describes one bound forward.
type ForwardInfo struct {
	Kind         string `json:"kind"`
	RemotePort   int    `json:"remote_port"`
	InternalPort int    `json:"internal_port"`
	ActiveConns  int64  `json:"active_conns"`
	BytesIn      int64  `json:"bytes_in"`
	BytesOut     int64  `json:"bytes_out"`
}

// Infos lists live tunnels sorted by device ID.
func (s *Server) Infos() []Info {
	s.mu.RLock()
	all := make([]*deviceConn, 0, len(s.conns))
	for _, dc := range s.conns {
		all = append(all, dc)
	}
	s.mu.RUnlock()
	out := make([]Info, 0, len(all))
	for _, dc := range all {
		out = append(out, dc.info())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID < out[j].DeviceID })
	return out
}

// ---- per-device connection ---------------------------------------------------

type deviceConn struct {
	srv      *Server
	id       string
	keyFP    string // SHA256 of the key this login proved ("" for code logins)
	conn     *ssh.ServerConn
	remoteIP string
	since    time.Time
	version  string

	mu       sync.Mutex
	forwards map[int]*forward // remote port -> forward
	// extraReq: -R requests for identities 10000–10999 (ADR-0020), bound or
	// not. Answered with success either way, so a service waiting for
	// approval does not take the tunnel down; SyncExtra binds it later.
	extraReq map[int]tcpipForwardMsg
	// extraMu serializes binding and unbinding extra services (bindExtra,
	// SyncExtra), each of which re-reads the registry while holding it.
	extraMu sync.Mutex
	// extraReady is set once this connection's svc= report has been applied
	// (Hooks.Connected). Until then no extra forward binds: a target root
	// changed while the device was offline must first become a new, waiting
	// service rather than ride on the old one's approval.
	extraReady bool
	session    ssh.Channel
	sessions   int    // session channels accepted (max 1)
	execDone   bool   // the one agent command has run
	proto      int    // agent line version (1, 2); 0 until agent, and for typed tunnels
	taskLevel  string // the level an agent v2 line reported (ADR-0007)
	// taskWrites counts in-flight `task` control-line writes (NotifyTask).
	taskWrites atomic.Int32
	// pingWrite is set while a keepalive `ping` control-line write is in flight.
	pingWrite atomic.Bool
	lastAlive time.Time
	closed    bool
	done      chan struct{}

	// Script-free tunnels (ADR-0005). id is written once, under mu, when a
	// code login becomes a device; read it with devID() where that can race.
	enroll *codeLogin // nil for a device login
	manual bool       // typed by a person: plain-language status lines, stdin unread
	code   string     // connection code shown to the person and on the device page
	// releaseCode frees this login's code-login slot (once; nil for device logins).
	releaseCode func()
}

func (dc *deviceConn) devID() string {
	dc.mu.Lock()
	defer dc.mu.Unlock()
	return dc.id
}

// pendingEnroll: a code login that has not sent hello yet.
func (dc *deviceConn) pendingEnroll() bool {
	dc.mu.Lock()
	defer dc.mu.Unlock()
	return dc.enroll != nil && !dc.enroll.done && !dc.enroll.redeeming
}

type forward struct {
	kind         string // the protocol: metrics and logs
	key          string // the service's Key(): sessions, the session gate, ports
	bindAddr     string // the address string the client asked for (echoed back in channel opens)
	remotePort   int
	internalPort int
	ln           net.Listener
	active       atomic.Int64
	bytesIn      atomic.Int64
	bytesOut     atomic.Int64
	connMu       sync.Mutex
	conns        map[string]net.Conn // sessionID -> conn
	// closed is set before an extra service's connections are closed
	// (unbindExtra), so a connection still being set up closes itself.
	closed atomic.Bool
}

func (dc *deviceConn) log() *slog.Logger {
	l := logx.L().With(slog.String("app.device.id", dc.devID()))
	if dc.enroll != nil {
		l = l.With(slog.String("app.enrollment.id", dc.enroll.enrollmentID))
	}
	return l
}

func (dc *deviceConn) scopeCtx(ctx context.Context) context.Context {
	if dc.id == "" {
		return ctx
	}
	d := dc.srv.cfg.Hooks.Device(dc.id)
	return logx.WithScope(ctx, logx.Scope{DeviceID: dc.id, Debug: d != nil && d.Debug})
}

func (dc *deviceConn) run(parent context.Context, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request) {
	ctx, cancel := context.WithCancel(dc.scopeCtx(parent))
	defer cancel()
	metrics.Default.Inc("remotehound_tunnel_connections_total", "Tunnel connections accepted.")
	dc.log().InfoContext(ctx, "Tunnel connected", logx.Event("tunnel.open"), slog.String("client.address", dc.remoteIP),
		slog.String("app.client_version", string(dc.conn.ClientVersion())))

	if dc.enroll == nil {
		go dc.keepalive(ctx) // a code login starts it once it is a device
	}
	go func() {
		for nc := range chans {
			dc.handleChannel(ctx, nc)
		}
	}()
	for req := range reqs {
		dc.handleGlobal(ctx, req)
	}
	// reqs closes when the connection ends.
	dc.close("disconnected")
}

func (dc *deviceConn) close(reason string) {
	dc.mu.Lock()
	if dc.closed {
		dc.mu.Unlock()
		return
	}
	dc.closed = true
	id := dc.id
	fwds := make([]*forward, 0, len(dc.forwards))
	for _, f := range dc.forwards {
		fwds = append(fwds, f)
	}
	dc.mu.Unlock()
	close(dc.done)
	for _, f := range fwds {
		f.ln.Close()
	}
	dc.conn.Close() // first: a stalled device cannot hold up the channel closes below
	for _, f := range fwds {
		f.closeConns()
	}
	if id == "" { // a code login that never became a device
		dc.log().Info("Tunnel closed", logx.Event("tunnel.close"), slog.String("app.reason", reason))
		return
	}
	wasCurrent := false
	dc.srv.mu.RLock()
	wasCurrent = dc.srv.conns[id] == dc
	dc.srv.mu.RUnlock()
	dc.srv.remove(dc)
	if wasCurrent {
		dc.srv.cfg.Hooks.Disconnected(id, reason)
	}
	dc.log().Info("Tunnel closed", logx.Event("tunnel.close"), slog.String("app.reason", reason),
		slog.Int64("app.duration_ms", time.Since(dc.since).Milliseconds()))
}

func (dc *deviceConn) keepalive(ctx context.Context) {
	t := time.NewTicker(dc.srv.cfg.Keepalive)
	defer t.Stop()
	misses := 0
	pings := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-dc.done:
			return
		case <-t.C:
		}
		res := make(chan error, 1)
		go func() {
			_, _, err := dc.conn.SendRequest("keepalive@openssh.com", true, nil)
			res <- err
		}()
		select {
		case err := <-res:
			// OpenSSH answers keepalive@openssh.com with a failure reply; any reply proves liveness.
			if err != nil {
				misses++
			} else {
				misses = 0
				dc.mu.Lock()
				dc.lastAlive = time.Now()
				dc.mu.Unlock()
			}
		case <-time.After(15 * time.Second):
			misses++
		}
		if misses >= 3 {
			dc.log().Warn("Tunnel keepalive lost; closing", logx.Event("tunnel.keepalive_lost"))
			dc.close("keepalive lost")
			return
		}
		pings++
		if pings%2 == 0 {
			dc.ping()
		}
	}
}

// ping writes the watchdog's `ping` control line without letting a
// non-reading client stall keepalive, and without stacking writers behind
// one: while a ping is still blocked (zero window) the next is skipped. It
// reports whether a write was started.
func (dc *deviceConn) ping() bool {
	if !dc.pingWrite.CompareAndSwap(false, true) {
		return false
	}
	go func() {
		defer dc.pingWrite.Store(false)
		dc.control("ping")
	}()
	return true
}

func (dc *deviceConn) control(line string) {
	dc.mu.Lock()
	ch, manual := dc.session, dc.manual
	dc.mu.Unlock()
	if manual { // a person reads this, not the watchdog
		switch line {
		case "revoked":
			line = "RemoteHound: this session was ended from the RemoteHound console."
		case "reconnect":
			line = "RemoteHound: the server closed this session. Run your command again to reconnect."
		default:
			return // no heartbeats in someone's terminal
		}
	}
	if ch != nil {
		_, _ = io.WriteString(ch, line+"\n")
	}
}

type tcpipForwardMsg struct {
	Addr string
	Port uint32
}

// handleGlobal answers a global request, or holds it while a code login has
// no device yet: replies must go out in request order, so everything that
// arrives before hello (and while the held ones drain) waits in line.
func (dc *deviceConn) handleGlobal(ctx context.Context, req *ssh.Request) {
	dc.mu.Lock()
	if e := dc.enroll; e != nil && (!e.done || e.draining) {
		if len(e.held) >= maxHeldForwards {
			dc.mu.Unlock()
			dc.log().WarnContext(ctx, "Too many requests before hello", logx.Event("tunnel.enrol"), slog.String("app.outcome", "denied"))
			dc.close("too many requests before hello")
			return
		}
		e.held = append(e.held, req)
		dc.mu.Unlock()
		return
	}
	dc.mu.Unlock()
	dc.answerGlobal(ctx, req)
}

// drainHeld answers held requests in order until none are left.
func (dc *deviceConn) drainHeld(ctx context.Context) {
	for {
		dc.mu.Lock()
		e := dc.enroll
		if len(e.held) == 0 {
			e.draining = false
			dc.mu.Unlock()
			return
		}
		req := e.held[0]
		e.held = e.held[1:]
		dc.mu.Unlock()
		dc.answerGlobal(ctx, req)
	}
}

func (dc *deviceConn) answerGlobal(ctx context.Context, req *ssh.Request) {
	switch req.Type {
	case "tcpip-forward":
		var m tcpipForwardMsg
		if err := ssh.Unmarshal(req.Payload, &m); err != nil {
			dc.refused(ctx, refusedForward, req.Type)
			_ = req.Reply(false, nil)
			return
		}
		if err := dc.bind(ctx, m); err != nil {
			countRefused(refusedForward) // tunnel.forward below is its log line
			dc.log().WarnContext(ctx, "Forward refused", logx.Event("tunnel.forward"), slog.String("app.outcome", "denied"),
				slog.Int("app.remote_port", int(m.Port)), slog.String("app.reason", err.Error()))
			_ = req.Reply(false, nil)
			return
		}
		var reply []byte
		if m.Port == 0 {
			reply = ssh.Marshal(struct{ Port uint32 }{m.Port})
		}
		_ = req.Reply(true, reply)
	case "cancel-tcpip-forward":
		var m tcpipForwardMsg
		if ssh.Unmarshal(req.Payload, &m) == nil {
			dc.unbind(int(m.Port))
		}
		_ = req.Reply(true, nil)
	case "keepalive@openssh.com":
		_ = req.Reply(true, nil)
	default:
		dc.refused(ctx, refusedGlobal, req.Type)
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
	}
}

func (dc *deviceConn) bind(ctx context.Context, m tcpipForwardMsg) error {
	d := dc.srv.cfg.Hooks.Device(dc.id)
	if d == nil || d.Status != model.DeviceActive {
		return errors.New("device not active")
	}
	svc := d.ServiceByRemotePort(int(m.Port))
	if svc == nil && model.ExtraIdentity(int(m.Port)) {
		return dc.bindExtra(ctx, d, m)
	}
	if svc == nil && manualTransport(d.Transport) {
		// A typed ssh may send its -R requests after hello (clients need not
		// pipeline them): declare a conventional port, never any other.
		if kind := kindForPort(int(m.Port)); kind != "" && d.Service(kind) == nil {
			if err := dc.srv.cfg.Hooks.AddService(dc.id, kind, int(m.Port)); err != nil {
				return err
			}
			svc = &model.Service{Kind: kind, RemotePort: int(m.Port)}
		}
	}
	if svc == nil {
		return fmt.Errorf("port %d is not a declared service", m.Port)
	}
	return dc.listen(ctx, svc, m)
}

// listen binds the server's internal listener for one declared service.
func (dc *deviceConn) listen(ctx context.Context, svc *model.Service, m tcpipForwardMsg) error {
	dc.mu.Lock()
	if _, dup := dc.forwards[int(m.Port)]; dup {
		dc.mu.Unlock()
		return errors.New("already forwarded")
	}
	dc.mu.Unlock()

	var ln net.Listener
	var port int
	var avoid []int
	for attempt := 0; attempt < 5; attempt++ {
		p, err := dc.srv.cfg.Hooks.AllocatePort(dc.id, svc.Key(), avoid)
		if err != nil {
			return err
		}
		l, err := net.Listen("tcp", net.JoinHostPort(dc.srv.cfg.BindHost, strconv.Itoa(p)))
		if err == nil {
			ln, port = l, p
			break
		}
		avoid = append(avoid, p)
		dc.log().WarnContext(ctx, "Tunnel port busy; reallocating", logx.Event("tunnel.port_busy"), slog.Int("app.internal_port", p))
	}
	if ln == nil {
		return errors.New("no free tunnel port")
	}
	f := &forward{kind: svc.Kind, key: svc.Key(), bindAddr: m.Addr, remotePort: int(m.Port), internalPort: port, ln: ln, conns: map[string]net.Conn{}}
	dc.mu.Lock()
	if dc.closed {
		dc.mu.Unlock()
		ln.Close()
		return errors.New("connection closed")
	}
	if _, dup := dc.forwards[int(m.Port)]; dup {
		dc.mu.Unlock()
		ln.Close()
		return errors.New("already forwarded")
	}
	dc.forwards[int(m.Port)] = f
	dc.mu.Unlock()
	go dc.acceptLoop(ctx, f)
	dc.log().InfoContext(ctx, "Forward bound", logx.Event("tunnel.forward"), slog.String("app.outcome", "success"),
		slog.String("app.service", svc.Kind), slog.Int("app.remote_port", int(m.Port)), slog.Int("app.internal_port", port))
	return nil
}

func (dc *deviceConn) unbind(port int) {
	dc.mu.Lock()
	f := dc.forwards[port]
	delete(dc.forwards, port)
	delete(dc.extraReq, port)
	dc.mu.Unlock()
	if f != nil {
		f.ln.Close()
	}
}

// bindExtra answers -R for an extra-service identity (ADR-0020,
// CLIENT_PROTOCOL §14.3): only script devices; at most 16 per connection;
// success whether or not the service is approved, and a listener only for an
// approved one. Nothing listens for a waiting, refused or unknown identity.
func (dc *deviceConn) bindExtra(ctx context.Context, d *model.Device, m tcpipForwardMsg) error {
	if !d.ExtraSupported() {
		return fmt.Errorf("port %d is not a declared service", m.Port)
	}
	port := int(m.Port)
	dc.mu.Lock()
	if _, dup := dc.extraReq[port]; dup {
		dc.mu.Unlock()
		return errors.New("already forwarded")
	}
	if len(dc.extraReq) >= model.MaxExtraServices {
		dc.mu.Unlock()
		return errors.New("too many extra forwards")
	}
	if dc.extraReq == nil {
		dc.extraReq = map[int]tcpipForwardMsg{}
	}
	dc.extraReq[port] = m
	dc.mu.Unlock()
	dc.extraMu.Lock()
	defer dc.extraMu.Unlock()
	d = dc.srv.cfg.Hooks.Device(dc.id) // re-read under extraMu: a decision may have landed since
	dc.mu.Lock()
	ready := dc.extraReady
	dc.mu.Unlock()
	if d == nil || d.Status != model.DeviceActive || !ready {
		dc.log().InfoContext(ctx, "Forward held until approved", logx.Event("tunnel.forward"), slog.String("app.outcome", "held"),
			slog.Int("app.remote_port", port))
		return nil
	}
	if ex := d.ExtraByIdentity(port); ex != nil && ex.State == model.ServiceApproved {
		if err := dc.listen(ctx, ex, m); err != nil {
			dc.log().WarnContext(ctx, "Extra service not bound", logx.Event("tunnel.forward"), slog.String("app.outcome", "failure"),
				slog.Int("app.remote_port", port), logx.Err(err))
		}
		return nil
	}
	dc.log().InfoContext(ctx, "Forward held until approved", logx.Event("tunnel.forward"), slog.String("app.outcome", "held"),
		slog.Int("app.remote_port", port))
	return nil
}

// unbindExtra closes an extra service's listener and every connection
// through it; the -R request stays held (the device still asks for it).
func (dc *deviceConn) unbindExtra(port int) {
	dc.mu.Lock()
	f := dc.forwards[port]
	delete(dc.forwards, port)
	dc.mu.Unlock()
	if f != nil {
		f.closed.Store(true)
		f.ln.Close()
		f.closeConns()
	}
}

// SyncExtra makes a live device's extra-service listeners match the
// registry (ADR-0020): it binds every held forward whose service is now
// approved, and closes the listener (and connections) of every one that is
// no longer approved or is now another service (a new ID: the target
// changed). Without a live tunnel it does nothing. Safe to call any time.
func (s *Server) SyncExtra(ctx context.Context, deviceID string) {
	s.mu.RLock()
	dc := s.conns[deviceID]
	s.mu.RUnlock()
	if dc == nil {
		return
	}
	dc.extraMu.Lock()
	defer dc.extraMu.Unlock()
	d := s.cfg.Hooks.Device(deviceID)
	dc.mu.Lock()
	ready := dc.extraReady
	held := make(map[int]tcpipForwardMsg, len(dc.extraReq))
	for p, m := range dc.extraReq {
		held[p] = m
	}
	bound := map[int]string{}
	for p, f := range dc.forwards {
		if model.ExtraIdentity(p) {
			bound[p] = f.key
		}
	}
	dc.mu.Unlock()
	for p, key := range bound {
		if d != nil && d.ServiceByRemotePort(p) != nil {
			delete(bound, p) // a first SSH/RDP/VNC service on this port (set before ADR-0020): not ours
			continue
		}
		var ex *model.Service
		if d != nil && d.Status == model.DeviceActive {
			ex = d.ExtraByIdentity(p)
		}
		if ex == nil || ex.State != model.ServiceApproved || ex.ID != key {
			dc.unbindExtra(p)
			delete(bound, p)
		}
	}
	if d == nil || d.Status != model.DeviceActive || !ready {
		return
	}
	for p, m := range held {
		if _, ok := bound[p]; ok {
			continue
		}
		if ex := d.ExtraByIdentity(p); ex != nil && ex.State == model.ServiceApproved {
			if err := dc.listen(dc.scopeCtx(ctx), ex, m); err != nil {
				dc.log().WarnContext(ctx, "Extra service not bound", logx.Event("tunnel.forward"), slog.String("app.outcome", "failure"),
					slog.Int("app.remote_port", p), logx.Err(err))
			}
		}
	}
}

func (dc *deviceConn) forwardMap() map[int]int {
	dc.mu.Lock()
	defer dc.mu.Unlock()
	m := make(map[int]int, len(dc.forwards))
	for rp, f := range dc.forwards {
		m[rp] = f.internalPort
	}
	return m
}

// SessionGate is an optional extension of Hooks: AdmitSession is asked for
// every connection to a tunnel listener before anything is sent to the
// device; false closes it unforwarded. It can only narrow what reaches a
// device, never widen it. RemoteHound uses it to refuse sessions to a device
// at risk (ADR-0015) whatever Guacamole token opened them.
type SessionGate interface {
	AdmitSession(deviceID, kind string) bool
}

type forwardedTCPPayload struct {
	Addr       string
	Port       uint32
	OriginAddr string
	OriginPort uint32
}

func (dc *deviceConn) acceptLoop(ctx context.Context, f *forward) {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go dc.proxy(ctx, f, c)
	}
}

func (dc *deviceConn) proxy(ctx context.Context, f *forward, c net.Conn) {
	defer c.Close()
	originHost, originPortS, _ := net.SplitHostPort(c.RemoteAddr().String())
	originPort, _ := strconv.Atoi(originPortS)
	if g, ok := dc.srv.cfg.Hooks.(SessionGate); ok && !g.AdmitSession(dc.id, f.key) {
		dc.log().WarnContext(ctx, "Session refused before reaching the device", logx.Event("tunnel.session_refused"), slog.String("app.service", f.kind))
		metrics.Default.Inc("remotehound_tunnel_sessions_refused_total", "Listener connections refused before reaching the device (ADR-0015).", "service", f.kind)
		return
	}
	payload := ssh.Marshal(forwardedTCPPayload{Addr: f.bindAddr, Port: uint32(f.remotePort), OriginAddr: originHost, OriginPort: uint32(originPort)})
	ch, reqs, err := dc.conn.OpenChannel("forwarded-tcpip", payload)
	if err != nil {
		dc.log().WarnContext(ctx, "Device refused forwarded connection", logx.Event("tunnel.channel"), logx.Err(err), slog.String("app.service", f.kind))
		return
	}
	go ssh.DiscardRequests(reqs)
	defer ch.Close()

	sid := dc.srv.cfg.Hooks.SessionOpened(dc.id, f.key, originHost)
	if sid != "" {
		f.connMu.Lock()
		f.conns[sid] = c
		f.connMu.Unlock()
	}
	if f.closed.Load() { // refused or changed while this connection was set up
		if sid != "" {
			dc.srv.cfg.Hooks.SessionClosed(sid, 0, 0)
		}
		return
	}
	f.active.Add(1)
	metrics.Default.Inc("remotehound_tunnel_streams_total", "Connections proxied through tunnels.", "service", f.kind)

	var in, out int64
	done := make(chan struct{}, 2)
	go func() { n, _ := io.Copy(ch, c); out = n; _ = ch.CloseWrite(); done <- struct{}{} }()
	go func() {
		n, _ := io.Copy(c, ch)
		in = n
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	f.active.Add(-1)
	f.bytesIn.Add(in)
	f.bytesOut.Add(out)
	metrics.Default.Add("remotehound_tunnel_bytes_total", "Bytes proxied through tunnels.", float64(in+out), "service", f.kind)
	if sid != "" {
		f.connMu.Lock()
		delete(f.conns, sid)
		f.connMu.Unlock()
		dc.srv.cfg.Hooks.SessionClosed(sid, in, out)
	}
}

func (f *forward) closeConns() {
	f.connMu.Lock()
	cs := make([]net.Conn, 0, len(f.conns))
	for _, c := range f.conns {
		cs = append(cs, c)
	}
	f.connMu.Unlock()
	for _, c := range cs { // outside the lock: a DialService conn's Close takes it
		c.Close()
	}
}

func (dc *deviceConn) terminate(sessionID string) bool {
	dc.mu.Lock()
	fwds := make([]*forward, 0, len(dc.forwards))
	for _, f := range dc.forwards {
		fwds = append(fwds, f)
	}
	dc.mu.Unlock()
	for _, f := range fwds {
		f.connMu.Lock()
		c := f.conns[sessionID]
		f.connMu.Unlock()
		if c != nil {
			c.Close()
			return true
		}
	}
	return false
}

func (dc *deviceConn) info() Info {
	dc.mu.Lock()
	defer dc.mu.Unlock()
	in := Info{DeviceID: dc.id, RemoteAddress: dc.remoteIP, ConnectedSince: dc.since, ClientVersion: dc.version, LastKeepaliveAt: dc.lastAlive,
		ConnectionCode: dc.code}
	for _, f := range dc.forwards {
		in.Forwards = append(in.Forwards, ForwardInfo{Kind: f.kind, RemotePort: f.remotePort, InternalPort: f.internalPort,
			ActiveConns: f.active.Load(), BytesIn: f.bytesIn.Load(), BytesOut: f.bytesOut.Load()})
	}
	sort.Slice(in.Forwards, func(i, j int) bool { return in.Forwards[i].RemotePort < in.Forwards[j].RemotePort })
	return in
}

// ---- the session channel: `agent v1 …` ----------------------------------------

func (dc *deviceConn) handleChannel(ctx context.Context, nc ssh.NewChannel) {
	if nc.ChannelType() != "session" {
		dc.refused(ctx, refusedChannel, nc.ChannelType())
		_ = nc.Reject(ssh.Prohibited, "only remote forwards are allowed")
		return
	}
	dc.mu.Lock()
	busy := dc.sessions > 0
	if !busy {
		dc.sessions++
	}
	dc.mu.Unlock()
	if busy {
		_ = nc.Reject(ssh.Prohibited, "one session per tunnel")
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	go dc.sessionRequests(ctx, ch, reqs)
}

func (dc *deviceConn) sessionRequests(ctx context.Context, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	dc.mu.Lock()
	typed := dc.manual || dc.enroll != nil // a person's ssh: hello, not agent
	dc.mu.Unlock()
	for req := range reqs {
		var cmd string
		switch {
		case req.Type == "exec":
			var m struct{ Command string }
			if ssh.Unmarshal(req.Payload, &m) != nil {
				dc.refused(ctx, refusedRequest, req.Type)
				_ = req.Reply(false, nil)
				continue
			}
			cmd = m.Command
		case req.Type == "shell" && typed:
			cmd = "hello v1" // ssh with no command: answered as hello; no shell exists
		default:
			// shell (script devices), pty-req, x11-req, env, subsystem, auth-agent-req@openssh.com …
			dc.refused(ctx, refusedRequest, req.Type)
			_ = req.Reply(false, nil)
			continue
		}
		dc.mu.Lock()
		again := dc.execDone
		dc.execDone = true
		dc.mu.Unlock()
		if again { // one command per tunnel: no presence-write amplification
			_ = req.Reply(false, nil)
			continue
		}
		if typed && dc.enroll == nil && strings.HasPrefix(cmd, "agent ") {
			// The installed watchdog's first login: a valid agent command,
			// and only after the install rekey (package comment).
			if _, err := ParseAgentCommand(cmd); err != nil {
				_ = req.Reply(false, nil)
				continue
			}
			if err := dc.srv.cfg.Hooks.PromoteTyped(dc.id, dc.keyFP); err != nil {
				_ = req.Reply(false, nil)
				dc.log().WarnContext(ctx, "Refused exec", logx.Event("tunnel.exec"), slog.String("app.outcome", "denied"), slog.String("app.reason", "agent v1 from a typed device: "+err.Error()))
				continue
			}
			dc.mu.Lock()
			dc.manual = false
			dc.mu.Unlock()
			typed = false
		}
		parse := ParseAgentCommand
		if typed {
			parse = ParseHello
		}
		facts, err := parse(cmd)
		if err != nil {
			_ = req.Reply(false, nil)
			dc.log().WarnContext(ctx, "Refused exec", logx.Event("tunnel.exec"), slog.String("app.outcome", "denied"), slog.String("app.reason", err.Error()))
			continue
		}
		_ = req.Reply(true, nil)
		if typed {
			dc.hello(ctx, ch, facts)
			continue
		}
		dc.mu.Lock()
		dc.session = ch
		dc.version = facts.ClientVersion
		dc.proto, dc.taskLevel = facts.Protocol, facts.TaskLevel
		dc.mu.Unlock()
		dc.srv.cfg.Hooks.Connected(dc.id, dc.remoteIP, facts)
		if facts.ExtraReported {
			dc.mu.Lock()
			dc.extraReady = true
			dc.mu.Unlock()
			dc.srv.SyncExtra(ctx, dc.id)
		}
		_, _ = io.WriteString(ch, "ok "+dc.id+"\n")
		go dc.readClientLog(ch)
	}
}

// hello handles a typed tunnel's hello: for a code login it creates the device
// first. It writes plain-language status lines; stdin (the person's keyboard)
// is never read.
func (dc *deviceConn) hello(ctx context.Context, ch ssh.Channel, facts Facts) {
	if facts.OS == "" && strings.Contains(string(dc.conn.ClientVersion()), "OpenSSH_for_Windows") {
		facts.OS = "windows"
	}
	reconnect, install := "", ""
	if dc.enroll != nil {
		enr := dc.srv.getEnroller()
		dc.mu.Lock()
		if enr == nil || dc.closed {
			dc.mu.Unlock()
			dc.close("no enroller")
			return
		}
		dc.enroll.redeeming = true // the hello timer leaves a redeem alone
		facts.Services = heldServices(dc.enroll.held)
		dc.mu.Unlock()
		r, err := enr.RedeemSSH(dc.enroll.enrollmentID, SSHEnrollment{IP: dc.remoteIP,
			Banner: string(dc.conn.ClientVersion()), PublicKey: dc.enroll.publicKey, Facts: facts})
		if err != nil {
			dc.mu.Lock()
			dc.enroll.done = true
			dc.mu.Unlock()
			dc.releaseCode()
			_, _ = io.WriteString(ch, "RemoteHound could not connect this machine: "+cleanLogLine(err.Error())+"\n")
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{1}))
			dc.log().WarnContext(ctx, "Enrollment over SSH refused", logx.Event("tunnel.enrol"), slog.String("app.outcome", "denied"), slog.String("app.reason", err.Error()))
			dc.close("enrollment refused")
			return
		}
		dc.mu.Lock()
		dc.id, dc.manual = r.DeviceID, true
		dc.enroll.done, dc.enroll.draining = true, true
		dc.mu.Unlock()
		dc.releaseCode()
		reconnect, install = r.Reconnect, r.Install
		// Register, then re-check: a client that dropped right after hello was
		// closed before it was registered (its close could not unregister it),
		// so a closed conn found here is removed again instead of staying
		// "online" for good. (s.mu is taken before dc.mu elsewhere, so the
		// registration cannot sit inside the dc.mu section.)
		dc.srv.replace(dc)
		dc.mu.Lock()
		closed := dc.closed
		dc.mu.Unlock()
		if closed {
			dc.srv.remove(dc)
			return
		}
		go dc.keepalive(ctx)
		dc.drainHeld(ctx)
		dc.log().InfoContext(ctx, "Enrolled over SSH", logx.Event("tunnel.enrol"), slog.String("app.outcome", "success"))
	}
	name := dc.id
	if d := dc.srv.cfg.Hooks.Device(dc.id); d != nil && d.Name != "" {
		name = d.Name
	}
	code := connectionCode()
	dc.mu.Lock()
	dc.session, dc.code = ch, code
	dc.mu.Unlock()
	dc.srv.cfg.Hooks.Connected(dc.id, dc.remoteIP, facts)
	msg := "RemoteHound: connected as \"" + cleanLogLine(name) + "\".\n" +
		"Connection code: " + code + " (read it to the person helping you).\n"
	if reconnect != "" {
		msg += "To reconnect later without a new code, run:\n  " + reconnect + "\n"
	}
	if install != "" {
		msg += "To stay connected after a restart (asks for an administrator password), run this in another window:\n  " + install + "\n"
	}
	msg += "Keep this window open. Close it, or press Ctrl+C, to end the session.\n"
	_, _ = io.WriteString(ch, msg)
}

// kindForPort maps a conventional port (22, 3389, 5900) to its kind, else "".
func kindForPort(port int) string {
	for kind, p := range model.DefaultRemotePort {
		if p == port {
			return kind
		}
	}
	return ""
}

// heldServices are the services named by held -R requests: only the
// conventional ports (22, 3389, 5900), each kind once.
func heldServices(held []*ssh.Request) []model.Service {
	var out []model.Service
	seen := map[string]bool{}
	for _, r := range held {
		var m tcpipForwardMsg
		if r.Type != "tcpip-forward" || ssh.Unmarshal(r.Payload, &m) != nil {
			continue
		}
		if kind := kindForPort(int(m.Port)); kind != "" && !seen[kind] {
			seen[kind] = true
			out = append(out, model.Service{Kind: kind, RemotePort: int(m.Port)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RemotePort < out[j].RemotePort })
	return out
}

// connectionCode is 4 characters from the code alphabet, upper case, for a
// person to read out over the phone.
func connectionCode() string { return strings.ToUpper(ids.Code()[:4]) }

// ConnectionCode returns the live typed tunnel's connection code ("" if none).
func (s *Server) ConnectionCode(deviceID string) string {
	s.mu.RLock()
	dc := s.conns[deviceID]
	s.mu.RUnlock()
	if dc == nil {
		return ""
	}
	dc.mu.Lock()
	defer dc.mu.Unlock()
	return dc.code
}

func (dc *deviceConn) readClientLog(ch ssh.Channel) {
	sc := bufio.NewScanner(io.LimitReader(ch, 256*1024))
	sc.Buffer(make([]byte, 4096), 4096)
	var lines []string
	for sc.Scan() && len(lines) < 200 {
		line := sc.Text()
		if len(line) > 500 {
			line = line[:500]
		}
		lines = append(lines, cleanLogLine(line))
	}
	if len(lines) > 0 {
		dc.srv.cfg.Hooks.ClientLog(dc.id, lines)
	}
}

// ---- refusal detection (logs and counts only; never changes an answer) -------

// Kinds of refusal: the only values of the kind label, so a client's type
// names never reach a metric label.
const (
	refusedChannel = "channel"        // a channel type other than session (direct-tcpip, x11, …)
	refusedRequest = "request"        // a session request: shell, subsystem, x11-req, a malformed exec, …
	refusedGlobal  = "global_request" // a global request other than the forwards and keepalive
	refusedForward = "forward"        // a tcpip-forward that was malformed or not allowed
	refusedRoutine = "routine"        // what a person's ssh sends on every login (pty-req, env): counted apart
)

const (
	refusedLogEvery = 10 * time.Minute // one tunnel.refused line per device and kind
	refusedLogMax   = 4096             // devices (and kinds) remembered for that
	refusedTypeMax  = 64               // bytes of a type name kept in the log line
)

// routineRefusal: requests OpenSSH clients send unasked on an interactive
// login (a typed tunnel's `ssh` with no command), refused as always but not
// probes.
func routineRefusal(kind, typ string) bool {
	return kind == refusedRequest && (typ == "pty-req" || typ == "env") ||
		kind == refusedGlobal && typ == "no-more-sessions@openssh.com"
}

// refusedLog bounds tunnel.refused lines: a client repeating a refused
// request costs a counter increment, not a log line each time.
type refusedLog struct{ logx.Throttle }

// allow reports whether key may log now, and how many were held back since
// its last line.
func (r *refusedLog) allow(key string, now time.Time) (bool, int64) {
	return r.Allow(key, now, refusedLogEvery, refusedLogMax)
}

func countRefused(kind string) {
	metrics.Default.Inc("remotehound_tunnel_refused_total", "Channels and requests a device login asked for and the tunnel refused, by kind.", "kind", kind)
}

// refused records a refusal the caller is about to answer: one counter
// increment, and a WARN tunnel.refused line at most once per device and kind
// every refusedLogEvery (DEBUG for routine ones). typ is client-supplied: it
// is cut and cleaned for the log line and never used as a label.
func (dc *deviceConn) refused(ctx context.Context, kind, typ string) {
	lvl := slog.LevelWarn
	if routineRefusal(kind, typ) {
		kind, lvl = refusedRoutine, slog.LevelDebug
	}
	countRefused(kind)
	who := dc.devID()
	if who == "" {
		who = "addr:" + dc.remoteIP // a code login before hello
	}
	ok, held := dc.srv.refusedLog.allow(who+"\x00"+kind, time.Now())
	if !ok {
		return
	}
	if len(typ) > refusedTypeMax {
		typ = typ[:refusedTypeMax]
	}
	dc.log().Log(ctx, lvl, "Tunnel refused a request", logx.Event("tunnel.refused"), slog.String("app.kind", kind),
		slog.String("app.type", cleanLogLine(typ)), slog.Int64("app.held_back", held))
}

// cleanLogLine makes a device-supplied log line safe to show: valid UTF-8,
// without control characters (C0 except tab, DEL, C1: terminal escapes in a
// CLI), format characters (Cf: bidi controls, zero-width characters, BOM,
// interlinear annotations, tag characters: text that reads differently from
// what it is) or line/paragraph separators (Zl, Zp).
func cleanLogLine(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t':
			return r
		case r < 0x20, r >= 0x7f && r <= 0x9f, unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
}

// ParseAgentCommand validates `agent v1|v2 key=value …` and extracts facts.
// Unknown keys are ignored (forward-compatible); values are length- and
// charset-limited. Only v2 may report a task level (ADR-0007) or a
// certificate sign-in account (ADR-0012).
func ParseAgentCommand(cmd string) (Facts, error) {
	return parseFacts(cmd, "agent")
}

// ParseHello validates a typed tunnel's `hello v1 [os=…] [host=…]` (ADR-0005).
// The person's shell expands the values ($(uname -s), %COMPUTERNAME%), so os
// also accepts uname's spelling: Darwin, Linux.
func ParseHello(cmd string) (Facts, error) {
	return parseFacts(cmd, "hello")
}

func parseFacts(cmd, verb string) (Facts, error) {
	f := Facts{TaskLevel: model.TaskLevelOff}
	fields := strings.Fields(cmd)
	switch {
	case len(fields) >= 2 && fields[0] == verb && fields[1] == "v1":
		f.Protocol = 1
	case len(fields) >= 2 && verb == "agent" && fields[0] == verb && fields[1] == "v2":
		f.Protocol = 2
	default:
		return f, errors.New("not a " + verb + " v1 command")
	}
	if verb == "hello" {
		f.Protocol = 0
	}
	if len(cmd) > maxAgentLine {
		return f, errors.New("command too long")
	}
	for _, kv := range fields[2:] {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || (!factRe.MatchString(v) && k != "product" && k != "svc") { // product= and svc= have their own
			continue
		}
		switch k {
		case "os":
			switch v {
			case "linux", "macos", "windows":
				f.OS = v
			case "Linux":
				f.OS = "linux"
			case "Darwin":
				f.OS = "macos"
			}
		case "ver":
			f.ClientVersion = v
		case "host":
			f.Hostname = v
		case "model":
			if modelRe.MatchString(v) {
				f.Model = v
			}
		case "user":
			if userFactRe.MatchString(v) {
				f.ConsoleUser = v
			}
		case "osver":
			if osverRe.MatchString(v) {
				f.OSVersion = v
			}
		case "product":
			if f.Protocol == 2 && productRe.MatchString(v) {
				f.Product = productName(v)
			}
		case "serial":
			if f.Protocol == 2 && serialRe.MatchString(v) && !placeholderFact(v) {
				f.Serial = v
			}
		case "tasks":
			if f.Protocol == 2 && (v == model.TaskLevelCatalog || v == model.TaskLevelCustom) {
				f.TaskLevel = v
			}
		case "login":
			if f.Protocol == 2 && model.LoginAccountAllowed(v) {
				f.LoginAccount = v
			}
		case "updates":
			if f.Protocol == 2 && updatesRe.MatchString(v) {
				f.UpdateKeys = v
			}
		case "svc":
			if f.Protocol == 2 {
				f.Extra, f.ExtraReported = parseExtra(v), true
			}
		case "services":
			for _, sp := range strings.Split(v, ",") {
				kind, portS, ok := strings.Cut(sp, ":")
				port, err := strconv.Atoi(portS)
				if !ok || err != nil || port < 1 || port > 65535 || model.ExtraIdentity(port) {
					continue
				}
				if _, known := model.DefaultRemotePort[kind]; known {
					f.Services = append(f.Services, model.Service{Kind: kind, RemotePort: port})
				}
			}
		}
	}
	return f, nil
}

// maxAgentLine: an agent line with 16 extra services of 63-character
// targets (client v13) is about 1.5 KB; v12 and older lines were capped at 1024.
const maxAgentLine = 2048

// svcRe is one svc= entry; parseExtra checks the numbers and the target.
// A fifth field ":public" (client v15, ADR-0020 §5) is root's consent to
// public links; it counts on http/https only and is ignored on other kinds.
var svcRe = regexp.MustCompile(`^([0-9]{5}):(ssh|rdp|vnc|http|https):([A-Za-z0-9.-]{1,63}):([0-9]{1,5})(:public)?$`)

// parseExtra reads svc= (CLIENT_PROTOCOL §14.2): "none" or comma-separated
// <identity>:<kind>:<host>:<port>. An entry that fails any rule is dropped
// on its own; an identity counts once (the first); at most 16 are kept.
func parseExtra(v string) []model.Service {
	out := []model.Service{}
	if v == "none" {
		return out
	}
	seen := map[int]bool{}
	for _, e := range strings.Split(v, ",") {
		m := svcRe.FindStringSubmatch(e)
		if m == nil {
			continue
		}
		id, _ := strconv.Atoi(m[1])
		port, _ := strconv.Atoi(m[4])
		target := validate.ServiceTarget
		if model.WebKind(m[2]) {
			target = validate.WebServiceTarget // no link-local: cloud metadata (ADR-0020 §2)
		}
		if !model.ExtraIdentity(id) || port < 1 || port > 65535 || seen[id] || !target(m[3]) {
			continue
		}
		seen[id] = true
		out = append(out, model.Service{Kind: m[2], RemotePort: id, TargetHost: m[3], TargetPort: port, Public: m[5] != "" && model.WebKind(m[2])})
		if len(out) == model.MaxExtraServices {
			break
		}
	}
	return out
}

var updatesRe = regexp.MustCompile(`^(off|none|[0-9a-f]{12}(,[0-9a-f]{12}){0,3})$`)

var factRe = regexp.MustCompile(`^[A-Za-z0-9._:,-]{1,128}$`)

// userFactRe: a short account name (macOS and POSIX shapes), osverRe: 10.9.5,
// modelRe: hw.model (MacBookPro11,1), as the client trims it.
var (
	modelRe    = regexp.MustCompile(`^[A-Za-z0-9,.]{1,64}$`)
	userFactRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,31}$`)
	osverRe    = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){0,3}$`)
	// productRe: the client writes spaces as "_" and "(" ")" as "~", since
	// the line splits on spaces; serialRe: what firmware serials look like.
	productRe = regexp.MustCompile(`^[A-Za-z0-9._,~-]{1,80}$`)
	serialRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// productName turns a product= value back into words: "_" is a space and
// "~" a bracket, opening before a word and closing after one
// ("Mac_Studio_~2025~" → "Mac Studio (2025)"). "" if it is a placeholder.
func productName(v string) string {
	var b strings.Builder
	for i, r := range v {
		switch r {
		case '_':
			b.WriteByte(' ')
		case '~':
			if i == 0 || v[i-1] == '_' {
				b.WriteByte('(')
			} else {
				b.WriteByte(')')
			}
		default:
			b.WriteRune(r)
		}
	}
	s := strings.Join(strings.Fields(b.String()), " ")
	if placeholderFact(s) {
		return ""
	}
	return s
}

// placeholderFact: the strings firmware ships in place of a real product
// name or serial number ("To be filled by O.E.M.", "System Serial Number",
// "0123456789", "000000"), which say nothing about the machine.
func placeholderFact(v string) bool {
	k := strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, v)
	if k == "" || strings.Trim(k, k[:1]) == "" { // "0000", "xxxx"
		return true
	}
	switch k {
	case "na", "oem", "0123456789", "123456789", "1234567890":
		return true
	}
	// Placeholders also come in pairs: Linux joins vendor and product
	// ("System manufacturer System Product Name", "Default string Default
	// string"), so the value is one if nothing is left once they are removed.
	for _, p := range placeholders {
		k = strings.ReplaceAll(k, p, "")
	}
	return k == ""
}

var placeholders = []string{"tobefilledbyoem", "defaultstring", "notspecified", "notapplicable", "notavailable",
	"systemmanufacturer", "systemproductname", "systemserialnumber", "chassismanufacturer", "chassisserialnumber",
	"baseboardserialnumber", "type1productconfigid", "serialnumber", "unknown", "invalid", "empty", "none"}
