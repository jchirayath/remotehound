package tunnel

// Terminal access (ADR-0020 §4). This widens who may sign in to the tunnel
// server, so the whole policy is here:
//
//   - A PERSON, never a device: the login `<user ID>+jump` with one of that
//     person's SSH public keys (ed25519, or RSA of 3072 bits or more), or
//     with a jump certificate (ADR-0021 5c): a user certificate signed by the
//     server's jump CA for exactly that login, within its validity, with no
//     critical options, on an allowed key that is no device's, and whose
//     serial the person still holds (closing the window, signing out, an
//     access change and a passkey reset take them all away). The Jump hooks
//     decide, at sign-in and again every jumpTick and before every channel:
//     terminal access on in Settings, the user an enabled admin
//     (terminal.use), their terminal window open, the key or certificate
//     still theirs. A "no" closes the login and everything it carries.
//   - It may open only "direct-tcpip" channels to `<device or service ID>.rh`
//     at a service's identity port (`dev_….rh:22`, `svc_….rh:10003`), each
//     checked like a Connect (device.connect, enabled, not at risk, approved,
//     forwarding; never a web page) and carried on the device's existing,
//     approved forward through the same session gate as a listener
//     connection (dialService). Each one is a session in connection history,
//     attributed to the person, and End in the console closes it.
//   - Everything else is refused: global requests (no -R, no keepalive
//     replies but "no"), session channels (no shell, exec, pty, subsystem,
//     agent), X11, any other target. At most maxJumpLogins logins per person
//     and maxJumpChannels channels per login.
//   - A device key still gets every "direct-tcpip" refused (handleChannel):
//     this file adds nothing a device can use. A jump login is never
//     registered as a device's tunnel.

import (
	"context"
	"crypto/rsa"
	"crypto/subtle"
	"errors"
	"io"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
)

// Jump decides terminal access (implemented by internal/device).
type Jump interface {
	// JumpKey reports whether key may sign in as userID now, and its key ID.
	// known: the key is one of userID's even though it may not sign in now
	// (window closed, setting off): a policy refusal, not a failure signal.
	JumpKey(userID string, key ssh.PublicKey) (keyID string, ok, known bool)
	// JumpCA is the jump CA's public key (ADR-0021 5c), nil before the
	// first certificate is issued: then no certificate signs in.
	JumpCA() ssh.PublicKey
	// JumpCert reports whether the jump certificate with serial, on key,
	// may sign in as userID now, and its ID ("crt_…"); known as for JumpKey.
	// The tunnel has checked the CA's signature, principal and validity.
	JumpCert(userID string, serial uint64, key ssh.PublicKey) (certID string, ok, known bool)
	// JumpLive is "" while userID, signed in with keyID, may keep the login;
	// otherwise why not.
	JumpLive(userID, keyID string) string
	// JumpTarget checks that userID may reach host:port now (Connect's
	// checks) and returns the device and the service's key. An error's
	// message is shown to the person.
	JumpTarget(ctx context.Context, userID, host string, port int) (deviceID, svcKey string, err error)
	// AdmitJump is the session gate for a jump connection: the service still
	// approved and the device not at risk. Unlike a console connection it
	// never takes an admin's pending "connect anyway".
	AdmitJump(deviceID, svcKey string) bool
	// JumpOpened records the session sessionID attributed to userID and
	// audits it; false refuses the connection. JumpClosed ends it.
	JumpOpened(sessionID, userID, deviceID, svcKey, clientAddr string) bool
	JumpClosed(sessionID string, bytesIn, bytesOut int64)
}

type jumpBox struct{ j Jump }

// SetJump enables terminal access. Without it every jump login is refused.
func (s *Server) SetJump(j Jump) {
	if j != nil {
		s.jump.Store(&jumpBox{j})
	}
}

func (s *Server) getJump() Jump {
	if b := s.jump.Load(); b != nil {
		return b.j
	}
	return nil
}

const (
	jumpSuffix       = "+jump"
	jumpTick         = 15 * time.Second // an open login is checked again this often
	maxJumpLogins    = 4                // per person at once
	maxJumpChannels  = 16               // per login at once
	maxJumpRefusals  = 20               // refused targets before the login is closed
	minPersonRSABits = 3072
)

var userRe = regexp.MustCompile(`^usr_[a-z0-9]{6,40}$`)

// PersonKeyAllowed reports whether key may be a person's terminal-access key:
// ed25519, or RSA of 3072 to 8192 bits.
func PersonKeyAllowed(key ssh.PublicKey) bool {
	switch key.Type() {
	case ssh.KeyAlgoED25519:
		return true
	case ssh.KeyAlgoRSA:
		ck, ok := key.(ssh.CryptoPublicKey)
		if !ok {
			return false
		}
		pk, ok := ck.CryptoPublicKey().(*rsa.PublicKey)
		return ok && pk.N.BitLen() >= minPersonRSABits && pk.N.BitLen() <= maxDeviceRSABits
	}
	return false
}

func countJump(outcome string) {
	metrics.Default.Inc("remotehound_tunnel_jump_total", "Terminal access logins and channels by outcome (ADR-0020).", "outcome", outcome)
}

// authJump admits `<user ID>+jump` with one of that person's keys.
func (s *Server) authJump(meta ssh.ConnMetadata, userID string, key ssh.PublicKey) (*ssh.Permissions, error) {
	j := s.getJump()
	if j == nil {
		return authFail(meta, "terminal access is off")
	}
	if !userRe.MatchString(userID) {
		return authFail(meta, "malformed jump login")
	}
	if cert, ok := key.(*ssh.Certificate); ok {
		return s.authJumpCert(meta, j, userID, cert)
	}
	if !PersonKeyAllowed(key) {
		return authFail(meta, "jump key is not ed25519 or RSA (3072+ bits)")
	}
	keyID, ok, known := j.JumpKey(userID, key)
	if !ok {
		countJump("denied")
		if known { // the person's own key outside their window: no ban signal
			return authRefuse(meta, "terminal access not open")
		}
		return authFail(meta, "jump login refused")
	}
	countJump("signed_in")
	return &ssh.Permissions{Extensions: map[string]string{"jump_user": userID, "jump_key": keyID, "key_fp": ssh.FingerprintSHA256(key)}}, nil
}

// authJumpCert admits `<user ID>+jump` with a jump certificate (ADR-0021 5c).
// The SSH layer has already checked that the client holds cert.Key's
// private key; here the certificate itself is checked, then the person.
func (s *Server) authJumpCert(meta ssh.ConnMetadata, j Jump, userID string, cert *ssh.Certificate) (*ssh.Permissions, error) {
	ca := j.JumpCA()
	if ca == nil {
		return authFail(meta, "no jump certificate was issued")
	}
	// Exactly one principal, this login: x/crypto (like OpenSSH) treats a
	// certificate without principals as valid for any.
	if len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != meta.User() {
		return authFail(meta, "jump certificate is not for this login")
	}
	if cert.CertType != ssh.UserCert || !PersonKeyAllowed(cert.Key) {
		return authFail(meta, "jump certificate is not a user certificate on an allowed key")
	}
	if _, nested := cert.Key.(*ssh.Certificate); nested {
		return authFail(meta, "jump certificate on a certificate")
	}
	want := ca.Marshal()
	checker := ssh.CertChecker{IsUserAuthority: func(auth ssh.PublicKey) bool { return subtle.ConstantTimeCompare(auth.Marshal(), want) == 1 }}
	// CheckCert: signed by the jump CA, for exactly this login, within its
	// validity, and no critical option (none is supported).
	if err := checker.CheckCert(meta.User(), cert); err != nil || !checker.IsUserAuthority(cert.SignatureKey) {
		return authFail(meta, "jump certificate refused")
	}
	certID, ok, known := j.JumpCert(userID, cert.Serial, cert.Key)
	if !ok {
		countJump("denied")
		if known {
			return authRefuse(meta, "terminal access not open")
		}
		return authFail(meta, "jump certificate not held")
	}
	countJump("signed_in_certificate")
	return &ssh.Permissions{Extensions: map[string]string{"jump_user": userID, "jump_key": certID, "key_fp": ssh.FingerprintSHA256(cert.Key),
		"jump_serial": strconv.FormatUint(cert.Serial, 10)}}, nil
}

// jumpConn is one open jump login.
type jumpConn struct {
	conn     *ssh.ServerConn
	closeOne sync.Once
	mu       sync.Mutex
	reason   string
}

func (jc *jumpConn) close(reason string) {
	jc.closeOne.Do(func() {
		jc.mu.Lock()
		jc.reason = reason
		jc.mu.Unlock()
		jc.conn.Close()
	})
}

func (jc *jumpConn) why() string {
	jc.mu.Lock()
	defer jc.mu.Unlock()
	if jc.reason == "" {
		return "client_closed"
	}
	return jc.reason
}

func (s *Server) addJump(userID string, jc *jumpConn) bool {
	s.jumpMu.Lock()
	defer s.jumpMu.Unlock()
	m := s.jumps[userID]
	if len(m) >= maxJumpLogins {
		return false
	}
	if m == nil {
		m = map[*jumpConn]struct{}{}
		s.jumps[userID] = m
	}
	m[jc] = struct{}{}
	return true
}

func (s *Server) dropJump(userID string, jc *jumpConn) {
	s.jumpMu.Lock()
	defer s.jumpMu.Unlock()
	delete(s.jumps[userID], jc)
	if len(s.jumps[userID]) == 0 {
		delete(s.jumps, userID)
	}
}

// EndJump closes every jump login of userID ("" = everyone's) and what they
// carry: window closed, key deleted, access changed, terminal access off.
// It returns how many it closed.
func (s *Server) EndJump(userID, reason string) int {
	s.jumpMu.Lock()
	var list []*jumpConn
	for u, m := range s.jumps {
		if userID != "" && u != userID {
			continue
		}
		for jc := range m {
			list = append(list, jc)
		}
	}
	s.jumpMu.Unlock()
	for _, jc := range list {
		jc.close(reason)
	}
	return len(list)
}

// directTCPPayload is RFC 4254 §7.2.
type directTCPPayload struct {
	Host       string
	Port       uint32
	OriginAddr string
	OriginPort uint32
}

func (s *Server) serveJump(ctx context.Context, sconn *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request, userID, keyID, ip string) {
	j := s.getJump()
	jc := &jumpConn{conn: sconn}
	l := logx.L().With(slog.String("user.id", userID), slog.String("client.address", ip))
	if j == nil || !s.addJump(userID, jc) {
		countJump("too_many")
		l.Warn("Terminal access login refused: too many open", logx.Event("tunnel.jump"), slog.String("app.outcome", "denied"))
		sconn.Close()
		return
	}
	defer s.dropJump(userID, jc)
	l.Info("Terminal access login opened", logx.Event("tunnel.jump"), slog.String("app.outcome", "success"))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		jc.close("shutdown")
	}()
	go func() { // no global request is honored: no -R, no "tcpip-forward"
		for r := range reqs {
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()
	go func() { // checked again while open: window end, demotion, key removal
		s.jumpMu.Lock()
		tick := s.jumpTick
		s.jumpMu.Unlock()
		t := time.NewTicker(tick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if why := j.JumpLive(userID, keyID); why != "" {
					jc.close(why)
					return
				}
				if !keepalive(sconn, s.jumpTick) { // a peer gone quiet frees its slot
					jc.close("keepalive_lost")
					return
				}
			}
		}
	}()
	sem := make(chan struct{}, maxJumpChannels)
	var wg sync.WaitGroup
	var refusals atomic.Int32
	refuse := func() {
		if refusals.Add(1) == maxJumpRefusals {
			l.Warn("Terminal access login closed: too many refused connections", logx.Event("tunnel.jump"), slog.String("app.outcome", "denied"))
			jc.close("too_many_refusals")
		}
	}
	for nc := range chans {
		if nc.ChannelType() != "direct-tcpip" {
			countJump("refused_channel")
			refuse()
			_ = nc.Reject(ssh.Prohibited, "terminal access carries only connections to a device's services (ssh -J)")
			continue
		}
		if why := j.JumpLive(userID, keyID); why != "" {
			_ = nc.Reject(ssh.Prohibited, "terminal access ended: "+why)
			jc.close(why)
			continue
		}
		var p directTCPPayload
		if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil || p.Port == 0 || p.Port > 65535 {
			countJump("refused_target")
			refuse()
			_ = nc.Reject(ssh.ConnectionFailed, "malformed target")
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			countJump("too_many")
			_ = nc.Reject(ssh.ResourceShortage, "too many connections on this login")
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			s.jumpChannel(ctx, j, nc, p, userID, ip, l, refuse)
		}()
	}
	jc.close("client_closed") // chans ends when the connection does; an earlier reason stays
	cancel()
	wg.Wait()
	l.Info("Terminal access login closed", logx.Event("tunnel.jump"), slog.String("app.reason", jc.why()))
}

// jumpChannel checks and carries one direct-tcpip channel.
func (s *Server) jumpChannel(ctx context.Context, j Jump, nc ssh.NewChannel, p directTCPPayload, userID, ip string, l *slog.Logger, refuse func()) {
	host := strings.ToLower(p.Host)
	deviceID, svcKey, err := j.JumpTarget(ctx, userID, host, int(p.Port))
	if err != nil {
		countJump("refused_target")
		refuse()
		e := apierr.As(err)
		l.Warn("Terminal access connection refused", logx.Event("tunnel.jump"), slog.String("app.outcome", "denied"),
			slog.String("app.target", safeTarget(host)+":"+strconv.Itoa(int(p.Port))), slog.String("error.type", e.Code))
		_ = nc.Reject(ssh.Prohibited, e.Detail)
		return
	}
	// The session ID names the connection from the start, so End in the
	// console finds it however early it is selected.
	sid := ids.New("ses")
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	c, err := s.dialService(dctx, deviceID, svcKey, "127.0.0.1", "", sid, j.AdmitJump)
	cancel()
	if err != nil {
		countJump("unreachable")
		msg := "the device is not forwarding this service now"
		if !errors.Is(err, ErrNoForward) {
			msg = "the device did not answer"
		}
		_ = nc.Reject(ssh.ConnectionFailed, msg)
		return
	}
	if !j.JumpOpened(sid, userID, deviceID, svcKey, ip) { // no session, no connection
		c.Close()
		_ = nc.Reject(ssh.ResourceShortage, "the connection could not be recorded; try again")
		return
	}
	ch, creqs, err := nc.Accept()
	if err != nil {
		c.Close()
		j.JumpClosed(sid, 0, 0)
		return
	}
	go ssh.DiscardRequests(creqs)
	countJump("carried")
	fromDevice := make(chan struct{})
	go func() { _, _ = io.Copy(c, ch); _ = c.CloseWrite() }() // the person's EOF is passed on; the device may still answer
	go func() { _, _ = io.Copy(ch, c); close(fromDevice) }()
	select { // the device side ending (or End in the console) ends the connection
	case <-fromDevice:
	case <-ctx.Done():
	}
	ch.Close()
	c.Close()
	in, out := c.Bytes()
	j.JumpClosed(sid, in, out)
}

// keepalive asks the client for a reply and reports whether it came within
// wait.
func keepalive(sconn *ssh.ServerConn, wait time.Duration) bool {
	res := make(chan bool, 1)
	go func() {
		_, _, err := sconn.SendRequest("keepalive@openssh.com", true, nil)
		res <- err == nil // a "no" reply is still a reply
	}()
	select {
	case ok := <-res:
		return ok
	case <-time.After(wait):
		return false
	}
}

// safeTarget keeps a logged target to the characters a target can have.
func safeTarget(h string) string {
	if len(h) > 80 {
		h = h[:80]
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return "invalid"
		}
	}
	return h
}
