package tunnel

// SSH sign-in with certificates (ADR-0012, docs/specs/CLIENT_PROTOCOL.md §13).
// This widens what a device key can do, so the whole policy is here:
//
//   - Device → server: a separate login `<device ID>+login` with the device's
//     own key, only for an active ssh-r (script) device. It is never
//     registered as the device's tunnel, one per device at a time, at most
//     maxLoginLoginsPerMinute a minute, closed after loginTimeout. It may open
//     ONE session and run ONE command, and is sent nothing but the answer:
//     `login-ca v1 enable <account>` (a new CA for THIS device; the answer is
//     its public key) or `login-ca v1 disable` (the CA is deleted).
//   - The server never starts any of this: no control line exists for it, so
//     it cannot turn the feature on or choose the account.
//   - Everything else on this login is refused: global requests (forwards),
//     other channels, shell, pty, env, subsystems, any other command.
//
// A stolen device key gains no access here: the answer is a public key, and
// the device trusts a CA only after root on the device wrote it down.

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
)

// LoginCA keeps each device's CA (implemented by internal/device). An error's
// message is shown to the person at the device.
type LoginCA interface {
	// EnableLogin makes a new CA for the device, for one account, and returns
	// its public key line. Any earlier CA of the device is gone.
	EnableLogin(deviceID, account string) (publicLine string, err error)
	// DisableLogin deletes the device's CA; nil when there was none.
	DisableLogin(deviceID string) error
}

type loginCABox struct{ l LoginCA }

// SetLoginCA enables certificate sign-in setup. Without it the commands are refused.
func (s *Server) SetLoginCA(l LoginCA) {
	if l != nil {
		s.loginCA.Store(&loginCABox{l})
	}
}

func (s *Server) getLoginCA() LoginCA {
	if b := s.loginCA.Load(); b != nil {
		return b.l
	}
	return nil
}

const (
	loginTimeout            = 30 * time.Second // a +login connection's whole budget
	maxLoginLoginsPerMinute = 5                // a person runs this by hand
)

var (
	loginCARe    = regexp.MustCompile(`^login-ca v1 (?:enable ([A-Za-z_][A-Za-z0-9._-]{0,31})|disable)$`)
	errNoLoginCA = errors.New("this server does not support sign-in with certificates")
)

func (s *Server) acquireLoginLogin(deviceID string) bool {
	s.codeMu.Lock()
	defer s.codeMu.Unlock()
	ok, limited := admitLogin(s.loginLogins, s.loginStarts, deviceID, maxLoginLoginsPerMinute)
	if limited {
		countLoginCA("rate_limited")
	}
	return ok
}

func (s *Server) releaseLoginLogin(deviceID string) {
	s.codeMu.Lock()
	delete(s.loginLogins, deviceID)
	s.codeMu.Unlock()
}

func countLoginCA(outcome string) {
	metrics.Default.Inc("remotehound_tunnel_login_ca_requests_total", "Certificate sign-in setup commands by outcome (ADR-0012).", "outcome", outcome)
}

// serveLogin answers a +login connection: one session, one command, then close.
func (s *Server) serveLogin(ctx context.Context, sconn *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request, deviceID, ip string) {
	defer sconn.Close()
	t := time.AfterFunc(s.loginTimeout, func() { sconn.Close() })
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
			_ = nc.Reject(ssh.Prohibited, "login setup: one session, one command")
			continue
		}
		served = true
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go s.loginSession(ctx, ch, creqs, deviceID, log)
	}
}

func (s *Server) loginSession(ctx context.Context, ch ssh.Channel, reqs <-chan *ssh.Request, deviceID string, log *slog.Logger) {
	defer ch.Close()
	denied := func(reason string) {
		countLoginCA("denied")
		log.WarnContext(ctx, "Refused certificate sign-in setup", logx.Event("tunnel.login_ca"), slog.String("app.outcome", "denied"), slog.String("app.reason", reason))
	}
	for req := range reqs {
		var m struct{ Command string }
		if req.Type != "exec" || ssh.Unmarshal(req.Payload, &m) != nil {
			_ = req.Reply(false, nil) // pty-req, shell, env, subsystem, x11, agent forwarding, …
			continue
		}
		cmd := loginCARe.FindStringSubmatch(m.Command)
		if cmd == nil {
			_ = req.Reply(false, nil)
			denied("not a login-ca command")
			return // one command per login, refused or not
		}
		_ = req.Reply(true, nil)
		answer, action := "ok", "disable"
		var err error
		ca := s.getLoginCA()
		switch {
		case ca == nil:
			err = errNoLoginCA
		case cmd[1] != "":
			action = "enable"
			answer, err = ca.EnableLogin(deviceID, cmd[1])
		default:
			err = ca.DisableLogin(deviceID)
		}
		status := uint32(0)
		if err != nil {
			status = 1
			_, _ = io.WriteString(ch.Stderr(), "RemoteHound: "+cleanLogLine(err.Error())+"\n")
			denied(err.Error())
		} else {
			_, _ = io.WriteString(ch, strings.TrimSpace(answer)+"\n")
			countLoginCA(action)
			log.InfoContext(ctx, "Certificate sign-in setup", logx.Event("tunnel.login_ca"), slog.String("app.outcome", "success"), slog.String("app.action", action))
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
		return
	}
}
