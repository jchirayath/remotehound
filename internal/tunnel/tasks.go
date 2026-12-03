package tunnel

// Device tasks (ADR-0007, docs/specs/CLIENT_PROTOCOL.md §12). This widens what
// a device key can do, so the whole policy is here and nowhere else:
//
//   - Server → device: the control line `task <run-id>` on the device's live
//     tunnel, only when that tunnel logged in with `agent v2` and reported a
//     task level other than "off" (NotifyTask). Typed tunnels never get it.
//   - Device → server: a separate login `<device ID>+task` with the device's
//     own key, only for an active ssh-r (script) device. It is never
//     registered as the device's tunnel, one per device at a time, closed
//     after taskTimeout. It may open ONE session and run ONE command:
//     `task-fetch v1 <run-id>` (refused unless the device's live tunnel is
//     agent v2 with a level other than off) or
//     `task-result v1 <run-id> <status> <exit>` with the output on stdin,
//     capped at maxTaskOutput (refused unless the live tunnel is agent v2).
//     Run IDs are looked up for THIS device only: another device's run, an
//     unknown one, or one not waiting answers the same "not-found".
//   - Everything else on a task login is refused: global requests (forwards),
//     other channels, shell, pty, env, subsystems, any other command.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"regexp"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/model"
)

// Tasks serves the runner's fetches and results (implemented by internal/tasks).
type Tasks interface {
	// Fetch returns the JSON payload of the device's run waiting to be
	// fetched and marks it fetched; ErrTaskNotFound for anything else.
	Fetch(deviceID, runID string) ([]byte, error)
	// Result records a run's result. A repeat for a final run is accepted
	// (nil): delivery is at-least-once. ErrTaskNotFound when the run is not
	// this device's or not expected.
	Result(deviceID, runID string, r TaskResult) error
}

// TaskResult is what `task-result v1` carried.
type TaskResult struct {
	Status    string
	Exit      int
	Output    []byte
	Truncated bool // the device sent more than maxTaskOutput
}

// ErrTaskNotFound is the one answer for every run a device may not see.
var ErrTaskNotFound = errors.New("not-found")

type tasksBox struct{ t Tasks }

// SetTasks enables task logins. Without it they are refused.
func (s *Server) SetTasks(t Tasks) {
	if t != nil {
		s.tasks.Store(&tasksBox{t})
	}
}

func (s *Server) getTasks() Tasks {
	if b := s.tasks.Load(); b != nil {
		return b.t
	}
	return nil
}

const (
	taskTimeout   = 60 * time.Second // a task login's whole budget
	maxTaskOutput = 256 << 10        // bytes of output kept from task-result

	maxTaskLoginsPerMinute = 30
)

var (
	taskFetchRe  = regexp.MustCompile(`^task-fetch v1 (run_[a-z0-9]{6,40})$`)
	taskResultRe = regexp.MustCompile(`^task-result v1 (run_[a-z0-9]{6,40}) (done|failed|timed_out|refused|interrupted|expired|skipped) (-1|[0-9]{1,3})$`)
	runIDRe      = regexp.MustCompile(`^run_[a-z0-9]{6,40}$`)
)

// LiveAgent reports the live tunnel's agent protocol and task level
// (0, "off" when the device has no live script tunnel).
func (s *Server) LiveAgent(deviceID string) (int, string) {
	s.mu.RLock()
	dc := s.conns[deviceID]
	s.mu.RUnlock()
	if dc == nil {
		return 0, model.TaskLevelOff
	}
	dc.mu.Lock()
	defer dc.mu.Unlock()
	if dc.manual || dc.session == nil || dc.closed {
		return 0, model.TaskLevelOff
	}
	lvl := dc.taskLevel
	if lvl == "" {
		lvl = model.TaskLevelOff
	}
	return dc.proto, lvl
}

// NotifyTask sends `task <run-id>` on the device's live tunnel. It sends
// nothing (false) unless that tunnel is agent v2 with a level other than off.
// The write never blocks the caller.
func (s *Server) NotifyTask(deviceID, runID string) bool {
	if !runIDRe.MatchString(runID) {
		return false
	}
	proto, lvl := s.LiveAgent(deviceID)
	if proto < 2 || lvl == model.TaskLevelOff {
		return false
	}
	s.mu.RLock()
	dc := s.conns[deviceID]
	s.mu.RUnlock()
	if dc == nil {
		return false
	}
	// A non-reading client must not stall the scheduler (so the write runs in
	// its own goroutine), nor pile goroutines up: at most maxTaskWrites writes
	// may be in flight per connection. Beyond that the run stays pending and
	// the dispatcher tries again on its next tick. A stuck write ends when the
	// connection closes.
	if dc.taskWrites.Add(1) > maxTaskWrites {
		dc.taskWrites.Add(-1)
		return false
	}
	go func() {
		defer dc.taskWrites.Add(-1)
		dc.control("task " + runID)
	}()
	return true
}

// maxTaskWrites bounds in-flight `task` control-line writes per connection.
const maxTaskWrites = 4

// acquireTaskLogin admits one task login per device at a time, and at most
// maxTaskLoginsPerMinute a minute: a runner needs a few per run, and a stolen
// key looping fetches must not keep the store busy.
func (s *Server) acquireTaskLogin(deviceID string) bool {
	s.codeMu.Lock()
	defer s.codeMu.Unlock()
	ok, limited := admitLogin(s.taskLogins, s.taskStarts, deviceID, maxTaskLoginsPerMinute)
	if limited {
		metrics.Default.Inc("remotehound_tunnel_task_requests_total", "Task logins' commands by outcome (ADR-0007).", "outcome", "rate_limited")
	}
	return ok
}

// admitLogin lets deviceID open one more single-command login (+task,
// +login) unless one is open or perMinute were started in the last minute
// (limited). The caller holds the lock for both maps and deletes the device
// from open when the login ends.
func admitLogin(open map[string]bool, starts map[string][]time.Time, deviceID string, perMinute int) (ok, limited bool) {
	if open[deviceID] {
		return false, false
	}
	now := time.Now()
	recent := starts[deviceID][:0]
	for _, t := range starts[deviceID] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= perMinute {
		starts[deviceID] = recent
		return false, true
	}
	if len(starts) > 16384 {
		clear(starts) // bounded: forget everyone rather than grow
	}
	starts[deviceID] = append(recent, now)
	open[deviceID] = true
	return true, false
}

func (s *Server) releaseTaskLogin(deviceID string) {
	s.codeMu.Lock()
	delete(s.taskLogins, deviceID)
	s.codeMu.Unlock()
}

// serveTask answers a task login: one session, one command, then close.
func (s *Server) serveTask(ctx context.Context, sconn *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request, deviceID, ip string) {
	defer sconn.Close()
	t := time.AfterFunc(s.taskTimeout, func() { sconn.Close() })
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
			_ = nc.Reject(ssh.Prohibited, "task login: one session, one command")
			continue
		}
		served = true
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go s.taskSession(ctx, ch, creqs, deviceID, log)
	}
}

func taskDenied(log *slog.Logger, ctx context.Context, reason string) {
	metrics.Default.Inc("remotehound_tunnel_task_requests_total", "Task logins' commands by outcome (ADR-0007).", "outcome", "denied")
	log.WarnContext(ctx, "Refused task command", logx.Event("tunnel.task"), slog.String("app.outcome", "denied"), slog.String("app.reason", reason))
}

func (s *Server) taskSession(ctx context.Context, ch ssh.Channel, reqs <-chan *ssh.Request, deviceID string, log *slog.Logger) {
	defer ch.Close()
	exit := func(code uint32) {
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
	}
	for req := range reqs {
		var m struct{ Command string }
		if req.Type != "exec" || ssh.Unmarshal(req.Payload, &m) != nil {
			_ = req.Reply(false, nil) // pty-req, shell, env, subsystem, x11, agent forwarding, …
			continue
		}
		fetch := taskFetchRe.FindStringSubmatch(m.Command)
		result := taskResultRe.FindStringSubmatch(m.Command)
		if fetch == nil && result == nil {
			_ = req.Reply(false, nil)
			taskDenied(log, ctx, "not a task command")
			return // one command per task login, refused or not
		}
		tk := s.getTasks()
		proto, lvl := s.LiveAgent(deviceID)
		refuse := ""
		switch {
		case tk == nil:
			refuse = "this server does not run device tasks"
		case proto < 2:
			refuse = "no live agent v2 tunnel for this device (update the client and let it connect)"
		case fetch != nil && lvl == model.TaskLevelOff:
			refuse = "tasks are off on this device"
		}
		_ = req.Reply(true, nil)
		if refuse != "" {
			_, _ = io.WriteString(ch.Stderr(), "RemoteHound: "+refuse+"\n")
			exit(1)
			taskDenied(log, ctx, refuse)
			return
		}
		if fetch != nil {
			payload, err := tk.Fetch(deviceID, fetch[1])
			if err != nil {
				_, _ = io.WriteString(ch.Stderr(), "not-found\n")
				exit(1)
				taskDenied(log, ctx, "task-fetch: "+err.Error())
				return
			}
			_, _ = ch.Write(append(bytes.TrimRight(payload, "\n"), '\n'))
			exit(0)
			metrics.Default.Inc("remotehound_tunnel_task_requests_total", "Task logins' commands by outcome (ADR-0007).", "outcome", "fetch")
			log.InfoContext(ctx, "Task fetched", logx.Event("tunnel.task"), slog.String("app.outcome", "success"), slog.String("app.task.run_id", fetch[1]))
			return
		}
		code, _ := strconv.Atoi(result[3])
		if code > 255 {
			_, _ = io.WriteString(ch.Stderr(), "RemoteHound: exit code out of range\n")
			exit(1)
			taskDenied(log, ctx, "task-result: exit code out of range")
			return
		}
		out, err := io.ReadAll(io.LimitReader(ch, maxTaskOutput+1))
		if err != nil {
			exit(1)
			return
		}
		truncated := len(out) > maxTaskOutput
		if truncated {
			out = out[:maxTaskOutput]
		}
		if err := tk.Result(deviceID, result[1], TaskResult{Status: result[2], Exit: code, Output: out, Truncated: truncated}); err != nil {
			msg := "not-found"
			if !errors.Is(err, ErrTaskNotFound) {
				msg = "RemoteHound: the result was not stored; send it again later"
			}
			_, _ = io.WriteString(ch.Stderr(), msg+"\n")
			exit(1)
			taskDenied(log, ctx, "task-result: "+err.Error())
			return
		}
		_, _ = io.WriteString(ch, "ok\n")
		exit(0)
		metrics.Default.Inc("remotehound_tunnel_task_requests_total", "Task logins' commands by outcome (ADR-0007).", "outcome", "result")
		log.InfoContext(ctx, "Task result received", logx.Event("tunnel.task"), slog.String("app.outcome", "success"),
			slog.String("app.task.run_id", result[1]), slog.String("app.task.status", result[2]))
		return
	}
}
