package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/connections"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/jobs"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/geo"
	"github.com/jchirayath/remotehound/internal/health"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/notify"
	"github.com/jchirayath/remotehound/internal/posture"
	"github.com/jchirayath/remotehound/internal/rollout"
	"github.com/jchirayath/remotehound/internal/secscan"
	"github.com/jchirayath/remotehound/internal/tasks"
)

// registerJobs declares every background job (CORE-10). Each one is
// idempotent and safe to "Run now" from the Debug screen.
func (a *App) registerJobs() {
	// Always registered: push/chat channels can be added at runtime (the
	// jobs do nothing while neither email nor a channel is set up).
	{
		a.Jobs.Register(jobs.Job{
			Name: notify.SendJob, Description: "Sends queued notifications to admins' email and to push/chat channels (new devices, new device addresses, firewall changes).",
			Interval: 10 * time.Second, Timeout: 2 * time.Minute, Quiet: true, Run: a.Notifier.SendQueued,
		})
		a.Jobs.Register(jobs.Job{
			Name: notify.DigestJob, Description: "Sends the security digest email when something happened in the last 15 minutes (refused/forged knocks, wrong codes, failed sign-ins, blocked-traffic spikes).",
			Interval: notify.DigestInterval, Timeout: 2 * time.Minute, Run: a.Notifier.Digest,
		})
	}
	if a.Firewall.Configured() {
		a.Jobs.Register(jobs.Job{
			Name: firewall.JobName, Description: "Pushes the firewall allowlist to the rh-firewall helper and reads back what the host applied (also runs after every change).",
			Interval: time.Minute, Timeout: 30 * time.Second, Quiet: true,
			Run: a.Firewall.Sync,
		})
		a.Jobs.Register(jobs.Job{
			Name: firewall.RulesJobName, Description: "Pushes the country sets and the kernel rate limits (Settings → Country rules) to rh-firewall when they change: a new location file, another country list or mode (does nothing for an older helper).",
			Interval: time.Minute, Timeout: 3 * time.Minute, Quiet: true,
			Run: a.Firewall.SyncRules,
		})
		a.Jobs.Register(jobs.Job{
			Name: firewall.KnockJobName, Description: "Fetches knock datagrams from rh-firewall, verifies them and opens the knocking device's address (does nothing when knocking is off on the helper).",
			Interval: 2 * time.Second, Timeout: 15 * time.Second, Quiet: true,
			Run: a.Firewall.PollKnocks,
		})
		a.Jobs.Register(jobs.Job{
			Name: firewall.BanJobName, Description: "Bans sources that keep failing (tunnel logins, enrollment codes, knock sprays with TCP evidence) on every protected port for a while, when Settings turn automatic bans on; forgets old bans.",
			Interval: 5 * time.Second, Timeout: 30 * time.Second, Quiet: true,
			Run: a.Firewall.ProcessBans,
		})
	}
	a.Jobs.Register(jobs.Job{
		Name: geo.JobName, Description: "IP location: when Settings turn it on, downloads this month's DB-IP Lite databases (country or city, and network operator) and checks them before use; does nothing while it is off or the files are current.",
		Interval: 6 * time.Hour, Timeout: 15 * time.Minute, Run: a.Geo.Update,
	})
	a.Jobs.Register(jobs.Job{
		Name: tasks.SchedulerJob, Description: "Device tasks: starts due schedules, sends waiting runs to online devices (within each task's concurrency), marks runs missed when their window passed, and pauses rollouts over their failure rate.",
		Interval: 30 * time.Second, Timeout: 25 * time.Second, Quiet: true, Run: a.Tasks.Tick,
	})
	a.Jobs.Register(jobs.Job{
		Name: rollout.JobName, Description: "Automatic client updates (ADR-0023): while Settings turn them on, starts signed client updates on the canary devices, then after the soak time on the rest a batch at a time, and pauses a rollout when an update fails. Does nothing (and writes nothing) while there is nothing to start.",
		Interval: rollout.Interval, Timeout: 50 * time.Second, Quiet: true, Run: a.Rollouts.Tick,
	})
	a.Jobs.Register(jobs.Job{
		Name: health.JobName, Description: "Device health: keeps the daily health collection schedule in line with Settings, and sends devices that newly turned critical to the health digest (once per device and rule a day).",
		Interval: 15 * time.Minute, Timeout: time.Minute, Run: a.Health.Evaluate,
	})
	a.Jobs.Register(jobs.Job{
		Name: posture.JobName, Description: "Device posture: keeps the security posture check schedule in line with Settings, and drops the posture records of deleted devices.",
		Interval: 15 * time.Minute, Timeout: time.Minute, Run: a.Posture.Sync,
	})
	a.Jobs.Register(jobs.Job{
		Name: secscan.JobName, Description: "Security scans: drops the scan reports of deleted devices (each device keeps its last 5).",
		Interval: time.Hour, Timeout: time.Minute, Run: a.Scans.Prune,
	})
	a.Jobs.Register(jobs.Job{
		Name: tasks.RetentionJob, Description: "Deletes finished device task runs and their output older than the task output retention setting (default 90 days).",
		Interval: time.Hour, Timeout: 5 * time.Minute, Run: a.Tasks.Purge,
	})
	a.Jobs.Register(jobs.Job{
		Name: "guac-health", Description: "Validates the Guacamole integration (reachability, guacd handshake, JSON auth round-trip, clocks).",
		Interval: 30 * time.Second, Timeout: 20 * time.Second, Quiet: true,
		Run: func(ctx context.Context) error {
			prev := a.Guac.Health()
			rep := a.Guac.RunPeriodic(ctx)
			now := a.Guac.Health()
			if prev != now && prev != "unknown" {
				lvl := slog.LevelWarn
				if now == "ok" {
					lvl = slog.LevelInfo
				}
				logx.L().Log(ctx, lvl, "Guacamole integration changed state", logx.Event("integration.state"),
					slog.String("app.from", prev), slog.String("app.to", now))
			}
			if rep.Overall == "fail" {
				return errors.New("integration check failing (see Integration screen)")
			}
			return nil
		},
	})
	a.Jobs.Register(jobs.Job{
		Name: "guacamole-session-expiry", Description: "Ends remote desktops whose RemoteHound sign-in has ended: past the idle or absolute session limit in Settings (an open desktop counts as use), or the user was deleted, disabled or signed out everywhere.",
		Interval: time.Minute, Timeout: 30 * time.Second, Quiet: true,
		Run: func(ctx context.Context) error { return a.API.ExpireGuacSessions(ctx) }, // a.API is set after the jobs are declared
	})
	a.Jobs.Register(jobs.Job{
		Name: "web-signin-expiry", Description: "Ends sign-ins on device web pages (ADR-0020) that may no longer be used: signed out, access or service changed, device at risk, or past the session limits in Settings.",
		Interval: 30 * time.Second, Timeout: 20 * time.Second, Quiet: true,
		Run: func(ctx context.Context) error { return a.API.ExpireWebSignIns(ctx) },
	})
	a.Jobs.Register(jobs.Job{
		Name: "session-reconcile", Description: "Closes session records left open by a crash or restart (no live tunnel connection behind them).",
		Interval: 5 * time.Minute, Timeout: time.Minute,
		Run: func(ctx context.Context) error {
			live := map[string]bool{}
			for _, in := range a.Tunnel.Infos() {
				for _, f := range in.Forwards {
					if f.ActiveConns > 0 {
						live[in.DeviceID] = true
					}
				}
			}
			web := map[string]bool{}
			if a.API != nil && a.API.WebProxy != nil {
				web = a.API.WebProxy.Sessions() // a web-page sign-in is live with no connection open
			}
			n := 0
			err := a.Store.Update(func(s *model.State) error {
				for id, ss := range s.Sessions {
					if ss.EndedAt.IsZero() && !live[ss.DeviceID] && !web[id] && time.Since(ss.StartedAt) > time.Minute {
						ss.EndedAt = time.Now().UTC()
						ss.Touch(ss.EndedAt)
						n++
					}
				}
				return nil
			})
			if n > 0 {
				logx.L().InfoContext(ctx, "Closed stale session records", logx.Event("session.reconcile"), slog.Int("app.count", n))
			}
			return err
		},
	})
	a.Jobs.Register(jobs.Job{
		Name: connections.JobName, Description: "Connection history: notes that RemoteHound is running (so its own downtime is never counted as a device being offline) and closes connection records whose tunnel is gone.",
		Interval: time.Minute, Timeout: 30 * time.Second, Quiet: true, Run: a.History.Beat,
	})
	a.Jobs.Register(jobs.Job{
		Name: "retention", Description: "Applies retention: expired enrollment codes, old sessions, old connection history, old recordings and audit records.",
		Interval: time.Hour, Timeout: 10 * time.Minute,
		Run: a.retention,
	})
	a.Jobs.Register(jobs.Job{
		Name: "store-snapshot", Description: "Writes a daily snapshot of the state file (7 kept) — the fallback if state.json and its .bak are both unreadable.",
		Interval: 24 * time.Hour, Timeout: time.Minute,
		Run: func(ctx context.Context) error {
			p, err := a.Store.Snapshot()
			if err == nil {
				logx.L().InfoContext(ctx, "State snapshot written", logx.Event("store.snapshot"), slog.String("app.file", filepath.Base(p)))
			}
			return err
		},
	})
	a.Jobs.Register(jobs.Job{
		Name: StateIntegrityJob, Description: "Checks that state.json is what RemoteHound last wrote (ADR-0018).",
		Interval: time.Minute, Timeout: 30 * time.Second,
		Run: func(ctx context.Context) error { return checkStateFile(ctx, a.Store, a.Audit) },
	})
	a.Jobs.Register(jobs.Job{
		Name: "audit-verify", Description: "Recomputes the audit hash chain and reports the first edited or missing record.",
		Interval: 6 * time.Hour, Timeout: 5 * time.Minute,
		Run: func(ctx context.Context) error {
			n, err := a.Audit.Verify()
			if err != nil {
				logx.L().ErrorContext(ctx, "Audit chain verification failed", logx.Event("audit.verify"), logx.Err(err))
				a.auditBroken.report(ctx, a.Audit, err) // ADR-0018: emailed, once per problem
				return err
			}
			logx.L().InfoContext(ctx, "Audit chain verified", logx.Event("audit.verify"), slog.Int("app.records", n))
			return nil
		},
	})
	if a.Cfg.BundleLog != "" {
		t := &tailer{path: a.Cfg.BundleLog}
		a.Jobs.Register(jobs.Job{
			Name: "bundle-log-tail", Description: "Reads new container log lines (vector profile) into the Logs screen as source=bundle.",
			Interval: 2 * time.Second, Timeout: 2 * time.Second, Quiet: true,
			Run: t.poll,
		})
	}
}

func (a *App) retention(ctx context.Context) error {
	var st model.Settings
	a.Store.View(func(s *model.State) { st = s.Settings })
	now := time.Now().UTC()
	var expired int
	err := a.Store.Update(func(s *model.State) error {
		for id, e := range s.Enrollments {
			// Keep used/expired codes for a week so the UI can show what happened.
			if e.State(now) != "open" && now.Sub(e.ExpiresAt) > 7*24*time.Hour {
				delete(s.Enrollments, id)
				expired++
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// A failure here (logged there) must not keep recordings and audit records
	// past their time: the job goes on and reports it at the end.
	// Ended sessions are in the history (live ones are never pruned).
	// A history that does not check out is left untouched (ErrHistoryBroken):
	// the state-integrity job, which checks the whole file, signals it.
	sessions, sessionsErr := a.Store.PruneHistory(map[string]time.Time{store.KindSession: now.AddDate(0, 0, -st.SessionRetentionDays)})
	if sessionsErr != nil {
		logx.L().WarnContext(ctx, "Session history retention could not run", logx.Event("retention.sessions"), logx.Err(sessionsErr))
	}
	conns, historyErr := a.History.Purge(now.AddDate(0, 0, -st.ConnectionRetentionDays))
	recs, err := pruneRecordings(a.Cfg.RecordingsDir, now.AddDate(0, 0, -st.RecordingRetentionDays))
	if err != nil {
		logx.L().WarnContext(ctx, "Recording retention could not run", logx.Event("retention.recordings"), logx.Err(err))
	}
	dropped, err := a.Audit.Prune(now.AddDate(0, 0, -st.AuditRetentionDays))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("audit prune: %w", err)
	}
	// Values kept readable for a while (a refused sign-in's email, a file
	// transfer's name) become their keyed hash once due; no record's hash changes.
	redacted, err := a.Audit.RedactDue(now)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("audit redaction: %w", err)
	}
	if dropped+redacted > 0 {
		a.Audit.Record(ctx, "audit.retention", audit.Success, "audit", map[string]any{"dropped": dropped, "redacted": redacted})
	}
	if expired+sessions+conns+recs > 0 { // what else retention deleted, once per run
		a.Audit.Record(ctx, "data.retention", audit.Success, "retention", map[string]any{"enrollments": expired, "sessions": sessions,
			"recordings": recs, "connections": conns})
	}
	if a.Cfg.BundleLog != "" {
		// vector's file sink does not rotate; cap it so the volume cannot fill.
		if fi, err := os.Stat(a.Cfg.BundleLog); err == nil && fi.Size() > 100<<20 {
			if err := os.Truncate(a.Cfg.BundleLog, 0); err != nil {
				logx.L().WarnContext(ctx, "Could not cap bundle log", logx.Event("retention.bundle_log"), logx.Err(err))
			}
		}
	}
	logx.L().InfoContext(ctx, "Retention applied", logx.Event("retention.run"), slog.Int("app.enrollments", expired),
		slog.Int("app.sessions", sessions), slog.Int("app.connections", conns), slog.Int("app.recordings", recs), slog.Int("app.audit", dropped))
	if historyErr != nil {
		return fmt.Errorf("connection history: %w", historyErr)
	}
	if sessionsErr != nil {
		return fmt.Errorf("session history: %w", sessionsErr)
	}
	return nil
}

// pruneRecordings deletes recordings older than cutoff. The recordings volume
// is mounted read-only into remotehound in the bundle (guacd owns writes), in
// which case this reports a permission error and the guacd-side cron in
// deploy/ handles it.
func pruneRecordings(dir string, cutoff time.Time) (int, error) {
	n := 0
	var firstErr error
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err == nil && info.ModTime().Before(cutoff) {
			if rmErr := os.Remove(p); rmErr != nil {
				if firstErr == nil {
					firstErr = rmErr
				}
			} else {
				n++
			}
		}
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return n, err
	}
	return n, firstErr
}

// tailer follows a JSONL file of container logs (vector's file sink).
type tailer struct {
	path   string
	offset int64
	inode  uint64
}

func (t *tailer) poll(ctx context.Context) error {
	f, err := os.Open(t.path) // #nosec G304 -- operator-configured path
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() < t.offset { // rotated or truncated
		t.offset = 0
	}
	if t.offset == 0 && st.Size() > 1<<20 {
		t.offset = st.Size() - 1<<20 // first read: last 1 MB only
	}
	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReaderSize(f, 64<<10)
	for i := 0; i < 5000; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			break // partial line: re-read next poll
		}
		t.offset += int64(len(line))
		ingestBundleLine(strings.TrimSpace(line))
	}
	return nil
}

// ingestBundleLine maps a vector docker_logs event to the log ring.
func ingestBundleLine(line string) {
	if line == "" {
		return
	}
	var ev struct {
		Message       string            `json:"message"`
		ContainerName string            `json:"container_name"`
		Stream        string            `json:"stream"`
		Label         map[string]string `json:"label"`
	}
	if json.Unmarshal([]byte(line), &ev) != nil {
		logx.Ingest("bundle", "", "INFO", line, nil)
		return
	}
	sev := "INFO"
	msg := ev.Message
	up := strings.ToUpper(msg)
	switch {
	case strings.Contains(up, "ERROR") || strings.Contains(up, "SEVERE"):
		sev = "ERROR"
	case strings.Contains(up, "WARN"):
		sev = "WARN"
	case strings.Contains(up, "DEBUG"):
		sev = "DEBUG"
	}
	if ev.ContainerName == "remotehound" || strings.HasSuffix(ev.ContainerName, "-remotehound-1") {
		return // our own lines are already in the ring as source=server
	}
	logx.Ingest("bundle", "", sev, msg, map[string]any{"container.name": ev.ContainerName, "log.iostream": ev.Stream})
}
