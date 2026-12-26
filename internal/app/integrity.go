package app

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/internal/auth"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/config"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/integrity"
	"github.com/jchirayath/remotehound/internal/model"
)

// Integrity signals at start and in the background (ADR-0018).

// StateIntegrityJob compares state.json with what RemoteHound last wrote.
const StateIntegrityJob = "state-integrity"

// startIntegrity runs once at start, after the audit log is open: it reports
// a state file changed while RemoteHound was stopped (verified is what
// VerifyMAC found before anything was written), starts the sign-in ledger,
// and compares this start with the previous one.
//
// The checksum and the start record live beside and inside state.json, so
// whoever can edit the file can also delete them. Neither may vanish
// quietly: a missing checksum after a start that wrote one, a start from a
// backup, and a "first" start on a state that already has users are all
// signaled.
func startIntegrity(st *store.FileStore, aud *audit.Log, verified store.MACResult, mac integrity.MAC, version string, extra map[string][]byte) error {
	ctx := context.Background()
	var (
		prev  *model.StartRecord
		users int
	)
	st.View(func(s *model.State) {
		users = len(s.Users)
		if s.LastStart != nil {
			p := *s.LastStart
			prev = &p
		}
	})
	now := time.Now().UTC()
	future, err := auth.StartLedger(st, now)
	if err != nil {
		return err
	}
	cur := integrity.Fingerprint(append(config.Names(), goRuntimeEnv...), config.Lookup, mac, extra)
	var d integrity.Diff
	if prev != nil {
		d = integrity.Compare(prev.Config, cur)
	}
	// The checksum is keyed with the session key, so after RH_SECRET_KEY is
	// rotated it cannot match. The mismatch is still reported: the fingerprint
	// that would say "the key changed" lives in the same file an intruder
	// could edit, so it only adds a hint (key_changed) to the e-mail.
	when := ""
	switch {
	case verified == store.MACMismatch:
		when = "stopped"
	case verified == store.MACMissing && prev != nil:
		when = "checksum_missing"
	case verified == store.MACRecovered:
		when = "recovered"
	case future:
		when = "future_times"
	}
	if when != "" {
		attrs := map[string]any{"when": when}
		if when == "stopped" && d.AllChanged {
			attrs["key_changed"] = true
		}
		integrity.Signal(ctx, aud, integrity.StateChanged, "", attrs)
	}
	// The history's records are keyed and chained, and state.json holds its
	// newest MAC: checked by Open before anything was appended.
	if moved, err := st.VerifyHistory(); err != nil {
		attrs := map[string]any{"when": "history_stopped", "file": store.HistoryFile, "error": err.Error()}
		if moved != "" {
			attrs["moved_to"] = moved // nothing checked out: kept aside, a new chain started
		}
		integrity.Signal(ctx, aud, integrity.StateChanged, "", attrs)
	}
	if when != "" {
		// Sign-ins since the state was last written may be missing from the
		// ledger: refuse them quietly instead of reporting them as forged.
		if err := auth.MarkRestored(st, now); err != nil {
			return err
		}
	}
	switch {
	case prev != nil:
		if prev.Version != version || !d.Empty() {
			integrity.Signal(ctx, aud, integrity.RestartChanged, "", map[string]any{
				"version_from": prev.Version, "version_to": version, "changed": d.Changed, "added": d.Added,
				"removed": d.Removed, "all_changed": d.AllChanged, "previous_start": prev.At.Format(time.RFC3339)})
		}
	case users > 0:
		// No record of an earlier start, yet people already use this server:
		// the first start of a version with these checks, or the record was
		// removed. Said once, so nobody can make it disappear silently.
		integrity.Signal(ctx, aud, integrity.RestartChanged, "", map[string]any{"version_to": version, "first_start": true})
	}
	return st.Update(func(s *model.State) error {
		s.LastStart = &model.StartRecord{At: now, Version: version, Config: cur}
		return nil
	})
}

// goRuntimeEnv: variables Go's own libraries read, outside config.Keys. A
// proxy setting would route the OIDC, SMTP and webhook traffic through
// someone else, and the certificate ones would let it be read: a change is a
// restart_changed like any setting.
var goRuntimeEnv = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy",
	"ALL_PROXY", "all_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "GODEBUG"}

// stateMAC is the keyed checksum of state.json: the session key under its
// own purpose (auth.Sessions.MAC), so it cannot be recomputed without it.
func stateMAC(sessions *auth.Sessions) integrity.MAC {
	return func(b []byte) []byte { return sessions.MAC("state", b) }
}

// historyMAC keys each history.jsonl record the same way, under its own
// purpose: a record cannot be edited, moved or removed without the key.
func historyMAC(sessions *auth.Sessions) func([]byte) []byte {
	return func(b []byte) []byte { return sessions.MAC("history", b) }
}

// configMAC keys the start fingerprint the same way, under another purpose.
func configMAC(sessions *auth.Sessions) integrity.MAC {
	return func(b []byte) []byte { return sessions.MAC("config", b) }
}

// checkStateFile is the state-integrity job.
func checkStateFile(ctx context.Context, st *store.FileStore, aud *audit.Log) error {
	changed, kept, err := st.DiskChanged()
	if changed {
		integrity.Signal(ctx, aud, integrity.StateChanged, "", map[string]any{"when": "running", "kept_as": kept})
	}
	// history.jsonl: once per distinct problem (HistoryChanged remembers).
	if herr := st.HistoryChanged(); herr != nil {
		integrity.Signal(ctx, aud, integrity.StateChanged, "", map[string]any{"when": "history_running", "file": store.HistoryFile, "error": herr.Error()})
	}
	return err
}

// auditBroken raises integrity.audit_broken once per distinct problem (the
// check runs every 6 hours; the same broken record is reported once).
type auditBroken struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (b *auditBroken) report(ctx context.Context, aud *audit.Log, err error) {
	b.mu.Lock()
	if b.seen == nil {
		b.seen = map[string]bool{}
	}
	msg := err.Error()
	first := !b.seen[msg]
	b.seen[msg] = true
	b.mu.Unlock()
	if first {
		integrity.Signal(ctx, aud, integrity.AuditBroken, "", map[string]any{"error": msg})
	}
}

// guacdAddrs resolves guacd's host (RH_GUACD_ADDR) to the addresses a tunnel
// listener should see it connect from, at most once a minute. Empty when it
// cannot be resolved: the check then relies on the time window alone.
func guacdAddrs(addr string) func() []string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	var (
		mu    sync.Mutex
		cache []string
		at    time.Time
	)
	return func() []string {
		if ip, err := netip.ParseAddr(host); err == nil {
			return []string{ip.Unmap().String()}
		}
		mu.Lock()
		defer mu.Unlock()
		if time.Since(at) < time.Minute {
			return cache
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		ips, err := net.DefaultResolver.LookupHost(ctx, host)
		at = time.Now()
		if err != nil {
			logx.L().Warn("Could not resolve guacd's address", logx.Event("integrity.guacd_resolve"), slog.String("server.address", host), logx.Err(err))
			cache = nil
			return nil
		}
		cache = make([]string, 0, len(ips))
		for _, s := range ips {
			if ip, err := netip.ParseAddr(s); err == nil {
				cache = append(cache, ip.Unmap().String())
			}
		}
		return cache
	}
}
