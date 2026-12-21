package firewall

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/model"
)

// Auto-knock (ADR-0006 §Knocking): when the helper has knocking on, every
// enrollment that installs a watchdog (script redeem, install over SSH) gets a
// device-owned knock credential for the profiles that hold the tunnel port.
// The watchdog stores it next to its key and knocks before reconnecting after
// a refused or timed-out connect, so a device whose address changed lets
// itself back in. A re-enrollment of the same device replaces it.

// DeviceKnock is what the device receives. Every field is allow-listed by
// PlanAutoKnock before it can reach a response or a script.
type DeviceKnock struct {
	ID     string `json:"id"`
	Secret string `json:"secret"` // 64 hex characters
	Base   int    `json:"base"`
	Range  int    `json:"range"`
	Host   string `json:"host"`
}

// AutoKnock is a credential decided outside the store transaction (it may ask
// the helper for its status, and seals the secret), applied inside it.
type AutoKnock struct {
	Knock    DeviceKnock
	Sealed   string
	Profiles []string
	SSHPort  int // the tunnel port the profiles were chosen for
}

// For reports whether the plan still matches the tunnel host:port the
// watchdog dials (settings may change between planning and storing). False for nil.
func (p *AutoKnock) For(host string, sshPort int) bool {
	return p != nil && p.Knock.Host == host && p.SSHPort == sshPort
}

var secretHexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Knock range limits (RH_FIREWALL_KNOCK_PORTS allows no more).
const (
	minKnockRange = 64
	maxKnockRange = 4096
)

// Valid reports whether every value may go into a redeem answer or a script
// (they land inside single-quoted sh / PowerShell literals and a KEY=VALUE file).
func (k DeviceKnock) Valid() bool {
	return ValidKnockID(k.ID) && secretHexRe.MatchString(k.Secret) && validate.HostnameOK(k.Host) &&
		k.Range >= minKnockRange && k.Range <= maxKnockRange && k.Base >= 1 && k.Base+k.Range-1 <= 65535
}

// TunnelProfiles returns the helper profiles whose port list is EXACTLY
// tcp/<sshPort> — an automatically created credential must never open
// anything but the tunnel port. A profile that also covers other ports (say
// tcp/2222,tcp/22) is never granted automatically; with no exact profile,
// auto-knock is off (empty) and the device page says why.
func TunnelProfiles(st Status, sshPort int) []string {
	want := "tcp/" + strconv.Itoa(sshPort)
	var out []string
	var tunnelSingle bool
	for _, p := range st.Profiles {
		if len(p.Ports) == 1 && p.Ports[0] == want {
			out = append(out, p.Name)
		}
		// Fallback: a profile literally named "tunnel" with one TCP port (the
		// host may publish the tunnel port under another number). Still a
		// single port, never a mixed profile.
		if p.Name == "tunnel" && len(p.Ports) == 1 && strings.HasPrefix(p.Ports[0], "tcp/") {
			tunnelSingle = true
		}
	}
	if len(out) == 0 && tunnelSingle {
		out = []string{"tunnel"}
	}
	slices.Sort(out)
	return out
}

// statusWait bounds how long an enrollment waits for a helper status it has
// not cached yet (normally the 60 s sync job has one).
const statusWait = 3 * time.Second

// statusRetry: after such a status request, enrollments do not ask again for this long.
const statusRetry = 30 * time.Second

// PlanAutoKnock returns a new device credential for an enrollment whose watchdog
// dials host:sshPort, or ok=false when auto-knock does not apply: no helper,
// knocking off, no profile holds the tunnel port, a value fails its
// allow-list, or the secret cannot be sealed. Enrollment goes on either way.
func (s *Service) PlanAutoKnock(ctx context.Context, host string, sshPort int) (*AutoKnock, bool) {
	if !s.Configured() || s.Secrets == nil {
		return nil, false
	}
	snap := s.Snapshot()
	if snap.StatusAt.IsZero() || snap.StatusErr != nil {
		// No usable status cached: ask the helper, but at most once per
		// statusRetry (enrollments must not hammer a helper that is down).
		s.mu.Lock()
		recent := !s.planStatusAt.IsZero() && s.now().Sub(s.planStatusAt) < statusRetry
		if !recent {
			s.planStatusAt = s.now()
		}
		s.mu.Unlock()
		if recent {
			return nil, false
		}
		cctx, cancel := context.WithTimeout(ctx, statusWait)
		_, ok := s.Profiles(cctx)
		cancel()
		if !ok {
			return nil, false
		}
		snap = s.Snapshot()
	}
	if snap.Status.KnockRange == 0 {
		return nil, false
	}
	profiles := TunnelProfiles(snap.Status, sshPort)
	if len(profiles) == 0 {
		return nil, false
	}
	k := DeviceKnock{ID: ids.New("kn"), Secret: ids.Hex(32), Base: snap.Status.KnockBase, Range: snap.Status.KnockRange, Host: host}
	if !k.Valid() {
		return nil, false
	}
	sealed, err := s.Secrets.Seal(k.Secret, KnockAAD(k.ID))
	if err != nil {
		return nil, false
	}
	return &AutoKnock{Knock: k, Sealed: sealed, Profiles: profiles, SSHPort: sshPort}, true
}

// autoLabel names a device's auto credential (at most 80 characters, as the API allows).
func autoLabel(deviceName string) string {
	const suffix = " (watchdog)"
	max := 80 - utf8.RuneCountInString(suffix)
	if r := []rune(deviceName); len(r) > max {
		deviceName = string(r[:max])
	}
	if deviceName == "" {
		deviceName = "Device"
	}
	return deviceName + suffix
}

// Apply stores the credential for deviceID inside the caller's store
// transaction. The device's previous auto credentials are removed and their
// openings move to the new one (the device's current address stays open until
// it expires). ok=false: the credential table is full; nothing changed.
func (p *AutoKnock) Apply(st *model.State, deviceID, deviceName string, now time.Time) (replaced []string, ok bool) {
	for id, kc := range st.KnockCreds {
		if kc.Auto && kc.DeviceID == deviceID {
			replaced = append(replaced, id)
		}
	}
	if len(st.KnockCreds)-len(replaced) >= MaxKnockCreds {
		return nil, false
	}
	for _, id := range replaced {
		delete(st.KnockCreds, id)
		for _, o := range st.KnockOpenings {
			if o.CredID == id {
				o.CredID = p.Knock.ID
			}
		}
	}
	slices.Sort(replaced)
	st.KnockCreds[p.Knock.ID] = &model.KnockCredential{Meta: model.Meta{ID: p.Knock.ID, CreatedAt: now, UpdatedAt: now, Version: 1},
		DeviceID: deviceID, Label: autoLabel(deviceName), Sealed: p.Sealed, Profiles: append([]string(nil), p.Profiles...),
		OpenSeconds: DefaultOpenSeconds, CreatedBy: "enrolment", Auto: true}
	return replaced, true
}

// KeepAutoKnock turns the plan into the credential deviceID already has, so a
// reinstall (ADR-0019) hands out the same one: a run that stops half way must
// not leave the device with a dead secret. False (p unchanged): it has none for
// these profiles, or its secret cannot be opened.
func (s *Service) KeepAutoKnock(p *AutoKnock, deviceID string) bool {
	var cur *model.KnockCredential
	s.Store.View(func(st *model.State) {
		for _, kc := range st.KnockCreds {
			if kc.Auto && kc.DeviceID == deviceID {
				c := *kc
				cur = &c
			}
		}
	})
	if cur == nil || !slices.Equal(cur.Profiles, p.Profiles) {
		return false
	}
	secret, err := s.Secrets.Open(cur.Sealed, KnockAAD(cur.ID))
	if err != nil {
		return false
	}
	k := p.Knock
	k.ID, k.Secret = cur.ID, secret
	if !k.Valid() {
		return false
	}
	p.Knock, p.Sealed = k, cur.Sealed
	return true
}

// Record audits the creation (firewall.knock_create, auto). Never the secret.
func (p *AutoKnock) Record(ctx context.Context, a *audit.Log, deviceID string, replaced []string) {
	if a == nil {
		return
	}
	d := map[string]any{"device_id": deviceID, "profiles": p.Profiles, "open_seconds": DefaultOpenSeconds, "auto": true}
	if len(replaced) > 0 {
		d["replaced"] = replaced
	}
	a.Record(ctx, "firewall.knock_create", audit.Success, "knock:"+p.Knock.ID, d)
}
