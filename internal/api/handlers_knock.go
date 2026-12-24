package api

import (
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/firewall"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/stepup"
)

// Knock credentials (ADR-0006). A device-owned credential is visible to
// operators of the device's group (firewall.read); named credentials are
// admin-only. Creating and deleting needs firewall.write. The secret is
// returned exactly once, inside the ready-to-paste commands.

type knockView struct {
	ID          string     `json:"id"`
	DeviceID    string     `json:"device_id,omitempty"`
	DeviceName  string     `json:"device_name,omitempty"`
	Label       string     `json:"label"`
	Profiles    []string   `json:"profiles"`
	OpenSeconds int        `json:"open_seconds"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	LastAddr    string     `json:"last_addr,omitempty"`
	Openings    int        `json:"openings"` // addresses open right now
	// Auto: made at enrollment for the device's own watchdog (auto-knock).
	Auto bool `json:"auto"`
	// Commands (create answer only): the knock one-liners, secret included.
	Commands *knockCommands `json:"commands,omitempty"`
}

type knockCommands struct {
	Unix    string `json:"unix"`    // bash + openssl (macOS 10.9+, Linux); the key is inside, in a here-document
	Windows string `json:"windows"` // PowerShell 5+; carries no key: it asks for Key
	Key     string `json:"key"`     // the secret, which the Windows command asks for (not echoed)
}

type openingView struct {
	ID         string    `json:"id"`
	CredID     string    `json:"cred_id"`
	Label      string    `json:"label"`
	DeviceID   string    `json:"device_id,omitempty"`
	DeviceName string    `json:"device_name,omitempty"`
	Addr       string    `json:"addr"`
	Profiles   []string  `json:"profiles"`
	OpenedAt   time.Time `json:"opened_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func knockGroup(kc *model.KnockCredential, st *model.State) string {
	if kc.DeviceID == "" {
		return ""
	}
	if d, ok := st.Devices[kc.DeviceID]; ok {
		return d.GroupID
	}
	return ""
}

func canSeeKnock(a *authz.Actor, kc *model.KnockCredential, st *model.State) bool {
	if a.IsAdmin() {
		return true
	}
	g := knockGroup(kc, st)
	return g != "" && authz.SeesGroup(a, g)
}

func toKnockView(kc *model.KnockCredential, st *model.State, now time.Time) knockView {
	v := knockView{ID: kc.ID, DeviceID: kc.DeviceID, Label: kc.Label, Profiles: nonNil(kc.Profiles), OpenSeconds: kc.OpenSeconds,
		CreatedBy: kc.CreatedBy, CreatedAt: kc.CreatedAt, LastUsedAt: kc.LastUsedAt, LastAddr: kc.LastAddr, Auto: kc.Auto}
	if d, ok := st.Devices[kc.DeviceID]; ok {
		v.DeviceName = d.Name
	}
	for _, o := range st.KnockOpenings {
		if o.CredID == kc.ID && now.Before(o.ExpiresAt) {
			v.Openings++
		}
	}
	return v
}

func (s *Server) listKnocks(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.FirewallRead) {
		return
	}
	a := authz.ActorFrom(r.Context())
	devID := r.URL.Query().Get("device_id")
	now := time.Now().UTC()
	var out []knockView
	s.Store.View(func(st *model.State) {
		for _, kc := range st.KnockCreds {
			if (devID != "" && kc.DeviceID != devID) || !canSeeKnock(a, kc, st) {
				continue
			}
			out = append(out, toKnockView(kc, st, now))
		}
	})
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Label) < strings.ToLower(out[j].Label) })
	writeJSON(w, http.StatusOK, nonNil(out), &meta{Total: len(out)})
}

type knockInput struct {
	Label       *string   `json:"label"`
	Profiles    *[]string `json:"profiles"`
	DeviceID    *string   `json:"device_id"`
	OpenSeconds *int      `json:"open_seconds"`
}

// hostRe: what may be pasted into the commands as the server name (a host
// name or IPv4 literal; the settings validator already allows no more).
var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// knockSecretRe: a knock secret is 32 bytes, lower-case hex.
var knockSecretRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// knockCommandsFor renders the one-liners. Every value is allow-listed
// (hex secret, ID by regex, host by regex, integers) and single-quoted.
// PowerShell variable names are case-insensitive: no two may differ only in
// case ($h for the hash once overwrote $H, the host).
func knockCommandsFor(secret, id, host string, base, rng int) *knockCommands {
	if !hostRe.MatchString(host) || !firewall.ValidKnockID(id) || !knockSecretRe.MatchString(secret) || rng <= 0 {
		return nil
	}
	b, rg := strconv.Itoa(base), strconv.Itoa(rng)
	// The secret never appears in any process's arguments (`ps` shows argv to
	// every local user): bash reads it from a here-document on stdin, and the
	// HMAC is built from two plain SHA-256 runs (the 64-byte key is one block:
	// H((K^opad) || H((K^ipad) || msg))) instead of `openssl dgst -hmac <key>`.
	// Works with bash 3.2 (OS X 10.9) and any openssl. Same method as the
	// installed watchdog's knock.sh.
	unix := `bash -c 'read -r S;I=` + id + `;H=` + host + `;B=` + b + `;R=` + rg + `;` +
		`ip="";op="";for ((i=0;i<64;i++));do printf -v c %d "'"'"'${S:i:1}";printf -v ip "%s\\x%02x" "$ip" $((c^0x36));printf -v op "%s\\x%02x" "$op" $((c^0x5c));done;` +
		`w=$(( $(date +%s) / 30 ));` +
		`h=$({ printf "$op";{ printf "$ip";printf "rh-knock-v1|%s|%s" "$I" "$w"; }|openssl dgst -sha256 -binary; }|openssl dgst -sha256|sed "s/.*= *//");` +
		`for i in 0 1 2;do p=$(( B + 16#${h:i*4:4} % R ));printf "rh1 %s %s" "$I" "$i" > /dev/udp/$H/$p;sleep 0.3;done;echo "knocked $H"' <<'RH_KNOCK_KEY'` + "\n" +
		secret + "\nRH_KNOCK_KEY"
	// The Windows command carries no secret: PowerShell writes every command
	// typed or pasted into PSReadLine's history file, and Script Block Logging
	// (event 4104, often on and forwarded in companies) and transcripts record
	// its text. It asks for the key instead, without echoing it (piped in, as
	// a script or test would, it reads it from stdin), and checks its form.
	win := `$S=if([Console]::IsInputRedirected){[Console]::In.ReadLine()}else{[Net.NetworkCredential]::new('',(Read-Host 'Knock key' -AsSecureString)).Password};` +
		`if($S -notmatch '^[0-9a-f]{64}$'){'That is not this knock key.';return};` +
		`$I='` + id + `';$H='` + host + `';$B=` + b + `;$R=` + rg + `;` +
		`$w=[math]::Floor([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()/30);` +
		`$m=[System.Security.Cryptography.HMACSHA256]::new([Text.Encoding]::ASCII.GetBytes($S));` +
		`$g=$m.ComputeHash([Text.Encoding]::ASCII.GetBytes("rh-knock-v1|$I|$w"));$u=[Net.Sockets.UdpClient]::new();` +
		`0..2|%{$p=$B+((($g[2*$_] -shl 8) -bor $g[2*$_+1]) % $R);$d=[Text.Encoding]::ASCII.GetBytes("rh1 $I $_");[void]$u.Send($d,$d.Length,$H,$p);Start-Sleep -m 300};"knocked $H"`
	return &knockCommands{Unix: unix, Windows: win, Key: secret}
}

func (s *Server) createKnock(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.FirewallWrite) || s.firewallOff(w, r) {
		return
	}
	var in knockInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	known, ok := s.knownProfiles(w, r)
	if !ok {
		return
	}
	snap := s.Firewall.Snapshot()
	if snap.Status.KnockRange == 0 {
		s.fail(w, r, apierr.Conflict(apierr.CodeFirewallOff, "Knocking is off on the firewall helper (RH_FIREWALL_KNOCK_PORTS is empty)."))
		return
	}
	var fe []apierr.FieldError
	if in.Label == nil || strings.TrimSpace(*in.Label) == "" || utf8.RuneCountInString(*in.Label) > 80 {
		fe = append(fe, apierr.FieldError{Pointer: "/label", Code: "REQUIRED", Detail: "Give it a name (up to 80 characters)."})
	}
	if in.Profiles == nil || len(*in.Profiles) == 0 {
		fe = append(fe, apierr.FieldError{Pointer: "/profiles", Code: "REQUIRED", Detail: "Choose at least one protected port profile."})
	} else {
		for i, p := range *in.Profiles {
			if !known[p] {
				fe = append(fe, apierr.FieldError{Pointer: "/profiles/" + strconv.Itoa(i), Code: "UNKNOWN", Detail: "The host firewall has no profile named " + p + "."})
			}
		}
	}
	secs := firewall.DefaultOpenSeconds
	if in.OpenSeconds != nil {
		secs = *in.OpenSeconds
		if secs < firewall.MinOpenSeconds || secs > firewall.MaxOpenSeconds {
			fe = append(fe, apierr.FieldError{Pointer: "/open_seconds", Code: "RANGE", Detail: "Between 5 minutes and 24 hours."})
		}
	}
	if len(fe) > 0 {
		s.fail(w, r, apierr.Validation(fe))
		return
	}
	if !s.stepUp(w, r, stepup.ActKnockCreate) {
		return
	}
	now := time.Now().UTC()
	id := ids.New("kn")
	secret := ids.Hex(32)
	sealed, err := s.Firewall.Secrets.Seal(secret, firewall.KnockAAD(id))
	if err != nil {
		s.fail(w, r, apierr.Internal(err))
		return
	}
	a := authz.ActorFrom(r.Context())
	kc := &model.KnockCredential{Meta: model.Meta{ID: id, CreatedAt: now, UpdatedAt: now, Version: 1}, DeviceID: deref(in.DeviceID),
		Label: strings.TrimSpace(*in.Label), Sealed: sealed, Profiles: dedupe(*in.Profiles), OpenSeconds: secs, CreatedBy: a.Email}
	var out knockView
	var host string
	err = s.Store.Update(func(st *model.State) error {
		if len(st.KnockCreds) >= firewall.MaxKnockCreds {
			return apierr.Conflict(apierr.CodeValidation, "Too many knock credentials (2000). Remove some first.")
		}
		if kc.DeviceID != "" {
			if _, ok := st.Devices[kc.DeviceID]; !ok {
				return apierr.Validation([]apierr.FieldError{{Pointer: "/device_id", Code: "NOT_FOUND", Detail: "No device with that ID."}})
			}
		}
		host = st.Settings.SSHPublicHost
		st.KnockCreds[id] = kc
		out = toKnockView(kc, st, now)
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out.Commands = knockCommandsFor(secret, id, host, snap.Status.KnockBase, snap.Status.KnockRange)
	s.Audit.Record(r.Context(), "firewall.knock_create", audit.Success, "knock:"+id,
		map[string]any{"device_id": kc.DeviceID, "label": kc.Label, "profiles": kc.Profiles, "open_seconds": secs})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, out, nil)
}

func (s *Server) deleteKnock(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.FirewallWrite) {
		return
	}
	id := r.PathValue("id")
	if !s.existsOr404(w, r, func(st *model.State) bool { _, ok := st.KnockCreds[id]; return ok },
		apierr.NotFound(apierr.CodeFirewallEntry, "No knock credential with that ID.")) || !s.stepUp(w, r, stepup.ActKnockDelete) {
		return
	}
	closed := 0
	err := s.Store.Update(func(st *model.State) error {
		if _, ok := st.KnockCreds[id]; !ok {
			return apierr.NotFound(apierr.CodeFirewallEntry, "No knock credential with that ID.")
		}
		delete(st.KnockCreds, id)
		for k, o := range st.KnockOpenings {
			if o.CredID == id {
				delete(st.KnockOpenings, k)
				closed++
			}
		}
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "firewall.knock_delete", audit.Success, "knock:"+id, map[string]any{"openings_closed": closed})
	s.kickFirewall(r)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listOpenings(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.FirewallRead) {
		return
	}
	a := authz.ActorFrom(r.Context())
	now := time.Now().UTC()
	var out []openingView
	s.Store.View(func(st *model.State) {
		for _, o := range st.KnockOpenings {
			kc, ok := st.KnockCreds[o.CredID]
			if !ok || !now.Before(o.ExpiresAt) || !canSeeKnock(a, kc, st) {
				continue
			}
			v := openingView{ID: o.ID, CredID: o.CredID, Label: kc.Label, DeviceID: kc.DeviceID, Addr: o.Addr,
				Profiles: nonNil(o.Profiles), OpenedAt: o.OpenedAt, ExpiresAt: o.ExpiresAt}
			if d, ok := st.Devices[kc.DeviceID]; ok {
				v.DeviceName = d.Name
			}
			out = append(out, v)
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].OpenedAt.After(out[j].OpenedAt) })
	writeJSON(w, http.StatusOK, nonNil(out), &meta{Total: len(out)})
}

func (s *Server) closeOpening(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.FirewallWrite) {
		return
	}
	id := r.PathValue("id")
	if !s.existsOr404(w, r, func(st *model.State) bool { _, ok := st.KnockOpenings[id]; return ok },
		apierr.NotFound(apierr.CodeFirewallEntry, "No open knock with that ID.")) || !s.stepUp(w, r, stepup.ActOpeningClose) {
		return
	}
	var addr string
	err := s.Store.Update(func(st *model.State) error {
		o, ok := st.KnockOpenings[id]
		if !ok {
			return apierr.NotFound(apierr.CodeFirewallEntry, "No open knock with that ID.")
		}
		addr = o.Addr
		delete(st.KnockOpenings, id)
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "firewall.knock_close", audit.Success, "knock_opening:"+id, map[string]any{"addr": addr})
	s.kickFirewall(r)
	w.WriteHeader(http.StatusNoContent)
}
