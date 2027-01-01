// Package clientupdate decides which signed client version a device at task
// level catalog is offered (ADR-0013). The server only passes signed files on:
// the device checks the signature itself, with keys no setting here can change.
// So this package can hold an update back, and it does not protect a device.
package clientupdate

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/client"
	"github.com/jchirayath/remotehound/internal/clientsign"
	"github.com/jchirayath/remotehound/internal/model"
)

const (
	// BlobNS is where uploaded files are kept (store.Blobs), by SignedClient.ID.
	BlobNS = "signed-clients"
	// MinClient is the first client that checks signed updates, MinWindowsClient
	// the first Windows client (ADR-0024).
	MinClient        = 7
	MinWindowsClient = 10
	// MaxKeys is how many keys a device holds, MaxVersions how many uploads are kept.
	MaxKeys     = 4
	MaxVersions = 20
	// ProjectID is the ID of the version built into the server.
	ProjectID = "project"
)

// KeyID names a key as devices report it: the first 12 hex digits of the
// SHA-256 of its SubjectPublicKeyInfo.
func KeyID(k *rsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])[:12]
}

// AuditHash is a manifest's SHA-256 as the audit log can show it: the redactor
// hides long hex, and leaves hashes written the way ssh-keygen writes them.
func AuditHash(v *model.SignedClient) string {
	b, err := hex.DecodeString(v.ManifestSHA256)
	if err != nil {
		return ""
	}
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(b)
}

// project is what is built into the server: the project's keys and its newest
// signed version (nil: none).
type project struct {
	keys    []*rsa.PublicKey
	version *model.SignedClient
	file    *clientsign.File
}

// builtIn is replaced in tests.
var builtIn = sync.OnceValues(func() (project, error) {
	sub, err := fs.Sub(client.Signed, "signed")
	if err != nil {
		return project{}, err
	}
	return readProject(sub)
})

func readProject(dir fs.FS) (project, error) {
	var p project
	names, err := fs.Glob(dir, "*.pub")
	if err != nil {
		return p, err
	}
	for _, n := range names {
		b, err := fs.ReadFile(dir, n)
		if err != nil {
			return project{}, err
		}
		k, err := clientsign.ParsePublicKey(b)
		if err != nil {
			return project{}, fmt.Errorf("%s: %w", n, err)
		}
		p.keys = append(p.keys, k)
	}
	if len(p.keys) > MaxKeys {
		return project{}, errors.New("too many project keys")
	}
	b, err := fs.ReadFile(dir, "client.json")
	if errors.Is(err, fs.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return project{}, err
	}
	v, f, err := Check(b, p.keys)
	if err != nil {
		return project{}, fmt.Errorf("client.json: %w", err)
	}
	v.ID = ProjectID
	p.version, p.file = &v, f
	return p, nil
}

// Check reads a signed file and checks it against keys: the macOS and Linux
// client and, if the file has it, the Windows client, which must name the same
// keys. The result describes it; the caller sets the ID and who uploaded it.
func Check(b []byte, keys []*rsa.PublicKey) (model.SignedClient, *clientsign.File, error) {
	f, err := clientsign.Parse(b)
	if err != nil {
		return model.SignedClient{}, nil, err
	}
	m, _, err := f.Verify(keys)
	if err != nil {
		return model.SignedClient{}, nil, err
	}
	h := sha256.Sum256([]byte(f.Manifest))
	v := model.SignedClient{Version: m.Version, Kind: m.Kind, Size: m.Size, ManifestSHA256: hex.EncodeToString(h[:])}
	for _, k := range keys { // which of them signed it
		if _, _, err := f.Verify([]*rsa.PublicKey{k}); err == nil {
			v.KeyID = KeyID(k)
			break
		}
	}
	for _, k := range m.Keys {
		v.TrustIDs = append(v.TrustIDs, KeyID(k))
	}
	if f.Windows == nil {
		return v, f, nil
	}
	wm, _, err := f.VerifyWindows(keys)
	if err != nil {
		return model.SignedClient{}, nil, err
	}
	if !slices.EqualFunc(wm.Keys, m.Keys, func(a, b *rsa.PublicKey) bool { return a.Equal(b) }) {
		return model.SignedClient{}, nil, errors.New("the Windows client names other keys than the macOS and Linux client")
	}
	wh := sha256.Sum256([]byte(f.Windows.Manifest))
	v.Windows = &model.SignedClientWindows{Version: wm.Version, Kind: wm.Kind, Size: wm.Size, ManifestSHA256: hex.EncodeToString(wh[:])}
	for _, k := range keys {
		if _, _, err := f.VerifyWindows([]*rsa.PublicKey{k}); err == nil {
			v.Windows.KeyID = KeyID(k)
			break
		}
	}
	return v, f, nil
}

// ParseKey reads one of the admin's public keys, as in a .pub file. What is
// stored comes from the parsed key and not from the text: the parser skips lines
// it cannot read, so the two could differ.
func ParseKey(line string) (model.ClientUpdateKey, error) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "ssh-rsa ") || strings.ContainsAny(line, "\r\n") {
		return model.ClientUpdateKey{}, errors.New("not one line from a .pub file that starts with ssh-rsa")
	}
	k, err := clientsign.ParsePublicKey([]byte(line))
	if err != nil {
		return model.ClientUpdateKey{}, err
	}
	pk, err := ssh.NewPublicKey(k)
	if err != nil {
		return model.ClientUpdateKey{}, err
	}
	return model.ClientUpdateKey{ID: KeyID(k), PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))), Fingerprint: clientsign.Fingerprint(k)}, nil
}

// OwnKeys are the admin's own keys.
func OwnKeys(s *model.Settings) (out []*rsa.PublicKey) {
	for _, o := range s.ClientUpdateKeys {
		if k, err := clientsign.ParsePublicKey([]byte(o.PublicKey)); err == nil {
			out = append(out, k)
		}
	}
	return out
}

// ProjectKeys describes the keys built into this server. The error is why the
// files built in cannot be used (nil: they can, or there are none).
func ProjectKeys() ([]model.ClientUpdateKey, error) {
	p, err := builtIn()
	out := []model.ClientUpdateKey{}
	for _, k := range p.keys {
		out = append(out, model.ClientUpdateKey{ID: KeyID(k), Fingerprint: clientsign.Fingerprint(k)})
	}
	return out, err
}

func configured(s *model.Settings) []*rsa.PublicKey {
	if s.ClientSigner() == model.ClientSignerOwn {
		return OwnKeys(s)
	}
	p, _ := builtIn()
	return p.keys
}

// KeyIDs are the IDs of the keys new devices get.
func KeyIDs(s *model.Settings) []string {
	out := []string{}
	for _, k := range configured(s) {
		out = append(out, KeyID(k))
	}
	return out
}

// EnrollKeys fills __RH_UPDATE_KEYS__ in the script of a new device: the keys,
// separated by spaces. Devices get them even while updates are not offered,
// because a setting cannot give them any later.
func EnrollKeys(s *model.Settings) string {
	var out []string
	for _, k := range configured(s) {
		der, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			return ""
		}
		out = append(out, base64.StdEncoding.EncodeToString(der))
	}
	return strings.Join(out, " ")
}

// Versions are the configured signer's versions, newest first.
func Versions(s *model.Settings) []model.SignedClient {
	if s.ClientSigner() == model.ClientSignerOwn {
		out := slices.Clone(s.SignedClients)
		slices.SortFunc(out, func(a, b model.SignedClient) int { return b.Version - a.Version })
		return out
	}
	if p, _ := builtIn(); p.version != nil {
		return []model.SignedClient{*p.version}
	}
	return nil
}

// KindOffered reports whether the settings allow versions of this kind.
func KindOffered(s *model.Settings, kind string) bool {
	switch s.ClientKinds() {
	case model.ClientKindsAll:
		return true
	case model.ClientKindsUrgent:
		return kind == "release" || kind == "urgent"
	default:
		return kind == "release"
	}
}

// State is where a device stands with signed updates.
type State string

// The states. Only Ready has a version to send.
const (
	Ready      State = "ready"
	Current    State = "current"     // nothing newer for it
	NotOffered State = "not_offered" // the setting is off, or the task does not send it one
	OldClient  State = "old_client"  // before v7, or tasks off: needs a visit or level custom
	Off        State = "off"         // root turned them off on the device
	NoKey      State = "no_key"      // enrolled without a key
	OtherKey   State = "other_key"   // trusts none of the configured keys
)

// Offer is the newest signed version d would accept, or why there is none. It
// looks only at the device's OS, keys and version: tasks.Eligible checks
// everything else. A Windows device is offered the Windows part of a file (OS
// "windows", its own version), compared with its own Windows client version;
// a macOS or Linux device the first part, as before ADR-0024.
func Offer(s *model.Settings, d *model.Device) (*model.SignedClient, State, string) {
	win := d.OS == "windows"
	need, off := MinClient, "signed updates are turned off on the device (as root: remotehound-tasks updates on)"
	if win {
		need, off = MinWindowsClient, "signed updates are turned off on the device (as Administrator: remotehound-tasks.ps1 updates on)"
	}
	have, err := strconv.Atoi(d.ClientVersion)
	switch {
	case !s.ClientUpdatesOffer:
		return nil, NotOffered, "signed client updates are not offered (Settings, Client updates)"
	case err != nil || have < need:
		if win {
			return nil, OldClient, fmt.Sprintf("signed updates need Windows client v%d or newer on the device (run the enroll command on it again)", need)
		}
		return nil, OldClient, fmt.Sprintf("signed updates need client v%d or newer on the device", need)
	case d.UpdateKeys == "":
		return nil, OldClient, "the device has not reported which keys it trusts (it does when it connects with device tasks on)"
	case d.UpdateKeys == "off":
		return nil, Off, off
	case d.UpdateKeys == "none":
		return nil, NoKey, "the device has no key to check a signed update with (enroll it again)"
	}
	// The highest version it would take. Versions are sorted by the Mac/Linux
	// number, which says nothing about the Windows one (ADR-0024: the two are
	// released on their own), so every file is looked at.
	trusts, ids := strings.Split(d.UpdateKeys, ","), KeyIDs(s)
	var best *model.SignedClient
	for _, v := range Versions(s) {
		o := &v
		if win {
			if o = v.ForWindows(); o == nil {
				continue
			}
		}
		if KindOffered(s, o.Kind) && o.Version > have && slices.Contains(trusts, o.KeyID) && slices.Contains(ids, o.KeyID) && (best == nil || o.Version > best.Version) {
			best = o
		}
	}
	if best != nil {
		return best, Ready, ""
	}
	if !slices.ContainsFunc(trusts, func(id string) bool { return slices.Contains(ids, id) }) {
		return nil, OtherKey, "the device trusts none of the signing keys in Settings, Client updates"
	}
	if win {
		return nil, Current, fmt.Sprintf("there is no signed Windows version newer than the device's client v%d", have)
	}
	return nil, Current, fmt.Sprintf("there is no signed version newer than the device's client v%d", have)
}

// Blobs is the part of store.Blobs that Load needs.
type Blobs interface {
	Get(ns, id string) ([]byte, error)
}

// manifestOf is the hash of the part of c that v names: the Windows one for a
// Windows version (Offer), else the first.
func manifestOf(c *model.SignedClient, v *model.SignedClient) string {
	if v.OS == "windows" {
		if c.Windows == nil {
			return ""
		}
		return c.Windows.ManifestSHA256
	}
	return c.ManifestSHA256
}

// Load reads v's file and checks it again with the configured keys, so a file
// damaged on disk is not sent. v is a version from Versions or from Offer: for
// a Windows version the file's Windows part must be the one v names.
func Load(s *model.Settings, b Blobs, v *model.SignedClient) (*clientsign.File, error) {
	if v.ID == ProjectID {
		p, err := builtIn()
		if err != nil {
			return nil, err
		}
		if p.version == nil || manifestOf(p.version, v) != v.ManifestSHA256 || v.ManifestSHA256 == "" {
			return nil, errors.New("this server has no such signed client")
		}
		return p.file, nil
	}
	raw, err := b.Get(BlobNS, v.ID)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errors.New("the uploaded file is missing")
	}
	got, f, err := Check(raw, OwnKeys(s))
	if err != nil {
		return nil, err
	}
	if manifestOf(&got, v) != v.ManifestSHA256 || v.ManifestSHA256 == "" {
		return nil, errors.New("the stored file is not the one that was uploaded")
	}
	return f, nil
}
