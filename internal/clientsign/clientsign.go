// Package clientsign signs a version of the Linux/macOS client and checks such
// a signature (ADR-0013). The private key is never on a server: `remotehound
// client-sign` runs on the signer's own computer. One RSA key makes two
// signatures over the same manifest, because devices have either openssl or an
// ssh-keygen that can check one.
package clientsign

import (
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	// Namespace is the SSH signature's namespace: a signature made for anything else is not accepted.
	Namespace = "remotehound-client"

	manifestHead = "remotehound-client-update v1"
	fileFormat   = "remotehound-client-signed v1"
	maxScript    = 1 << 20 // devices stop unpacking here
	maxKeys      = 4
	maxFile      = 2 << 20
	// Runners take 196608 bytes (protocol §12.4) with the script in base64; the rest is for what goes around it.
	maxPacked = 196608 - 16384
)

// Kinds a signer can give a version; the server's settings choose which are offered.
var Kinds = []string{"release", "urgent", "build"}

// Manifest is what is signed.
type Manifest struct {
	Version int
	Kind    string
	Size    int
	SHA256  string
	Keys    []*rsa.PublicKey // the keys a device trusts after this update
}

// File is a signed client version as it is stored and uploaded.
type File struct {
	Format       string `json:"format"`
	Manifest     string `json:"manifest"`
	SignatureRSA []byte `json:"signature_rsa"` // RSA PKCS #1 v1.5 with SHA-256: openssl dgst -sha256 -verify
	SignatureSSH string `json:"signature_ssh"` // ssh-keygen -Y verify
	Script       []byte `json:"script_gz"`     // bootstrap.sh as in the repo, gzip
}

var (
	versionRe  = regexp.MustCompile(`(?m)^RH_CLIENT_VERSION=(.*)$`)
	numberRe   = regexp.MustCompile(`^([1-9][0-9]{0,5})[ \t]*(?:#.*)?$`)
	manifestRe = regexp.MustCompile(`^` + manifestHead + `\nversion=([1-9][0-9]{0,5})\nkind=([a-z]+)\nsize=([1-9][0-9]{0,6})\nsha256=([0-9a-f]{64})\n((?:key=[A-Za-z0-9+/]+={0,2}\n){1,4})$`)
)

// CheckKey accepts RSA keys of 3072 to 4096 bits with the usual exponent.
func CheckKey(k *rsa.PublicKey) error {
	if n := k.N.BitLen(); n < 3072 || n > 4096 {
		return fmt.Errorf("the key has %d bits; it must be RSA with 3072 to 4096", n)
	}
	if k.E != 65537 {
		return errors.New("the key's exponent must be 65537")
	}
	return nil
}

// ParsePublicKey reads an OpenSSH public key line ("ssh-rsa AAAA… comment").
func ParsePublicKey(line []byte) (*rsa.PublicKey, error) {
	pk, _, _, rest, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		return nil, errors.New("not an OpenSSH public key")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("more than one key in the file")
	}
	c, ok := pk.(ssh.CryptoPublicKey)
	if !ok {
		return nil, errors.New("the key must be RSA")
	}
	k, ok := c.CryptoPublicKey().(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("the key must be RSA")
	}
	return k, CheckKey(k)
}

// Fingerprint is the key's fingerprint as ssh-keygen -l shows it.
func Fingerprint(k *rsa.PublicKey) string {
	pk, err := ssh.NewPublicKey(k)
	if err != nil {
		return "unusable key"
	}
	return ssh.FingerprintSHA256(pk)
}

// text is the exact form that is signed. A key is its SubjectPublicKeyInfo in
// base64: a device folds it into the PEM file openssl reads, and ssh-keygen -i
// -m PKCS8 turns that into an OpenSSH key.
func (m Manifest) text() (string, error) {
	if len(m.Keys) == 0 || len(m.Keys) > maxKeys {
		return "", fmt.Errorf("a manifest names 1 to %d keys", maxKeys)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nversion=%d\nkind=%s\nsize=%d\nsha256=%s\n", manifestHead, m.Version, m.Kind, m.Size, m.SHA256)
	for i, k := range m.Keys {
		if err := CheckKey(k); err != nil {
			return "", err
		}
		if slices.ContainsFunc(m.Keys[:i], func(o *rsa.PublicKey) bool { return o.Equal(k) }) {
			return "", errors.New("the same key is named twice")
		}
		der, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "key=%s\n", base64.StdEncoding.EncodeToString(der))
	}
	return b.String(), nil
}

func parseManifest(s string) (Manifest, error) {
	bad := errors.New("the manifest is malformed")
	g := manifestRe.FindStringSubmatch(s)
	if g == nil || !slices.Contains(Kinds, g[2]) {
		return Manifest{}, bad
	}
	m := Manifest{Kind: g[2], SHA256: g[4]}
	m.Version, _ = strconv.Atoi(g[1]) // digits only, by the pattern
	m.Size, _ = strconv.Atoi(g[3])
	for l := range strings.Lines(g[5]) {
		der, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(l, "key="), "\n"))
		if err != nil {
			return Manifest{}, bad
		}
		p, err := x509.ParsePKIXPublicKey(der)
		k, ok := p.(*rsa.PublicKey)
		if err != nil || !ok {
			return Manifest{}, bad
		}
		m.Keys = append(m.Keys, k)
	}
	if t, err := m.text(); err != nil || t != s { // one way to write each manifest
		return Manifest{}, bad
	}
	return m, nil
}

// ScriptVersion is the client version a bootstrap.sh installs, 0 if it does not set exactly one.
func ScriptVersion(script string) int {
	all := versionRe.FindAllStringSubmatch(script, 2)
	if len(all) != 1 {
		return 0
	}
	g := numberRe.FindStringSubmatch(all[0][1])
	if g == nil {
		return 0
	}
	n, _ := strconv.Atoi(g[1])
	return n
}

// Sign signs script with key (a file, a token or a service: anything that makes
// an RSA signature over a SHA-256 hash). keys are the ones devices trust after
// this update; the signing key is not added by itself, so a key can be retired.
func Sign(script, kind string, keys []*rsa.PublicKey, key crypto.Signer) (*File, error) {
	pub, ok := key.Public().(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("the signing key must be RSA")
	}
	if err := CheckKey(pub); err != nil {
		return nil, err
	}
	if !slices.Contains(Kinds, kind) {
		return nil, fmt.Errorf("kind must be one of %s", strings.Join(Kinds, ", "))
	}
	v := ScriptVersion(script)
	if v == 0 {
		return nil, errors.New("the script does not set RH_CLIENT_VERSION exactly once")
	}
	if len(script) > maxScript {
		return nil, fmt.Errorf("the script is %d bytes; devices take at most %d", len(script), maxScript)
	}
	sum := sha256.Sum256([]byte(script))
	text, err := Manifest{Version: v, Kind: kind, Size: len(script), SHA256: hex.EncodeToString(sum[:]), Keys: keys}.text()
	if err != nil {
		return nil, err
	}
	f := &File{Format: fileFormat, Manifest: text}
	if f.SignatureRSA, err = signSHA256(key, []byte(text)); err != nil {
		return nil, err
	}
	if f.SignatureSSH, err = signSSH(key, pub, []byte(text)); err != nil {
		return nil, err
	}
	var z bytes.Buffer
	w, err := gzip.NewWriterLevel(&z, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(w, script); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	f.Script = z.Bytes()
	if err := f.checkPacked(); err != nil {
		return nil, err
	}
	if _, _, err := f.Verify([]*rsa.PublicKey{pub}); err != nil {
		return nil, fmt.Errorf("the new signature does not verify: %w", err)
	}
	return f, nil
}

// checkPacked: the packed script is not signed itself, and devices refuse a large one.
func (f *File) checkPacked() error {
	if n := base64.StdEncoding.EncodedLen(len(f.Script)); n+n/64+1 > maxPacked {
		return fmt.Errorf("the packed script is %d bytes; devices take at most %d", n+n/64+1, maxPacked)
	}
	return nil
}

func signSHA256(key crypto.Signer, msg []byte) ([]byte, error) {
	return crypto.SignMessage(key, rand.Reader, msg, crypto.SHA256) // an SSH agent takes the message, others its hash
}

// The SSH signature format (OpenSSH PROTOCOL.sshsig).
type sshSig struct {
	Magic     [6]byte
	Version   uint32
	PublicKey []byte
	Namespace string
	Reserved  string
	HashAlg   string
	Signature []byte
}

var sshMagic = [6]byte{'S', 'S', 'H', 'S', 'I', 'G'}

func sshSigned(msg []byte) []byte {
	h := sha256.Sum256(msg)
	return ssh.Marshal(struct {
		Magic     [6]byte
		Namespace string
		Reserved  string
		HashAlg   string
		Hash      []byte
	}{sshMagic, Namespace, "", "sha256", h[:]})
}

func signSSH(key crypto.Signer, pub *rsa.PublicKey, msg []byte) (string, error) {
	sig, err := signSHA256(key, sshSigned(msg))
	if err != nil {
		return "", err
	}
	return armorSSH(pub, sig)
}

func armorSSH(pub *rsa.PublicKey, sig []byte) (string, error) {
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	b := ssh.Marshal(sshSig{Magic: sshMagic, Version: 1, PublicKey: pk.Marshal(), Namespace: Namespace, HashAlg: "sha256",
		Signature: ssh.Marshal(ssh.Signature{Format: ssh.KeyAlgoRSASHA256, Blob: sig})})
	return string(pem.EncodeToMemory(&pem.Block{Type: "SSH SIGNATURE", Bytes: b})), nil
}

// verifySSH accepts only the exact text signSSH writes: anything looser could
// pass here and fail in a device's ssh-keygen.
func verifySSH(k *rsa.PublicKey, msg []byte, armored string) error {
	bad := errors.New("the SSH signature is not good")
	p, _ := pem.Decode([]byte(armored))
	if p == nil {
		return bad
	}
	var s sshSig
	var sig ssh.Signature
	if ssh.Unmarshal(p.Bytes, &s) != nil || ssh.Unmarshal(s.Signature, &sig) != nil {
		return bad
	}
	h := sha256.Sum256(sshSigned(msg))
	if again, err := armorSSH(k, sig.Blob); err != nil || again != armored || rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig.Blob) != nil {
		return bad
	}
	return nil
}

// Verify checks both signatures with one of the trusted keys, before it reads
// anything in the manifest, then that the script is the one it names.
func (f *File) Verify(trusted []*rsa.PublicKey) (Manifest, string, error) {
	none := Manifest{}
	if f.Format != fileFormat {
		return none, "", errors.New("not a signed client file of a format this version knows")
	}
	msg := []byte(f.Manifest)
	h := sha256.Sum256(msg)
	i := slices.IndexFunc(trusted, func(k *rsa.PublicKey) bool {
		return CheckKey(k) == nil && rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], f.SignatureRSA) == nil
	})
	if i < 0 {
		return none, "", errors.New("not signed with a trusted key")
	}
	if err := verifySSH(trusted[i], msg, f.SignatureSSH); err != nil {
		return none, "", err
	}
	m, err := parseManifest(f.Manifest)
	if err != nil {
		return none, "", err
	}
	if err := f.checkPacked(); err != nil {
		return none, "", err
	}
	packed := bytes.NewReader(f.Script)
	z, err := gzip.NewReader(packed)
	if err != nil {
		return none, "", errors.New("the script cannot be unpacked")
	}
	z.Multistream(false)
	script, err := io.ReadAll(io.LimitReader(z, maxScript+1))
	if err == nil && packed.Len() > 0 {
		err = errors.New("something follows the packed script")
	}
	if err != nil {
		return none, "", errors.New("the script cannot be unpacked")
	}
	if sum := sha256.Sum256(script); len(script) > maxScript || len(script) != m.Size || hex.EncodeToString(sum[:]) != m.SHA256 {
		return none, "", errors.New("the script is not the one that was signed")
	}
	if ScriptVersion(string(script)) != m.Version {
		return none, "", errors.New("the script's version is not the manifest's")
	}
	return m, string(script), nil
}

// Parse reads a signed client file. It checks nothing: call Verify.
func Parse(b []byte) (*File, error) {
	if len(b) > maxFile {
		return nil, errors.New("too large to be a signed client file")
	}
	var f File
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		return nil, errors.New("not a signed client file")
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("not a signed client file")
	}
	return &f, nil
}

// Claimed is what the manifest says, without checking a signature.
func (f *File) Claimed() (Manifest, error) {
	if f.Format != fileFormat {
		return Manifest{}, errors.New("not a signed client file of a format this version knows")
	}
	return parseManifest(f.Manifest)
}

// Encode is the file's content.
func (f *File) Encode() ([]byte, error) {
	b, err := json.MarshalIndent(f, "", "  ")
	return append(b, '\n'), err
}
