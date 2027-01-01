package main

import (
	"bufio"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/client"
	"github.com/jchirayath/remotehound/internal/clientsign"
)

// keyFiles is a flag that can be given more than once.
type keyFiles []string

func (k *keyFiles) String() string     { return strings.Join(*k, " ") }
func (k *keyFiles) Set(s string) error { *k = append(*k, s); return nil }

func (k keyFiles) load() ([]*rsa.PublicKey, error) {
	var out []*rsa.PublicKey
	for _, p := range k {
		b, err := os.ReadFile(p) // #nosec G304 -- the signer names their own files
		if err != nil {
			return nil, err
		}
		pub, err := clientsign.ParsePublicKey(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, pub)
	}
	return out, nil
}

// clientSign signs the client built into this binary (ADR-0013): bootstrap.sh
// and, in the same file, bootstrap.ps1 (ADR-0024). It runs on the signer's
// computer, never on a server. ask reads the key's passphrase.
func clientSign(args []string, out io.Writer, ask func(prompt string) ([]byte, error)) error {
	fl := flag.NewFlagSet("client-sign", flag.ContinueOnError)
	fl.SetOutput(out)
	keyPath := fl.String("key", "", "the signing key, RSA with 3072 bits or more: a private key file with a passphrase, or the public key with --agent or --vault-key")
	socket := fl.String("agent", "", "sign through the SSH agent at this socket, for a hardware token")
	vaultKey := fl.String("vault-key", "", "sign with this Azure Key Vault key (its identifier with the version), through the Azure CLI")
	kind := fl.String("kind", "", "what this version is: "+strings.Join(clientsign.Kinds, ", "))
	dst := fl.String("out", "client/signed/client.json", "the signed file to write")
	want := fl.String("sha256", "", "the SHA-256 of the reviewed client/bootstrap.sh; needed with --agent and --vault-key, which may sign without asking you anything")
	wantWin := fl.String("sha256-windows", "", "the SHA-256 of the reviewed client/bootstrap.ps1; needed with --agent and --vault-key")
	change := fl.Bool("change-keys", false, "the keys devices trust are meant to differ from those in the existing signed file")
	var trust keyFiles
	fl.Var(&trust, "trust", "a public key that devices trust after this update; give it once for each key (the one in use and the spare)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	empty := ""
	fl.Visit(func(f *flag.Flag) {
		if f.Value.String() == "" {
			empty = f.Name
		}
	})
	if empty != "" { // an unset shell variable must not turn a check off
		return fmt.Errorf("--%s is empty", empty)
	}
	if fl.NArg() > 0 || *keyPath == "" || *kind == "" {
		return errors.New("usage: remotehound client-sign --key KEY --trust KEY.pub --trust SPARE.pub --kind release|urgent|build [--agent SOCKET | --vault-key ID] [--sha256 HASH --sha256-windows HASH] [--change-keys] [--out FILE]")
	}
	if len(trust) < 2 {
		return errors.New("name at least two keys with --trust: with only one, a lost key means visiting every device")
	}
	keys, err := trust.load()
	if err != nil {
		return err
	}
	v := clientsign.ScriptVersion(client.BootstrapSH)
	old, oldFile, err := lastSigned(*dst, v)
	if err != nil {
		return err
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(client.BootstrapSH)))
	wsum := fmt.Sprintf("%x", sha256.Sum256([]byte(client.BootstrapPS1)))
	if (*want == "" || *wantWin == "") && (*socket != "" || *vaultKey != "") {
		return errors.New("with --agent or --vault-key, give the SHA-256 of the reviewed client/bootstrap.sh with --sha256 and of client/bootstrap.ps1 with --sha256-windows")
	}
	if *want != "" && *want != sum {
		return fmt.Errorf("this build's client/bootstrap.sh is not the reviewed one: its sha256 is %s", sum)
	}
	if *wantWin != "" && *wantWin != wsum {
		return fmt.Errorf("this build's client/bootstrap.ps1 is not the reviewed one: its sha256 is %s", wsum)
	}
	keepWin, err := keepWindows(oldFile, keys)
	if err != nil {
		return err
	}
	keepSH, err := keepUnix(oldFile, keys, *kind)
	if err != nil {
		return err
	}
	if keepSH && keepWin {
		return errors.New("neither client changed since the last signed file: raise RH_CLIENT_VERSION in client/bootstrap.sh or $ClientVersion in client/bootstrap.ps1")
	}
	if keepSH {
		fmt.Fprintf(out, "Client version %d: unchanged since the last signed file, which already signed it; kept as it is\n", v)
	} else {
		fmt.Fprintf(out, "Client version %d, kind %s\n  size   %d\n  sha256 %s\n", v, *kind, len(client.BootstrapSH), sum)
	}
	if keepWin {
		fmt.Fprintf(out, "Windows client version %d: unchanged since the last signed file, which already signed it; kept as it is\n", clientsign.WindowsScriptVersion(client.BootstrapPS1))
	} else {
		fmt.Fprintf(out, "Windows client version %d, kind %s\n  size   %d\n  sha256 %s\n", clientsign.WindowsScriptVersion(client.BootstrapPS1), *kind, len(client.BootstrapPS1), wsum)
	}
	fmt.Fprintln(out, "After this update, devices trust only:")
	// These may sign at once, so the first keys need the same second look as changed ones.
	changed := old == nil && (*socket != "" || *vaultKey != "")
	for i, k := range keys {
		note := ""
		if old != nil && !hasKey(old, k) {
			note, changed = "  NEW", true
		}
		fmt.Fprintf(out, "  %s  %s%s\n", clientsign.Fingerprint(k), trust[i], note)
	}
	for _, k := range old {
		if !hasKey(keys, k) {
			changed = true
			fmt.Fprintf(out, "  %s  REMOVED: devices stop trusting it\n", clientsign.Fingerprint(k))
		}
	}
	if changed && !*change {
		return errors.New("no earlier signed version has exactly these keys. Compare the fingerprints above with your own record; if they are right, add --change-keys")
	}
	signer, err := pickSigner(*keyPath, *socket, *vaultKey, ask)
	if err != nil {
		return err
	}
	if pub, ok := signer.Public().(*rsa.PublicKey); !ok || (!*change && !hasKey(keys, pub)) {
		return errors.New("the signing key is not one of the --trust keys, so devices would stop trusting it. If that is intended, add --change-keys")
	}
	var f *clientsign.File
	if keepSH { // the macOS/Linux part exactly as it was signed (a Windows-only release)
		f = &clientsign.File{Format: oldFile.Format, Manifest: oldFile.Manifest, SignatureRSA: oldFile.SignatureRSA, SignatureSSH: oldFile.SignatureSSH, Script: oldFile.Script}
		if _, _, err := f.Verify(keys); err != nil {
			return fmt.Errorf("the macOS and Linux client of the last signed file cannot be kept: %w", err)
		}
	} else if f, err = clientsign.Sign(client.BootstrapSH, *kind, keys, signer); err != nil {
		return err
	}
	if keepWin {
		f.Windows = oldFile.Windows
		if _, _, err := f.VerifyWindows(keys); err != nil {
			return fmt.Errorf("the Windows client of the last signed file cannot be kept: %w", err)
		}
	} else if err := clientsign.SignWindows(f, client.BootstrapPS1, signer); err != nil {
		return err
	}
	b, err := f.Encode()
	if err != nil {
		return err
	}
	if err := replaceFile(*dst, b); err != nil {
		return err
	}
	fmt.Fprintf(out, "Signed and checked: %s\n", *dst)
	return nil
}

func hasKey(ks []*rsa.PublicKey, k *rsa.PublicKey) bool {
	return slices.ContainsFunc(ks, func(o *rsa.PublicKey) bool { return o.Equal(k) })
}

// lastSigned is the keys in the file that will be replaced, and that file, nil
// if there is none. A version number is signed once, and never a lower one
// after it.
func lastSigned(path string, v int) ([]*rsa.PublicKey, *clientsign.File, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the signer names their own files
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var m clientsign.Manifest
	f, err := clientsign.Parse(b)
	if err == nil {
		m, err = f.Claimed()
	}
	if err == nil && f.Windows != nil {
		_, err = f.ClaimedWindows()
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%s exists and cannot be read, so it is not overwritten: %w", path, err)
	}
	if m.Version > v {
		return nil, nil, fmt.Errorf("%s already holds version %d. A version is signed once: raise RH_CLIENT_VERSION in client/bootstrap.sh", path, m.Version)
	}
	return m.Keys, f, nil // the same number: keepUnix decides
}

// keepUnix: the macOS/Linux client is kept as it was signed when only the
// Windows client changed: the same number, script, kind and keys. Any other
// difference at the same number needs a higher one.
func keepUnix(old *clientsign.File, keys []*rsa.PublicKey, kind string) (bool, error) {
	if old == nil {
		return false, nil
	}
	m, err := old.Claimed()
	if err != nil {
		return false, err
	}
	if m.Version != clientsign.ScriptVersion(client.BootstrapSH) {
		return false, nil
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(client.BootstrapSH)))
	if m.SHA256 != sum || m.Size != len(client.BootstrapSH) || m.Kind != kind || !slices.EqualFunc(m.Keys, keys, func(a, b *rsa.PublicKey) bool { return a.Equal(b) }) {
		return false, fmt.Errorf("the last signed file already holds version %d, with another script, kind or keys. A version is signed once: raise RH_CLIENT_VERSION in client/bootstrap.sh", m.Version)
	}
	return true, nil
}

// keepWindows: the Windows client is signed again only when it changed. A
// Windows version number is signed once too, so the last file's Windows part
// is kept when it is this build's bootstrap.ps1 with the same keys; any other
// difference at the same number (or a lower number) needs a higher one.
func keepWindows(old *clientsign.File, keys []*rsa.PublicKey) (bool, error) {
	wv := clientsign.WindowsScriptVersion(client.BootstrapPS1)
	if wv == 0 {
		return false, errors.New("client/bootstrap.ps1 does not set $ClientVersion exactly once")
	}
	if old == nil || old.Windows == nil {
		return false, nil
	}
	m, err := old.ClaimedWindows()
	if err != nil {
		return false, err
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(client.BootstrapPS1)))
	same := m.SHA256 == sum && m.Size == len(client.BootstrapPS1) && slices.EqualFunc(m.Keys, keys, func(a, b *rsa.PublicKey) bool { return a.Equal(b) })
	switch {
	case m.Version > wv || (m.Version == wv && !same):
		return false, fmt.Errorf("the last signed file already holds Windows version %d, with another script or other keys. A version is signed once: raise $ClientVersion in client/bootstrap.ps1", m.Version)
	case m.Version == wv:
		return true, nil
	}
	return false, nil
}

func loadSigner(path string, ask func(string) ([]byte, error)) (crypto.Signer, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("other accounts on this computer can open %s. Fix it with: chmod 600 %s", path, path)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- the signer names their own files
	if err != nil {
		return nil, err
	}
	// Older formats protect the key badly even with a passphrase.
	if p, _ := pem.Decode(b); p == nil || p.Type != "OPENSSH PRIVATE KEY" {
		return nil, fmt.Errorf("%s is not a private key in OpenSSH format (ssh-keygen makes one)", path)
	}
	_, err = ssh.ParseRawPrivateKey(b)
	var locked *ssh.PassphraseMissingError
	if err == nil {
		return nil, fmt.Errorf("%s has no passphrase. Set one with: ssh-keygen -p -f %s", path, path)
	}
	if !errors.As(err, &locked) {
		return nil, fmt.Errorf("%s is not a private key this command can read", path)
	}
	pass, err := ask("Passphrase for " + path + ": ")
	if err != nil {
		return nil, err
	}
	raw, err := ssh.ParseRawPrivateKeyWithPassphrase(b, pass)
	clear(pass)
	if err != nil {
		return nil, errors.New("the key could not be opened: wrong passphrase?")
	}
	k, ok := raw.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("the signing key must be RSA")
	}
	return k, nil
}

// replaceFile writes next to path and renames, so a failure leaves the old file.
func replaceFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- a public file in the repo
		return err
	}
	t, err := os.CreateTemp(filepath.Dir(path), ".signed-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(t.Name()) }()
	_, err = t.Write(b)
	if err := errors.Join(err, t.Chmod(0o644), t.Close()); err != nil { // #nosec G302 -- a public file in the repo
		return err
	}
	return os.Rename(t.Name(), path)
}

// clientVerify checks a signed file with the keys given.
func clientVerify(args []string, out io.Writer) error {
	fl := flag.NewFlagSet("client-verify", flag.ContinueOnError)
	fl.SetOutput(out)
	var trust keyFiles
	fl.Var(&trust, "trust", "a public key to accept; give it once for each key")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() != 1 || len(trust) == 0 {
		return errors.New("usage: remotehound client-verify --trust KEY.pub FILE")
	}
	keys, err := trust.load()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(fl.Arg(0))
	if err != nil {
		return err
	}
	f, err := clientsign.Parse(b)
	if err != nil {
		return err
	}
	m, script, err := f.Verify(keys)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Good signature: client version %d, kind %s, sha256 %s\nDevices trust after it:\n", m.Version, m.Kind, m.SHA256)
	for _, k := range m.Keys {
		fmt.Fprintf(out, "  %s\n", clientsign.Fingerprint(k))
	}
	if f.Windows == nil {
		fmt.Fprintln(out, "It has no Windows client.")
		return errors.New("but it has NO Windows client, and this build has one: sign it again (docs/RELEASE.md)")
	}
	wm, wscript, err := f.VerifyWindows(keys)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Good signature: Windows client version %d, kind %s, sha256 %s\n", wm.Version, wm.Kind, wm.SHA256)
	if !slices.EqualFunc(wm.Keys, m.Keys, func(a, b *rsa.PublicKey) bool { return a.Equal(b) }) {
		return errors.New("but the Windows client names other keys")
	}
	if script != client.BootstrapSH {
		return errors.New("but it is NOT the client in this build")
	}
	if wscript != client.BootstrapPS1 {
		return errors.New("but it is NOT the Windows client in this build")
	}
	fmt.Fprintln(out, "It is the same client as in this build, for macOS and Linux and for Windows.")
	return nil
}

// askPassphrase reads a line from the terminal without showing it.
func askPassphrase(prompt string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("run this in a terminal: it asks for the key's passphrase")
	}
	defer func() { _ = tty.Close() }()
	stty := func(arg string) error {
		c := exec.Command("stty", arg) // #nosec G204 -- "echo" or "-echo"
		c.Stdin = tty
		return c.Run()
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sig)
	signal.Ignore(syscall.SIGTSTP) // Ctrl-Z would leave the terminal hiding what is typed
	defer signal.Reset(syscall.SIGTSTP)
	if err := stty("-echo"); err != nil {
		return nil, errors.New("the terminal cannot hide what you type")
	}
	defer func() { _ = stty("echo"); fmt.Fprintln(tty) }()
	fmt.Fprint(tty, prompt)
	type answer struct {
		b   []byte
		err error
	}
	got := make(chan answer, 1)
	go func() {
		b, err := bufio.NewReader(tty).ReadBytes('\n')
		got <- answer{b, err}
	}()
	select {
	case <-sig:
		return nil, errors.New("stopped")
	case a := <-got:
		if a.err != nil {
			return nil, errors.New("no passphrase")
		}
		return a.b[:len(a.b)-1], nil
	}
}
