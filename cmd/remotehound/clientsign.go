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

// clientSign signs the client built into this binary (ADR-0013). It runs on the
// signer's computer, never on a server. ask reads the key's passphrase.
func clientSign(args []string, out io.Writer, ask func(prompt string) ([]byte, error)) error {
	fl := flag.NewFlagSet("client-sign", flag.ContinueOnError)
	fl.SetOutput(out)
	keyPath := fl.String("key", "", "the signing key, RSA with 3072 bits or more: a private key file with a passphrase, or the public key with --agent or --vault-key")
	socket := fl.String("agent", "", "sign through the SSH agent at this socket, for a hardware token")
	vaultKey := fl.String("vault-key", "", "sign with this Azure Key Vault key (its identifier with the version), through the Azure CLI")
	kind := fl.String("kind", "", "what this version is: "+strings.Join(clientsign.Kinds, ", "))
	dst := fl.String("out", "client/signed/client.json", "the signed file to write")
	want := fl.String("sha256", "", "the SHA-256 of the reviewed client/bootstrap.sh; needed with --agent and --vault-key, which may sign without asking you anything")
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
		return errors.New("usage: remotehound client-sign --key KEY --trust KEY.pub --trust SPARE.pub --kind release|urgent|build [--agent SOCKET | --vault-key ID] [--sha256 HASH] [--change-keys] [--out FILE]")
	}
	if len(trust) < 2 {
		return errors.New("name at least two keys with --trust: with only one, a lost key means visiting every device")
	}
	keys, err := trust.load()
	if err != nil {
		return err
	}
	v := clientsign.ScriptVersion(client.BootstrapSH)
	old, err := lastSigned(*dst, v)
	if err != nil {
		return err
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(client.BootstrapSH)))
	if *want == "" && (*socket != "" || *vaultKey != "") {
		return errors.New("with --agent or --vault-key, give the SHA-256 of the reviewed client/bootstrap.sh with --sha256")
	}
	if *want != "" && *want != sum {
		return fmt.Errorf("this build's client/bootstrap.sh is not the reviewed one: its sha256 is %s", sum)
	}
	fmt.Fprintf(out, "Client version %d, kind %s\n  size   %d\n  sha256 %s\nAfter this update, devices trust only:\n",
		v, *kind, len(client.BootstrapSH), sum)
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
	f, err := clientsign.Sign(client.BootstrapSH, *kind, keys, signer)
	if err != nil {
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

// lastSigned is the keys in the file that will be replaced, nil if there is
// none. A version number is signed once, and never a lower one after it.
func lastSigned(path string, v int) ([]*rsa.PublicKey, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the signer names their own files
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m clientsign.Manifest
	f, err := clientsign.Parse(b)
	if err == nil {
		m, err = f.Claimed()
	}
	if err != nil {
		return nil, fmt.Errorf("%s exists and cannot be read, so it is not overwritten: %w", path, err)
	}
	if m.Version >= v {
		return nil, fmt.Errorf("%s already holds version %d. A version is signed once: raise RH_CLIENT_VERSION in client/bootstrap.sh", path, m.Version)
	}
	return m.Keys, nil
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
	if script != client.BootstrapSH {
		return errors.New("but it is NOT the client in this build")
	}
	fmt.Fprintln(out, "It is the same client as in this build.")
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
