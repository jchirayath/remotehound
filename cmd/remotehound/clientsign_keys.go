package main

// Signing keys that are not a file: a hardware token behind an SSH agent, and
// Azure Key Vault. In both cases the private key stays where it is, and the
// signature is checked against the public key file the signer names.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// signTimeout is long enough for a PIN or a touch.
var signTimeout = 2 * time.Minute // a variable for the tests

// agentSigner signs through an SSH agent that holds the key. An agent takes the
// message and not its hash, so it implements crypto.MessageSigner.
type agentSigner struct {
	socket string
	pub    *rsa.PublicKey
}

func (a agentSigner) Public() crypto.PublicKey { return a.pub }

func (a agentSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("an SSH agent cannot sign a hash")
}

func (a agentSigner) SignMessage(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 {
		return nil, errors.New("only SHA-256 is supported")
	}
	pk, err := ssh.NewPublicKey(a.pub)
	if err != nil {
		return nil, err
	}
	c, err := net.DialTimeout("unix", a.socket, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("the SSH agent does not answer: %w", err)
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(time.Now().Add(signTimeout)); err != nil {
		return nil, err
	}
	sig, err := agent.NewClient(c).SignWithFlags(pk, msg, agent.SignatureFlagRsaSha256)
	if err != nil {
		return nil, fmt.Errorf("the SSH agent did not sign: is this key in it (ssh-add -l), and was the token unlocked and touched? (%w)", err)
	}
	if sig.Format != ssh.KeyAlgoRSASHA256 {
		return nil, fmt.Errorf("the SSH agent signed with %q and not with %s", sig.Format, ssh.KeyAlgoRSASHA256)
	}
	return sig.Blob, nil
}

// vaultKeyRe is a key identifier with its version, so that a new version of the key is never used by surprise.
var vaultKeyRe = regexp.MustCompile(`^https://[a-zA-Z0-9-]{3,24}\.vault\.azure\.net/keys/[a-zA-Z0-9-]{1,127}/[0-9a-f]{32}$`)

// vaultSigner signs with a key in Azure Key Vault through the Azure CLI and
// whoever is signed in there. Only a hash leaves this computer.
type vaultSigner struct {
	id  string
	pub *rsa.PublicKey
}

func (v vaultSigner) Public() crypto.PublicKey { return v.pub }

func (v vaultSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 {
		return nil, errors.New("only SHA-256 is supported")
	}
	ctx, cancel := context.WithTimeout(context.Background(), signTimeout)
	defer cancel()
	// #nosec G204 -- fixed program; the id matches vaultKeyRe and the digest is base64
	c := exec.CommandContext(ctx, "az", "keyvault", "key", "sign", "--id", v.id, "--algorithm", "RS256",
		"--digest", base64.StdEncoding.EncodeToString(digest), "--query", "signature", "--output", "tsv", "--only-show-errors")
	var stdout, stderr bytes.Buffer
	c.Stdout, c.Stderr = &stdout, &stderr
	c.WaitDelay = 5 * time.Second // az is often a script: killing it leaves its child holding the output
	if err := c.Run(); err != nil {
		return nil, fmt.Errorf("key vault did not sign: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(stdout.String()))
	if err != nil {
		return nil, errors.New("the Azure CLI did not return a signature")
	}
	return sig, nil
}

// pickSigner is the key named by --key, with --agent or --vault-key when that is only its public half.
func pickSigner(keyPath, socket, vaultKey string, ask func(string) ([]byte, error)) (crypto.Signer, error) {
	if socket != "" && vaultKey != "" {
		return nil, errors.New("use --agent or --vault-key, not both")
	}
	if socket == "" && vaultKey == "" {
		return loadSigner(keyPath, ask)
	}
	if vaultKey != "" && !vaultKeyRe.MatchString(vaultKey) {
		return nil, errors.New("--vault-key must be a key identifier with its version: https://<vault>.vault.azure.net/keys/<name>/<version>")
	}
	ks, err := keyFiles{keyPath}.load()
	if err != nil {
		return nil, fmt.Errorf("with --agent or --vault-key, --key is the public key: %w", err)
	}
	if vaultKey != "" {
		return vaultSigner{id: vaultKey, pub: ks[0]}, nil
	}
	return agentSigner{socket: socket, pub: ks[0]}, nil
}
