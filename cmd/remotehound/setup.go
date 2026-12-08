package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/jchirayath/remotehound/internal/app"
	"github.com/jchirayath/remotehound/internal/setup"
)

// runSetup is `remotehound setup`: the first-run wizard (internal/setup).
// Every answer can also be given as a flag; --yes then fails instead of asking.
func runSetup(args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(out)
	var a setup.Answers
	dir := fs.String("dir", ".", "bundle directory to write")
	yes := fs.Bool("yes", false, "never ask: every answer comes from flags")
	force := fs.Bool("force", false, "replace an existing .env (new secrets: existing sessions and devices' sealed data are lost)")
	secretFile := fs.String("client-secret-file", "", "read the client secret from this file")
	fs.StringVar(&a.Domain, "domain", "", "domain name of the console")
	fs.StringVar(&a.Admin, "admin", "", "e-mail of the first admin")
	fs.StringVar(&a.Provider, "provider", "", "google | entra | github | oidc")
	fs.StringVar(&a.ClientID, "client-id", "", "OAuth client ID")
	fs.StringVar(&a.Tenant, "tenant", "", "Entra directory (tenant) ID")
	fs.StringVar(&a.TrustEmail, "entra-trust-email", "", "Entra, one tenant: yes = treat its directory e-mails as verified (only if no guest or outsider can set one), no = match people by role mapping")
	fs.StringVar(&a.Issuer, "issuer", "", "OIDC issuer URL")
	fs.StringVar(&a.IssuerName, "issuer-name", "", "name on the OIDC sign-in button")
	fs.StringVar(&a.SSHPort, "ssh-port", "", "port devices connect to (default 2222)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *secretFile != "" {
		b, err := os.ReadFile(*secretFile) // #nosec G304 -- the operator names their own file
		if err != nil {
			return err
		}
		a.ClientSecret = strings.TrimSpace(string(b))
	}
	if *yes && a.SSHPort == "" {
		a.SSHPort = "2222"
	}
	err := setup.Run(context.Background(), setup.Options{Dir: *dir, In: in, Out: out, Answers: a,
		NonInteractive: *yes, Force: *force, Version: app.Version, HideInput: hideInputRestoringOnSignal})
	if err != nil {
		return fmt.Errorf("setup: %w", err)
	}
	return nil
}

// hideInputRestoringOnSignal turns echo off for a secret and puts it back on
// even when Ctrl-C (or SIGTERM/SIGHUP) ends setup at that prompt, so the
// terminal is never left hiding what is typed.
func hideInputRestoringOnSignal() (func(), error) {
	restore, err := hideInput()
	if err != nil {
		return nil, err
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		select {
		case <-sig:
			restore()
			os.Exit(130)
		case <-done:
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			signal.Stop(sig)
			close(done)
			restore()
		})
	}, nil
}
