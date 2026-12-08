// Command remotehound runs the RemoteHound server.
//
//	remotehound serve         run the server (default)
//	remotehound healthcheck   exit 0 if the local server answers /healthz (container HEALTHCHECK)
//	remotehound control       run the optional rh-control helper (Docker-socket side; see internal/control)
//	remotehound control-healthcheck   HEALTHCHECK for the helper
//	remotehound firewall      run the optional rh-firewall helper (host packet filter; see internal/firewall)
//	remotehound firewall-healthcheck  HEALTHCHECK for that helper
//	remotehound firewall-render       print the fail-closed boot table (enforce, break-glass list only)
//	remotehound gen-secret    print fresh RH_SECRET_KEY, RH_GUAC_JSON_SECRET, RH_CONTROL_TOKEN and RH_FIREWALL_TOKEN values
//	remotehound config-doc    print every environment variable as a Markdown table
//	remotehound client-sign   sign the client in this build, on the signer's own computer (docs/RELEASE.md)
//	remotehound client-verify check a signed client file
//	remotehound version       print the version
//
// CLI output under cmd/ is the program's user interface, so fmt is used here
// (the std.go.print lint rule exempts cmd/).
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jchirayath/remotehound/internal/app"
	"github.com/jchirayath/remotehound/internal/control"
	"github.com/jchirayath/remotehound/internal/core/config"
	"github.com/jchirayath/remotehound/internal/core/secrets"
	"github.com/jchirayath/remotehound/internal/firewall"
)

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "serve":
		os.Exit(serve())
	case "healthcheck":
		addr := ":8080"
		if cfg, err := config.Load(nil); err == nil {
			addr = cfg.HTTPAddr
		}
		if err := app.Healthcheck(addr); err != nil {
			fmt.Fprintln(os.Stderr, "unhealthy:", err)
			os.Exit(1)
		}
	case "control":
		os.Exit(runControl())
	case "control-healthcheck":
		listen := ":9091"
		if cfg, err := config.LoadControl(nil); err == nil {
			listen = cfg.Listen
		}
		if err := control.Healthcheck(listen); err != nil {
			fmt.Fprintln(os.Stderr, "unhealthy:", err)
			os.Exit(1)
		}
	case "firewall":
		os.Exit(runFirewall())
	case "firewall-healthcheck":
		listen := "172.29.0.1:9092"
		if cfg, err := config.LoadFirewall(nil); err == nil {
			listen = cfg.Listen
		}
		if err := firewall.Healthcheck(listen); err != nil {
			fmt.Fprintln(os.Stderr, "unhealthy:", err)
			os.Exit(1)
		}
	case "firewall-render":
		// Boot-time table (enforce, always-allow only) for the host to load
		// before Docker starts: fail-closed reboots. Needs no token.
		cfg, err := config.LoadFirewallRender()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		s, err := firewall.BootScript(cfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Print(s)
	case "gen-secret":
		k, err1 := secrets.GenerateHex(32)
		g, err2 := secrets.GenerateHex(16)
		c, err3 := secrets.GenerateHex(32)
		f, err4 := secrets.GenerateHex(32)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			fmt.Fprintln(os.Stderr, "no entropy available")
			os.Exit(1)
		}
		fmt.Printf("RH_SECRET_KEY=%s\nRH_GUAC_JSON_SECRET=%s\n# give the same value to guacamole as JSON_SECRET_KEY\n"+
			"RH_CONTROL_TOKEN=%s\n# only if you run rh-control: the same value goes to both remotehound and rh-control\n"+
			"RH_FIREWALL_TOKEN=%s\n# only if you run rh-firewall: the same value goes to both remotehound and rh-firewall\n", k, g, c, f)
	case "config-doc":
		fmt.Print(config.Markdown())
	case "setup":
		exitOn(runSetup(os.Args[2:], os.Stdin, os.Stdout))
	case "client-sign":
		exitOn(clientSign(os.Args[2:], os.Stdout, askPassphrase))
	case "client-verify":
		exitOn(clientVerify(os.Args[2:], os.Stdout))
	case "version":
		fmt.Printf("remotehound %s (%s)\n", app.Version, app.Commit)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q (serve | healthcheck | control | control-healthcheck | firewall | firewall-healthcheck | gen-secret | config-doc | setup | client-sign | client-verify | version)\n", cmd)
		os.Exit(2)
	}
}

func exitOn(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// runFirewall runs the rh-firewall helper (see internal/firewall): host
// network, NET_ADMIN, its own nftables table only.
func runFirewall() int {
	cfg, err := config.LoadFirewall(nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := firewall.Run(ctx, cfg, app.Version); err != nil {
		fmt.Fprintln(os.Stderr, "rh-firewall:", err)
		return 1
	}
	return 0
}

// runControl runs the rh-control helper (see internal/control). Same image,
// different process, different container, different privileges.
func runControl() int {
	cfg, err := config.LoadControl(nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := control.Run(ctx, cfg, app.Version); err != nil {
		fmt.Fprintln(os.Stderr, "rh-control:", err)
		return 1
	}
	return 0
}

func serve() int {
	cfg, err := config.Load(nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	a, err := app.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "startup failed:", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := a.Run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "server error:", err)
		return 1
	}
	return 0
}
