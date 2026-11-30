// Command sw-vpn-helper is the native work VPN gateway's root helper. It is kept
// apart from somewhere so the code that runs as root stays small.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/helper"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:])
	stop()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	switch {
	case len(args) == 1 && args[0] == "version":
		_, err := fmt.Fprintf(os.Stdout, "sw-vpn-helper %s, protocol %d\n", version.Version, helper.Version)
		return err
	case len(args) == 2 && args[0] == "serve":
		if os.Geteuid() != 0 {
			return errors.New("serve must run as root: sudo sw-vpn-helper serve CONFIG")
		}
		config, err := helper.LoadConfig(args[1])
		if err != nil {
			return err
		}
		server := &helper.Server{Config: config}
		_, _ = fmt.Fprintf(os.Stderr, "listening on %s for uid %d; Ctrl-C stops OpenVPN and exits\n", config.Socket, config.ClientUID)
		return server.Serve(ctx)
	case len(args) >= 1 && args[0] == "install":
		flags := flag.NewFlagSet("install", flag.ContinueOnError)
		from := flags.String("from", "", "the profile folder that sw vpn native profile wrote")
		openvpn := flags.String("openvpn", "", "the bundled openvpn to install; empty keeps the installed one")
		if err := flags.Parse(args[1:]); err != nil || *from == "" || flags.NArg() != 0 {
			return errors.New("usage: sudo sw-vpn-helper install --from PROFILE_DIR [--openvpn PATH]")
		}
		self, err := os.Executable()
		if err != nil {
			return err
		}
		if self, err = filepath.EvalSymlinks(self); err != nil {
			return err
		}
		dir, err := helper.Installation{From: *from, Helper: self, OpenVPN: *openvpn, Run: runner.ExecRunner{}}.Install(ctx)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(os.Stdout, "Installed the VPN helper in %s; it now starts at boot as %s.\n", dir, helper.DaemonLabel)
		return err
	case len(args) == 1 && args[0] == "uninstall":
		if err := helper.Uninstall(ctx, runner.ExecRunner{}); err != nil {
			return err
		}
		_, err := fmt.Fprintln(os.Stdout, "Removed the VPN helper and its LaunchDaemon.")
		return err
	}
	return errors.New("usage: sw-vpn-helper version | serve CONFIG | install --from DIR [--openvpn PATH] | uninstall")
}
