package runtimecli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/gcp"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/native"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/placement"
	"github.com/spf13/cobra"
)

type vpnOptions struct {
	record, project, target string
	nativeSettings          string
	options                 *globalOptions
	forge                   string
}

func (v *vpnOptions) guardScope() string {
	if v.options == nil || v.options.config.VPN.Guards == "" {
		return "strict-only"
	}
	return v.options.config.VPN.Guards
}

func (v *vpnOptions) remoteTarget() string {
	if v.target != "" && v.target != defaultGatewayTarget {
		return v.target
	}
	if v.options != nil && v.options.config.VPN.RemoteTarget != "" {
		return v.options.config.VPN.RemoteTarget
	}
	return defaultGatewayTarget
}

var gatewayAnnotations = map[string]string{skipConfigAnnotation: "true", optionalConfigAnnotation: "true"}

func newVPNCommand(options *globalOptions) *cobra.Command {
	v := &vpnOptions{options: options}
	command := &cobra.Command{Use: "vpn", Short: "Work VPN host runtime backend", Args: cobra.NoArgs}
	command.PersistentFlags().StringVar(&v.record, "record", "", "Non-secret gateway resource record")
	command.PersistentFlags().StringVar(&v.project, "project", "", "Dedicated Google Cloud project ID")
	command.PersistentFlags().StringVar(&v.target, "gateway", defaultGatewayTarget, "Gateway Tailscale DNS name")
	command.PersistentFlags().StringVar(&v.nativeSettings, "native-settings", "", "Native gateway settings file")

	for _, operation := range []string{"up", "down", "status", "close-bootstrap"} {
		op := operation
		child := &cobra.Command{Use: op, Args: cobra.NoArgs, Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, _ []string) error {
			status, err := v.infrastructure(cmd.Context(), op)
			if err != nil {
				return err
			}
			if structured(options.format) {
				if status.Infrastructure.Provider == "" {
					return errors.New("structured gateway status needs vpn.placement remote; use forge vpn control-status for the VPN state")
				}
				gw, err := placement.GatewayContract(status)
				if err != nil {
					return err
				}
				return output.Encode(cmd.OutOrStdout(), options.format, gw)
			}
			for _, line := range status.Report {
				if _, err := fmt.Fprintln(cmd.OutOrStdout(), line); err != nil {
					return err
				}
			}
			if status.Health != nil {
				if err := printHealth(cmd.OutOrStdout(), status.Health); err != nil {
					return err
				}
			}
			if op != "status" {
				return nil
			}
			name, err := placement.Parse(v.options.config.VPN.Placement)
			if err != nil {
				return err
			}
			steps, err := v.setupSteps(cmd.ErrOrStderr(), name)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "setup:")
			return runSteps(cmd.Context(), cmd.OutOrStdout(), steps, false)
		}}
		command.AddCommand(child)
	}

	command.AddCommand(v.installCommand(), v.useCommand(), v.clientCommand(), v.boatCommand(), v.nativeCommand(), v.setupPrivilegedCommand())
	for _, action := range []string{"disconnect", "control-status"} {
		command.AddCommand(v.controlCommand(action))
	}
	return command
}

func (v *vpnOptions) setupPrivilegedCommand() *cobra.Command {
	return &cobra.Command{Use: "setup-privileged SUBJECT", Hidden: true, Args: cobra.ExactArgs(1), Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, args []string) error {
		name, err := placement.Parse(v.options.config.VPN.Placement)
		if err != nil {
			return err
		}
		steps, err := v.setupSteps(cmd.ErrOrStderr(), name)
		if err != nil {
			return err
		}
		for _, step := range steps {
			if setupSubject(step.name) != args[0] || step.root == nil || step.fix == nil {
				continue
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "… %s: running it here with sudo\n", step.name)
			return step.fix(cmd.Context())
		}
		return fmt.Errorf("no setup step of the %s placement needs root for %s", name, args[0])
	}}
}

func (v *vpnOptions) gateway() (placement.Gateway, error) {
	name, err := placement.Parse(v.options.config.VPN.Placement)
	if err != nil {
		return nil, err
	}
	return v.gatewayFor(name)
}

func (v *vpnOptions) gatewayFor(name placement.Name) (placement.Gateway, error) {
	switch name {
	case placement.Native:
		settings, _, err := v.loadNativeSettings()
		if err != nil {
			return nil, fmt.Errorf("the native gateway's settings: %w; write them with forge vpn native profile", err)
		}
		locate := func() (string, error) {
			settings, _, err := v.loadNativeSettings()
			return settings.ControlSocket(), err
		}
		return placement.NativeGateway{Socket: settings.ControlSocket(), Locate: locate, Start: v.startNativeAgent}, nil
	case placement.Local:
		return nil, placement.Unavailable(name)
	case placement.Remote:
	}
	return placement.RemoteGateway{Target: v.target, Runner: runner.ExecRunner{}, Open: v.service}, nil
}

func (v *vpnOptions) loadNativeSettings() (native.Settings, string, error) {
	path := v.nativeSettings
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return native.Settings{}, "", err
		}
		path = filepath.Join(native.ProfileDir(home), "settings.json")
	}
	settings, err := native.LoadSettings(path)
	return settings, path, err
}

func (v *vpnOptions) requireRemote() error {
	gw, err := v.gateway()
	if err != nil {
		return err
	}
	if gw.Placement() != placement.Remote {
		return fmt.Errorf("this command needs vpn.placement remote, not %s", gw.Placement())
	}
	return nil
}

func (v *vpnOptions) infrastructure(ctx context.Context, operation string) (placement.Status, error) {
	gw, err := v.gateway()
	if err != nil {
		return placement.Status{}, err
	}
	switch operation {
	case "up":
		return gw.Up(ctx)
	case "down":
		return gw.Down(ctx)
	case "close-bootstrap":
		if err := v.requireRemote(); err != nil {
			return placement.Status{}, err
		}
		service, unlock, err := v.service(ctx)
		if err != nil {
			return placement.Status{}, err
		}
		defer unlock()
		if err := service.CloseBootstrap(ctx); err != nil {
			return placement.Status{}, err
		}
		status, err := service.Status(ctx)
		return placement.RemoteStatus(status), err
	}
	return gw.Status(ctx)
}

func (v *vpnOptions) service(ctx context.Context) (*gcp.Service, func(), error) {
	path := v.record
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, nil, err
		}
		path = filepath.Join(home, ".config", "somewhere", "work-vpn", "gcp.json")
	}
	unlock, err := gcp.Lock(ctx, path, time.Minute)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := gcp.Load(path)
	if errors.Is(err, os.ErrNotExist) && v.project != "" {
		cfg = gcp.DefaultConfig(v.project)
		err = gcp.Save(path, cfg)
	}
	if err != nil {
		unlock()
		return nil, nil, fmt.Errorf("load gateway record: %w; provide --project for the first command", err)
	}
	if v.project != "" && cfg.Project != v.project {
		unlock()
		return nil, nil, errors.New("--project conflicts with the saved gateway record; use a different --record for a different gateway")
	}
	return &gcp.Service{Runner: runner.ExecRunner{}, Config: cfg, RecordPath: path}, unlock, nil
}

func (v *vpnOptions) installCommand() *cobra.Command {
	var profile, binary string
	cfg := workvpn.Config{}
	command := &cobra.Command{Use: "install", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		bundle, err := workvpn.ReadBundle(profile, cfg)
		if err != nil {
			return err
		}
		defer func() {
			for _, data := range bundle.Files {
				clear(data)
			}
		}()
		service, unlock, err := v.service(cmd.Context())
		if err != nil {
			return err
		}
		defer unlock()
		state, err := service.Bootstrap(cmd.Context(), binary, bundle)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Gateway installed. Tailscale state: %v\n", state["BackendState"]); err != nil {
			return err
		}
		if url, ok := state["AuthURL"].(string); ok && url != "" {
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Complete Tailscale enrolment: %s\n", url)
		}
		return err
	}}
	command.Flags().StringVar(&profile, "profile-dir", "", "Private Viscosity profile directory")
	command.Flags().StringVar(&binary, "daemon-binary", "", "Linux amd64 sw-vpnd binary")
	command.Flags().StringVar(&cfg.Username, "username", "", "Work VPN username")
	command.Flags().StringSliceVar(&cfg.Routes, "route", nil, "Explicit work IPv4 CIDRs")
	command.Flags().StringVar(&cfg.DNSServer, "dns-server", "", "VPN DNS upstream IPv4 address")
	command.Flags().StringSliceVar(&cfg.DNSDomains, "dns-domain", nil, "Work DNS suffixes")
	command.Flags().StringSliceVar(&cfg.ProxyDomains, "proxy-domain", nil, "Proxy domains")
	return command
}

func (v *vpnOptions) controlCommand(action string) *cobra.Command {
	var bootstrap bool
	command := &cobra.Command{Use: action, Args: cobra.NoArgs, Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, _ []string) error {
		operation := action
		if action == "control-status" {
			operation = "status"
		}
		run := func(call workvpn.Control) error {
			response, err := call(cmd.Context(), workvpn.Request{Protocol: workvpn.Protocol, Action: operation})
			if err == nil && response.Error != "" {
				err = errors.New(response.Error)
			}
			if err != nil {
				return err
			}
			var status contract.VPNStatus
			status, err = workvpn.VPNStatusContract(response.Status)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(status)
		}
		if bootstrap {
			if err := v.requireRemote(); err != nil {
				return err
			}
			service, unlock, err := v.service(cmd.Context())
			if err != nil {
				return err
			}
			defer unlock()
			return service.WithBootstrapControl(cmd.Context(), run)
		}
		gw, err := v.gateway()
		if err != nil {
			return err
		}
		return run(gw.Control)
	}}
	command.Flags().BoolVar(&bootstrap, "bootstrap-iap", false, "Use temporary authenticated IAP")
	return command
}

func (v *vpnOptions) useCommand() *cobra.Command {
	return &cobra.Command{Use: "use remote|native", Args: cobra.ExactArgs(1), Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, args []string) error {
		target, err := placement.Parse(args[0])
		if err != nil {
			return err
		}
		current, err := placement.Parse(v.options.config.VPN.Placement)
		if err != nil {
			return err
		}
		out := cmd.OutOrStdout()
		if current != target {
			if old, err := v.gatewayFor(current); err == nil {
				ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
				_, err := old.Control(ctx, workvpn.Request{Protocol: workvpn.Protocol, Action: "disconnect"})
				cancel()
				if err == nil {
					_, _ = fmt.Fprintf(out, "✓ disconnected the %s gateway's work VPN\n", current)
				}
			}
		}
		steps, err := v.setupSteps(cmd.ErrOrStderr(), target)
		if err != nil {
			return err
		}
		if err := runSteps(cmd.Context(), out, steps, true); err != nil {
			return err
		}
		if current == placement.Native && target != placement.Native {
			if agent, err := nativeAgent("", ""); err == nil && agent.remove(cmd.Context()) == nil {
				_, _ = fmt.Fprintln(out, "✓ stopped the native gateway; its tailnet node is deleted")
			}
		}
		if current == placement.Remote && target != placement.Remote {
			_, _ = fmt.Fprintln(out, "The cloud gateway machine keeps running without a VPN session; forge vpn down stops it.")
		}
		_, err = fmt.Fprintf(out, "Now using the %s gateway. Connect with forge vpn connect.\n", target)
		return err
	}}
}

func (v *vpnOptions) gatewayAddress(ctx context.Context) (netip.Addr, error) {
	result, err := runner.ExecRunner{}.Run(ctx, runner.Command{Name: "tailscale", Args: []string{"ip", "-4", v.target}})
	if err != nil {
		return netip.Addr{}, errors.New("cannot find the gateway's Tailscale address; check that Tailscale is running") //nolint:gocritic // debt(cause): drops tailscale ip error
	}
	return netip.ParseAddr(strings.TrimSpace(string(result.Stdout)))
}

func (v *vpnOptions) clientCommand() *cobra.Command {
	command := &cobra.Command{Use: "client", Args: cobra.NoArgs}
	var suffixes []string
	var remove bool
	guard := &cobra.Command{Use: "guard", Args: cobra.NoArgs, Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, _ []string) error {
		if runtime.GOOS != "darwin" {
			return errors.New("resolver guards use macOS /etc/resolver; see the runbook for other clients")
		}
		ctx := cmd.Context()
		var rules workvpn.Rules
		if len(suffixes) == 0 {
			gw, err := v.gateway()
			if err != nil {
				return err
			}
			rules, err = gw.Rules(ctx)
			if err != nil {
				return err
			}
		} else if gw, err := v.gatewayAddress(ctx); err == nil {
			rules.DNSAddress = gw.String()
		} else {
			return err
		}
		files, err := guardFilesForScope(rules, suffixes, v.guardScope())
		if err != nil {
			return err
		}
		if len(files) == 0 {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "Resolver guards are disabled (vpn.guards=off).")
			return err
		}
		return writeGuards(ctx, cmd.OutOrStdout(), cmd.ErrOrStderr(), files, rules.DNSAddress, remove)
	}}
	guard.Flags().StringSliceVar(&suffixes, "suffix", nil, "Suffixes to guard")
	guard.Flags().BoolVar(&remove, "remove", false, "Remove Forge's resolver files instead")
	command.AddCommand(guard)
	return command
}
