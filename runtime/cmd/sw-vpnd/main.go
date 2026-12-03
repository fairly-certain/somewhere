package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

func main() { os.Exit(runMain()) }

func runMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func run(ctx context.Context, args []string) error {
	usage := errors.New("usage: sw-vpnd version|events|serve|native [SETTINGS]|multi [FLAGS]|netns-bridge [FLAGS]|request|install|policy|enrol|proxy|reconfigure|health|web|rules [replace | add|remove|exclude|unexclude NAME]|web-pair NAME|web-devices|web-revoke ID|web-alerts enable|disable|test")
	arity := map[string]int{"native": -1, "multi": -1, "netns-bridge": -1, "rules": -1, "web-pair": 2, "web-revoke": 2, "web-alerts": 2}
	if len(args) == 0 || (arity[args[0]] == 0 && len(args) != 1) || (arity[args[0]] > 0 && len(args) != arity[args[0]]) || (arity[args[0]] < 0 && args[0] != "multi" && args[0] != "netns-bridge" && len(args) > 3) {
		return usage
	}
	if strings.HasPrefix(args[0], "web-") {
		return webAdmin(ctx, args)
	}
	switch args[0] {
	case "multi":
		return runMulti(ctx, args[1:])
	case "netns-bridge":
		return runNetnsBridge(ctx, args[1:])
	case "native":
		return runNative(ctx, args[1:])
	case "events":
		return workvpn.Events(ctx, os.Stdout)
	case "version":
		return json.NewEncoder(os.Stdout).Encode(workvpn.BuildContract(version.CurrentBuild()))
	case "request":
		var request workvpn.Request
		if err := json.NewDecoder(io.LimitReader(os.Stdin, 4096)).Decode(&request); err != nil {
			return errors.New("invalid control request") //nolint:gocritic // debt(cause): drops the control request's JSON decode error
		}
		response, err := workvpn.Call(ctx, request)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(response)
	case "install":
		var bundle workvpn.Bundle
		if err := json.NewDecoder(io.LimitReader(os.Stdin, 8<<20)).Decode(&bundle); err != nil {
			return errors.New("invalid private installation bundle") //nolint:gocritic // debt(cause): drops the private bundle's decode error; a JSON error holds no value
		}
		return workvpn.Install(ctx, bundle)
	case "policy", "serve", "enrol", "proxy", "reconfigure", "rules", "health", "web":
		c, err := workvpn.LoadConfig()
		if err != nil {
			return err
		}
		switch args[0] {
		case "proxy":
			return workvpn.ServeHostnames(ctx, c)
		case "reconfigure":
			return workvpn.Reconfigure(ctx, c)
		case "rules":
			return rules(ctx, c, args[1:])
		case "health", "web":
			upstream, err := workvpn.UpstreamFor(c)
			if err != nil {
				return err
			}
			health := func(ctx context.Context) workvpn.Health {
				return workvpn.CheckHealth(ctx, runner.ExecRunner{}, c, upstream.LookupA)
			}
			if args[0] == "web" {
				return workvpn.ServeWeb(ctx, c, health)
			}
			return json.NewEncoder(os.Stdout).Encode(health(ctx))
		}
		if args[0] == "enrol" {
			state, err := workvpn.EnsureTailnet(ctx, runner.ExecRunner{}, c)
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(state)
		}
		if args[0] == "policy" {
			return workvpn.ApplyPolicy(ctx, runner.ExecRunner{}, c)
		}
		return workvpn.Serve(ctx, c)
	default:
		return usage
	}
}

// rules lists or edits hostname rules, then applies them without restarting OpenVPN.
func rules(ctx context.Context, c workvpn.Config, args []string) error {
	var updated workvpn.Config
	var err error
	switch {
	case len(args) == 1 && args[0] == "replace":
		var desired workvpn.DesiredRules
		decoder := json.NewDecoder(io.LimitReader(os.Stdin, 64<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&desired); err != nil {
			return errors.New("invalid desired rules") //nolint:gocritic // debt(cause): drops the desired rules' decode error
		}
		updated, err = workvpn.ReplaceRules(c, desired)
	case len(args) == 2:
		updated, err = workvpn.EditRules(c, args[0], args[1])
	case len(args) != 0:
		return errors.New("usage: sw-vpnd rules [replace | add|remove|exclude|unexclude NAME]")
	}
	if len(args) > 0 {
		if err != nil {
			return err
		}
		if host, err := workvpn.RemoteHost(); err == nil {
			updated, _ = workvpn.ProtectEndpoint(updated, host)
		}
		if err := workvpn.Reconfigure(ctx, updated); err != nil {
			return err
		}
		c = updated
	}
	view := c.Rules()
	if addr, err := workvpn.TailnetAddress(); err == nil {
		view.DNSAddress = addr.String()
	}
	return json.NewEncoder(os.Stdout).Encode(view)
}

// webAdmin manages paired controller devices and alerts. Output goes only to the
// operator's terminal through Tailscale SSH.
func webAdmin(ctx context.Context, args []string) error {
	store := workvpn.WebStore{Path: workvpn.WebStateFile}
	out := json.NewEncoder(os.Stdout)
	switch args[0] {
	case "web-pair":
		code, err := store.StartPairing(args[1], time.Now())
		if err != nil {
			return err
		}
		return out.Encode(map[string]string{"code": code, "expires_in": "10m"})
	case "web-devices":
		devices, err := store.Devices()
		if err != nil {
			return err
		}
		return out.Encode(devices)
	case "web-revoke":
		if err := store.Revoke(args[1]); err != nil {
			return err
		}
		return out.Encode(map[string]string{"revoked": args[1]})
	case "web-alerts":
		switch args[1] {
		case "enable", "disable":
			topic, err := store.SetAlerts(args[1] == "enable")
			if err != nil {
				return err
			}
			return out.Encode(map[string]string{"ntfy_topic": topic})
		case "test":
			state, err := store.Read()
			if err != nil {
				return err
			}
			if state.NtfyTopic == "" {
				return errors.New("alerts are disabled; run forge vpn web alerts enable")
			}
			if err := workvpn.SendNtfy(ctx, state.NtfyTopic, "Test alert from the work VPN gateway."); err != nil {
				return err
			}
			return out.Encode(map[string]string{"sent": "test"})
		}
	}
	return errors.New("unknown web controller operation")
}
