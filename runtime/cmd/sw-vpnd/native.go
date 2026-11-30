package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/native"
)

const (
	nativeOAuthService = "forge-vpn-native-oauth"
	oauthAccount       = "oauth-client"
	tailscaleAPIBase   = "https://api.tailscale.com"
)

var errNoNativeOAuth = errors.New("no Tailscale OAuth client in the Keychain; run forge vpn native oauth")

// runNative runs the native work VPN gateway directly from sw-vpnd (decision 8 of
// provisioning-on-verbs.md), replacing `forge vpn native run` in the LaunchAgent.
func runNative(ctx context.Context, args []string) error {
	if len(args) > 1 {
		return errors.New("usage: sw-vpnd native [SETTINGS]")
	}
	path, err := nativeSettingsPath(args)
	if err != nil {
		return err
	}
	settings, err := native.LoadSettings(path)
	if err != nil {
		return err
	}
	run := runner.Runner(runner.ExecRunner{})
	options := native.Options{Log: os.Stderr, SettingsPath: path}
	api, err := loadNativeOAuthClient(ctx, run)
	if errors.Is(err, errNoNativeOAuth) {
		_, _ = fmt.Fprintln(os.Stderr, err.Error()+"; joining with TS_AUTHKEY or a login URL instead")
		return native.Serve(ctx, settings, options, os.Stdout)
	}
	if err != nil {
		return err
	}
	if err := deleteNativeNodes(ctx, os.Stderr, api, settings.Hostname, false); err != nil {
		return err
	}
	key, err := api.NativeAuthKey(ctx, settings.Hostname)
	if err != nil {
		return err
	}
	options.AuthKey = string(key)
	serveErr := native.Serve(ctx, settings, options, os.Stdout)
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if api, err = loadNativeOAuthClient(cleanup, run); err != nil {
		return errors.Join(serveErr, err)
	}
	return errors.Join(serveErr, deleteNativeNodes(cleanup, os.Stderr, api, settings.Hostname, true))
}

func nativeSettingsPath(args []string) (string, error) {
	if len(args) == 1 && args[0] != "" {
		return args[0], nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(native.ProfileDir(home), "settings.json"), nil
}

func loadNativeOAuthClient(ctx context.Context, run runner.Runner) (*workvpn.TailscaleAPI, error) {
	result, err := run.Run(ctx, runner.Command{
		Name: "security",
		Args: []string{"find-generic-password", "-s", nativeOAuthService, "-a", oauthAccount, "-w"},
	})
	id, secret, found := strings.Cut(strings.TrimSpace(string(result.Stdout)), ":")
	if err != nil || !found || !workvpn.ValidOAuthClient(id, secret) {
		return nil, errNoNativeOAuth
	}
	return workvpn.NewTailscaleAPI(ctx, tailscaleAPIBase, &http.Client{Timeout: 30 * time.Second}, id, secret)
}

func deleteNativeNodes(ctx context.Context, log io.Writer, api *workvpn.TailscaleAPI, hostname string, includeOnline bool) error {
	devices, err := api.Devices(ctx)
	if err != nil {
		return err
	}
	var deleted []string
	for _, d := range devices {
		if !d.NativeGateway(hostname) {
			continue
		}
		if d.Connected && !includeOnline {
			return fmt.Errorf("%s is already online; stop that gateway first", d.Label())
		}
		if err := api.DeleteNativeDevice(ctx, d, hostname); err != nil {
			return err
		}
		deleted = append(deleted, d.Label())
	}
	if len(deleted) > 0 {
		_, _ = fmt.Fprintln(log, "deleted tailnet nodes: "+strings.Join(deleted, ", "))
	}
	return nil
}
