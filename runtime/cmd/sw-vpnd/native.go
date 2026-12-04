package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/native"
)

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
	api, err := workvpn.LoadNativeOAuthClient(ctx, run)
	if errors.Is(err, workvpn.ErrNoNativeOAuth) {
		_, _ = fmt.Fprintln(os.Stderr, err.Error()+"; joining with TS_AUTHKEY or a login URL instead")
		return native.Serve(ctx, settings, options, os.Stdout)
	}
	if err != nil {
		return err
	}
	if err := workvpn.DeleteNativeNodes(ctx, os.Stderr, api, settings.Hostname, false); err != nil {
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
	if api, err = workvpn.LoadNativeOAuthClient(cleanup, run); err != nil {
		return errors.Join(serveErr, err)
	}
	return errors.Join(serveErr, workvpn.DeleteNativeNodes(cleanup, os.Stderr, api, settings.Hostname, true))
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
