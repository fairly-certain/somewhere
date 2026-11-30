package runtimecli

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/helper"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/native"
	"github.com/spf13/cobra"
)

// The native gateway's OAuth client creates ephemeral tag:forge-native keys and deletes
// the gateway's own node. Like the Boat client, it lives in the login Keychain.
const nativeOAuthService = "forge-vpn-native-oauth"

var errNoNativeOAuth = errors.New("no Tailscale OAuth client in the Keychain; run forge vpn native oauth")

// nativeCommand runs the native placement: the gateway as a process on this computer,
// with its own tailnet node. See docs/vpn/work-vpn-gateway.md.
func (v *vpnOptions) nativeCommand() *cobra.Command {
	command := &cobra.Command{Use: "native", Short: "Run the native work VPN gateway on this computer", Hidden: true, Args: cobra.NoArgs}
	run := runner.Runner(runner.ExecRunner{})
	skip := map[string]string{skipConfigAnnotation: "true"}

	oauth := &cobra.Command{Use: "oauth", Short: "Store the Tailscale OAuth client that creates tag:forge-native keys and deletes the gateway's node", Args: cobra.NoArgs, Annotations: skip, RunE: func(cmd *cobra.Command, _ []string) error {
		id, err := readVPNTTY(cmd, "OAuth client ID: ", false)
		if err != nil {
			return err
		}
		secret, err := readVPNTTY(cmd, "OAuth client secret: ", true)
		if err != nil {
			return err
		}
		if err := storeOAuthClient(cmd.Context(), run, nativeOAuthService, "Forge work VPN native gateway OAuth client", id, secret); err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "Stored in the login Keychain as "+nativeOAuthService+".")
		return err
	}}

	serve := &cobra.Command{Use: "run [SETTINGS]", Short: "Run the gateway until interrupted; forge vpn connect then connects it. With an OAuth client, join as tag:forge-native and delete the node on exit", Args: cobra.MaximumNArgs(1), Annotations: skip, RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 1 {
			v.nativeSettings = args[0]
		}
		settings, path, err := v.loadNativeSettings()
		if err != nil {
			return err
		}
		// Codes arrive through the control socket from forge vpn connect or the Mac app.
		options := native.Options{Log: cmd.ErrOrStderr(), SettingsPath: path}
		api, err := loadNativeOAuthClient(cmd.Context(), run, errNoNativeOAuth)
		if errors.Is(err, errNoNativeOAuth) {
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), err.Error()+"; joining with TS_AUTHKEY or a login URL instead")
			return native.Serve(cmd.Context(), settings, options, cmd.OutOrStdout())
		}
		if err != nil {
			return err
		}
		// A node left by a crash would push the new one to a suffixed name.
		if err := deleteNativeNodes(cmd.Context(), cmd.ErrOrStderr(), api, settings.Hostname, false); err != nil {
			return err
		}
		key, err := api.NativeAuthKey(cmd.Context(), settings.Hostname)
		if err != nil {
			return err
		}
		options.AuthKey = string(key)
		serveErr := native.Serve(cmd.Context(), settings, options, cmd.OutOrStdout())
		// Interrupting the run cancels its context, and a long run outlives the hour-long
		// access token, so the cleanup logs in again on a context of its own.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(cmd.Context()), 30*time.Second)
		defer cancel()
		if api, err = loadNativeOAuthClient(cleanup, run, errNoNativeOAuth); err != nil {
			return errors.Join(serveErr, err)
		}
		return errors.Join(serveErr, deleteNativeNodes(cleanup, cmd.ErrOrStderr(), api, settings.Hostname, true))
	}}

	command.AddCommand(oauth, serve, helperCommand(), v.nativeProfileCommand(), v.nativeAgentCommand())
	return command
}

// helperCommand sends one command to the root helper and prints its state as JSON.
func helperCommand() *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "helper", Short: "Drive the root helper that runs OpenVPN and the tunnel routes", Args: cobra.NoArgs}
	command.PersistentFlags().StringVar(&socket, "socket", helper.DefaultSocket, "The helper's socket")
	for name, short := range map[string]string{
		helper.CommandStatus: "Show whether OpenVPN runs, and on which utun",
		helper.CommandStart:  "Start OpenVPN on a free utun; it waits on its management socket for the code",
		helper.CommandStop:   "Stop OpenVPN; its utun and routes go with it",
		helper.CommandRoutes: "Add the configured scoped routes on the tunnel once it has an address",
	} {
		command.AddCommand(&cobra.Command{Use: name, Short: short, Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
			state, err := helper.Call(cmd.Context(), socket, name)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(state)
		}})
	}
	return command
}

// deleteNativeNodes deletes the gateway's tag:forge-native nodes. Before a run it
// leaves online ones alone, so it never cuts off a gateway that is still serving.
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

// nativeProfileCommand copies the cloud gateway's checked profile to this Mac for the
// root helper. The files pass through memory over Tailscale SSH and are never printed.
func (v *vpnOptions) nativeProfileCommand() *cobra.Command {
	var installDir string
	command := &cobra.Command{Use: "profile DIR", Short: "Copy the cloud gateway's profile and write the helper's configuration and native settings into DIR", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		dir, err := filepath.Abs(args[0])
		if err != nil {
			return err
		}
		summary, err := v.copyNativeProfile(cmd.Context(), dir, installDir)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), summary)
		return err
	}}
	command.Flags().StringVar(&installDir, "install-dir", helper.InstallDir, "The root-owned folder the profile and OpenVPN will be installed in")
	return command
}

// copyNativeProfile copies the cloud gateway's checked profile into dir and writes the
// helper's configuration and the native settings beside it, for the helper in
// installDir. It returns a summary.
func (v *vpnOptions) copyNativeProfile(ctx context.Context, dir, installDir string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	target := v.remoteTarget()
	result, err := runner.ExecRunner{}.Run(ctx, runner.Command{Name: "tailscale", Args: append([]string{"ssh", "root@" + target, "tar", "-C", workvpn.Directory, "-cf", "-"}, native.ProfileFiles...)})
	if err != nil {
		return "", fmt.Errorf("copy the profile from %s, which must be running: %w", target, err)
	}
	files, err := profileArchive(result.Stdout)
	if err != nil {
		return "", err
	}
	var gateway workvpn.Config
	if err := json.Unmarshal(files["gateway.json"], &gateway); err != nil {
		return "", fmt.Errorf("the gateway's gateway.json: %w", err)
	}
	if v.options != nil && v.options.config.VPN.SyntheticPrefix != "" {
		gateway.SyntheticPrefix = v.options.config.VPN.SyntheticPrefix
	}
	conf, err := native.MacProfile(files["client.conf"], installDir)
	if err != nil {
		return "", err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	helperConfig, settings, err := native.Configs(gateway, installDir, native.StateDir(home), os.Getuid())
	if err != nil {
		return "", err
	}
	if v.options != nil {
		applyVPNConfigToNativeSettings(v.options.config.VPN, &settings)
	}
	helperJSON, err := json.MarshalIndent(helperConfig, "", "  ")
	if err != nil {
		return "", err
	}
	settingsJSON, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return "", err
	}
	outputs := map[string][]byte{"client.conf": conf, "helper.json": append(helperJSON, '\n'), "settings.json": append(settingsJSON, '\n')}
	for _, name := range []string{"ca.crt", "cert.crt", "key.key", "ta.key"} {
		outputs[name] = files[name]
	}
	for name, data := range outputs {
		if err := atomicfile.Write(filepath.Join(dir, name), data, 0o600, 0o700); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("Wrote the profile, helper.json and settings.json to %s, mode 0600.\nThe helper expects them in %s; %d work routes; synthetic prefix %s.", dir, installDir, len(helperConfig.Routes), settings.Gateway.SyntheticPrefix), nil
}

// profileArchive reads the gateway's tar stream, accepting only the expected regular files.
func profileArchive(data []byte) (map[string][]byte, error) {
	files := map[string][]byte{}
	reader := tar.NewReader(bytes.NewReader(data))
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the gateway's profile archive: %w", err)
		}
		if header.Typeflag != tar.TypeReg || !slices.Contains(native.ProfileFiles, header.Name) || header.Size > 1<<20 {
			return nil, fmt.Errorf("unexpected entry %q in the gateway's profile archive", header.Name)
		}
		body, err := io.ReadAll(io.LimitReader(reader, 1<<20))
		if err != nil {
			return nil, err
		}
		files[header.Name] = body
	}
	for _, name := range native.ProfileFiles {
		if len(files[name]) == 0 {
			return nil, fmt.Errorf("the gateway's profile has no %s", name)
		}
	}
	return files, nil
}

const nativeAgentLabel = "dev.fairlycertain.somewhere.vpn-native"

// nativeAgentCommand keeps forge vpn native run going as a per-user LaunchAgent, so the
// gateway starts at login and after a crash. It needs no root; the root helper is
// started separately.
func (v *vpnOptions) nativeAgentCommand() *cobra.Command {
	var uninstall bool
	command := &cobra.Command{Use: "agent [SETTINGS]", Short: "Keep the native gateway running at login as a LaunchAgent; --uninstall removes it", Args: cobra.MaximumNArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		agent := launchAgent{Label: nativeAgentLabel, Log: "forge-vpn-native.log", Throttle: 30 * time.Second}
		if uninstall {
			if err := agent.remove(cmd.Context()); err != nil {
				return err
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "Removed the native gateway agent; the gateway stopped and its tailnet node was deleted.")
			return err
		}
		if len(args) == 1 {
			v.nativeSettings = args[0]
		}
		logPath, err := v.installNativeAgent(cmd.Context())
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "The native gateway now runs at login and restarts if it stops; it logs to %s.\nStart the root helper, then connect with forge vpn connect.\n", logPath)
		return err
	}}
	command.Flags().BoolVar(&uninstall, "uninstall", false, "Stop the gateway and remove its LaunchAgent")
	return command
}

// nativeAgent is the gateway's LaunchAgent, running sw-vpnd native with settings when
// sw-vpnd is beside the binary or on PATH, falling back to forge vpn native run.
func nativeAgent(forge, settings string) (launchAgent, error) {
	if vpnd := companion("sw-vpnd"); vpnd != "" {
		return launchAgent{Label: nativeAgentLabel, Log: "forge-vpn-native.log", Throttle: 30 * time.Second,
			Args: []string{vpnd, "native", settings}}, nil
	}
	if vpnd := companion("sw-vpnd"); vpnd != "" {
		return launchAgent{Label: nativeAgentLabel, Log: "forge-vpn-native.log", Throttle: 30 * time.Second,
			Args: []string{vpnd, "native", settings}}, nil
	}
	binary := forge
	if binary == "" {
		var err error
		if binary, err = os.Executable(); err != nil {
			return launchAgent{}, err
		}
	}
	return launchAgent{Label: nativeAgentLabel, Log: "forge-vpn-native.log", Throttle: 30 * time.Second,
		Args: []string{binary, "vpn", "native", "run", settings}}, nil
}

// installNativeAgent installs and starts the gateway's LaunchAgent for the settings
// file, and returns its log path.
func (v *vpnOptions) installNativeAgent(ctx context.Context) (string, error) {
	_, path, err := v.loadNativeSettings()
	if err != nil {
		return "", err
	}
	if path, err = filepath.Abs(path); err != nil {
		return "", err
	}
	agent, err := nativeAgent(v.forge, path)
	if err != nil {
		return "", err
	}
	logPath, err := agent.install(ctx)
	if err != nil {
		return "", fmt.Errorf("launchctl could not start the native gateway agent: %w", err)
	}
	return logPath, nil
}

// startNativeAgent starts the gateway's LaunchAgent if it is installed but not running.
func (v *vpnOptions) startNativeAgent(ctx context.Context) error {
	domain := fmt.Sprintf("gui/%d/%s", os.Getuid(), nativeAgentLabel)
	if _, err := (runner.ExecRunner{}).Run(ctx, runner.Command{Name: "launchctl", Args: []string{"kickstart", domain}, DiscardOutput: true}); err != nil {
		return errors.New("the native gateway is not installed; run forge vpn setup") //nolint:gocritic // debt(cause): drops the launchctl kickstart error
	}
	return nil
}

// applyVPNConfigToNativeSettings copies tailnet_share and local_dns_addr from forge.yaml
// into native gateway settings.json.
func applyVPNConfigToNativeSettings(cfg config.VPN, settings *native.Settings) {
	if !cfg.TailnetShare {
		disabled := false
		settings.TailnetShare = &disabled
	}
	if strings.TrimSpace(cfg.LocalDNSAddr) != "" {
		settings.LocalDNSAddr = strings.TrimSpace(cfg.LocalDNSAddr)
	}
}

// shareOnTailnet reports whether native mode shares over Tailscale (true unless
// forge.yaml sets vpn.tailnet_share: false or settings.json sets tailnet_share: false).
func (v *vpnOptions) shareOnTailnet() bool {
	if settings, _, err := v.loadNativeSettings(); err == nil && settings.TailnetShare != nil {
		return *settings.TailnetShare
	}
	if v.options != nil {
		return v.options.config.VPN.TailnetShare
	}
	return true
}
