package runtimecli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/spf13/cobra"
)

const (
	boatKeyService   = "forge-vpn-boat"
	boatKeyAccount   = "tag:forge-boat"
	boatGuestPath    = "/usr/local/sbin/forge-boat-vpn"
	boatOAuthService = "forge-vpn-boat-oauth"
)

var errNoOAuth = errors.New("no Tailscale OAuth client in the Keychain; run forge vpn boat oauth")

type boatClient struct{ run runner.Runner }

func (b boatClient) ssh(ctx context.Context, id string, stdin io.Reader, args ...string) ([]byte, error) {
	line, err := runner.CommandLine(runner.Command{Name: "sudo", Args: args})
	if err != nil {
		return nil, err
	}
	result, err := b.run.Run(ctx, runner.Command{Name: "boat", Args: []string{"--no-update", "ssh", id, "--", line}, Stdin: stdin})
	if err != nil {
		lines := strings.Split(strings.TrimSpace(string(result.Stderr)), "\n")
		return nil, fmt.Errorf("sandbox %s: %s", id, lines[len(lines)-1]) //nolint:gocritic // debt(cause): keeps boat's last stderr line
	}
	return result.Stdout, nil
}

func (b boatClient) installGuest(ctx context.Context, id string) error {
	script := `umask 022; t=$(mktemp ` + boatGuestPath + `.XXXXXX); cat > "$t"; chmod 0755 "$t"; mv -f "$t" ` + boatGuestPath
	_, err := b.ssh(ctx, id, bytes.NewReader(workvpn.BoatGuestScript), "sh", "-c", script)
	return err
}

func (b boatClient) authKey(ctx context.Context) ([]byte, error) {
	result, err := b.run.Run(ctx, runner.Command{Name: "security", Args: []string{"find-generic-password", "-s", boatKeyService, "-a", boatKeyAccount, "-w"}})
	key := bytes.TrimSpace(result.Stdout)
	if err != nil || !workvpn.ValidAuthKey(string(key)) {
		return nil, errors.New("no Boat auth key in the Keychain; run forge vpn boat key")
	}
	return key, nil
}

func (b boatClient) storeKey(ctx context.Context, key string) error {
	if !workvpn.ValidAuthKey(key) {
		return errors.New("this is not a Tailscale auth key (tskey-auth-...)")
	}
	line := fmt.Sprintf("add-generic-password -U -s %s -a %s -l %q -w %s\n", boatKeyService, boatKeyAccount, "Forge work VPN Boat auth key", key)
	if _, err := b.run.Run(ctx, runner.Command{Name: "security", Args: []string{"-i"}, Stdin: strings.NewReader(line), DiscardOutput: true}); err != nil {
		return errors.New("the Keychain did not accept the key") //nolint:gocritic // debt(cause): secret goes on stdin
	}
	return nil
}

func (b boatClient) storeOAuth(ctx context.Context, id, secret string) error {
	return storeOAuthClient(ctx, b.run, boatOAuthService, "Forge work VPN Boat OAuth client", id, secret)
}

func (b boatClient) api(ctx context.Context) (*workvpn.TailscaleAPI, error) {
	return workvpn.LoadOAuthClient(ctx, b.run, boatOAuthService, errNoOAuth)
}

func (b boatClient) sandboxes(ctx context.Context) (map[string]bool, error) {
	result, err := b.run.Run(ctx, runner.Command{Name: "boat", Args: []string{"--no-update", "list", "--all", "--json"}})
	if err != nil {
		return nil, errors.New("boat list failed") //nolint:gocritic // debt(cause): drops boat list run error
	}
	var list struct {
		PageInfo struct {
			HasMore bool `json:"hasMore"`
		} `json:"pageInfo"`
		Sandboxes []struct {
			ID string `json:"id"`
		} `json:"sandboxes"`
	}
	if err := json.Unmarshal(result.Stdout, &list); err != nil {
		return nil, errors.New("boat list returned invalid JSON") //nolint:gocritic // debt(cause): drops boat list JSON error
	}
	if list.PageInfo.HasMore {
		return nil, errors.New("boat list has more pages than Forge reads; prune by hand")
	}
	ids := map[string]bool{}
	for _, s := range list.Sandboxes {
		ids[s.ID] = true
	}
	return ids, nil
}

func (b boatClient) prune(ctx context.Context, api *workvpn.TailscaleAPI, dryRun bool) ([]string, error) {
	sandboxes, err := b.sandboxes(ctx)
	if err != nil {
		return nil, err
	}
	devices, err := api.Devices(ctx)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, d := range workvpn.StaleBoatDevices(devices, sandboxes, time.Now()) {
		if !dryRun {
			if err := api.DeleteBoatDevice(ctx, d); err != nil {
				return names, err
			}
		}
		names = append(names, d.Label())
	}
	return names, nil
}

func deleteSandboxDevices(ctx context.Context, api *workvpn.TailscaleAPI, id, keep string) ([]string, error) {
	devices, err := api.Devices(ctx)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, d := range devices {
		if owner, ok := d.BoatSandbox(); ok && owner == id && d.NodeID != keep {
			if err := api.DeleteBoatDevice(ctx, d); err != nil {
				return names, err
			}
			names = append(names, d.Label())
		}
	}
	return names, nil
}

func (v *vpnOptions) boatCommand() *cobra.Command {
	command := &cobra.Command{Use: "boat", Short: "Join Boat sandboxes to the tailnet", Args: cobra.NoArgs}
	client := boatClient{run: runner.ExecRunner{}}
	sandbox := func(args []string) (string, error) {
		if !workvpn.ValidBoatID(args[0]) {
			return "", errors.New("give a Boat sandbox ID such as bx_example1")
		}
		return args[0], nil
	}
	skip := map[string]string{skipConfigAnnotation: "true"}

	var oauthClientID string
	var oauthStdin bool
	oauth := &cobra.Command{Use: "oauth", Args: cobra.NoArgs, Annotations: skip, RunE: func(cmd *cobra.Command, _ []string) error {
		id := oauthClientID
		var secret string
		var err error
		if oauthStdin {
			data, readErr := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 4096))
			if readErr != nil {
				return readErr
			}
			secret = strings.TrimSpace(string(data))
		} else {
			if id == "" {
				if id, err = readVPNTTY(cmd, "OAuth client ID: ", false); err != nil {
					return err
				}
			}
			if secret, err = readVPNTTY(cmd, "OAuth client secret: ", true); err != nil {
				return err
			}
		}
		if err := client.storeOAuth(cmd.Context(), id, secret); err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "Stored in the login Keychain as "+boatOAuthService+".")
		return err
	}}
	oauth.Flags().StringVar(&oauthClientID, "client-id", "", "OAuth client ID")
	oauth.Flags().BoolVar(&oauthStdin, "stdin", false, "Read OAuth client secret from stdin")

	var keyStdin bool
	key := &cobra.Command{Use: "key", Args: cobra.NoArgs, Annotations: skip, RunE: func(cmd *cobra.Command, _ []string) error {
		var value string
		var err error
		if keyStdin {
			data, readErr := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 4096))
			if readErr != nil {
				return readErr
			}
			value = strings.TrimSpace(string(data))
		} else if value, err = readVPNTTY(cmd, "tag:forge-boat auth key: ", true); err != nil {
			return err
		}
		if err := client.storeKey(cmd.Context(), value); err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "Stored in the login Keychain as "+boatKeyService+".")
		return err
	}}
	key.Flags().BoolVar(&keyStdin, "stdin", false, "Read auth key from stdin")

	enrol := &cobra.Command{Use: "enrol SANDBOX", Args: cobra.ExactArgs(1), Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, args []string) error {
		id, err := sandbox(args)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Minute)
		defer cancel()
		api, err := client.api(ctx)
		if err != nil && !errors.Is(err, errNoOAuth) {
			return err
		}
		var secret []byte
		if api != nil {
			if pruned, err := client.prune(ctx, api, false); err != nil {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "prune skipped: "+err.Error())
			} else if len(pruned) > 0 {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "deleted stale devices: "+strings.Join(pruned, ", "))
			}
			secret, err = api.BoatAuthKey(ctx, id)
		} else {
			secret, err = client.authKey(ctx)
		}
		if err != nil {
			return err
		}
		gw, err := v.gateway()
		if err != nil {
			return err
		}
		rules, err := gw.Rules(ctx)
		if err != nil {
			return err
		}
		suffixes := append(append([]string{}, rules.ProxyDomains...), rules.DNSDomains...)
		if rules.DNSAddress == "" || len(suffixes) == 0 {
			return errors.New("the gateway reported no DNS address or hostname rules")
		}
		if err := client.installGuest(ctx, id); err != nil {
			return err
		}
		if _, err := client.ssh(ctx, id, nil, append([]string{boatGuestPath, "install", rules.DNSAddress}, suffixes...)...); err != nil {
			return err
		}
		if before, err := client.ssh(ctx, id, nil, boatGuestPath, "status"); err == nil && api != nil &&
			(statusValue(before, "enrolled_for") != id || statusValue(before, "tailscale") != "Running") {
			if old, err := deleteSandboxDevices(ctx, api, id, ""); err != nil {
				return err
			} else if len(old) > 0 {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "deleted earlier devices: "+strings.Join(old, ", "))
			}
		}
		if _, err := client.ssh(ctx, id, bytes.NewReader(append(secret, '\n')), boatGuestPath, "enrol", workvpn.BoatHostname(id)); err != nil {
			return err
		}
		status, err := client.ssh(ctx, id, nil, boatGuestPath, "status")
		if err != nil {
			return err
		}
		if _, err := cmd.OutOrStdout().Write(status); err != nil {
			return err
		}
		if node := statusValue(status, "node"); api != nil && node != "" {
			if old, err := deleteSandboxDevices(ctx, api, id, node); err != nil {
				return err
			} else if len(old) > 0 {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "deleted earlier devices: "+strings.Join(old, ", "))
				return err
			}
		}
		return nil
	}}

	status := &cobra.Command{Use: "status SANDBOX", Args: cobra.ExactArgs(1), Annotations: skip, RunE: func(cmd *cobra.Command, args []string) error {
		id, err := sandbox(args)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), time.Minute)
		defer cancel()
		data, err := client.ssh(ctx, id, nil, boatGuestPath, "status")
		if err != nil {
			return err
		}
		_, err = cmd.OutOrStdout().Write(data)
		return err
	}}

	remove := &cobra.Command{Use: "remove SANDBOX", Args: cobra.ExactArgs(1), Annotations: skip, RunE: func(cmd *cobra.Command, args []string) error {
		id, err := sandbox(args)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
		defer cancel()
		_, guestErr := client.ssh(ctx, id, nil, boatGuestPath, "remove")
		api, err := client.api(ctx)
		if errors.Is(err, errNoOAuth) {
			if guestErr != nil {
				return fmt.Errorf("%w; if the sandbox is gone, delete %s in the Tailscale admin console", guestErr, workvpn.BoatHostname(id))
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s logged out; its key is expired and cannot reconnect.\nDelete the device in the Tailscale admin console, or store an OAuth client with forge vpn boat oauth.\n", workvpn.BoatHostname(id))
			return err
		}
		if err != nil {
			return err
		}
		deleted, err := deleteSandboxDevices(ctx, api, id, "")
		if err != nil {
			return err
		}
		if len(deleted) == 0 {
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "No tailnet device for %s.\n", id)
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "Deleted from the tailnet: "+strings.Join(deleted, ", "))
		return err
	}}

	var dryRun bool
	prune := &cobra.Command{Use: "prune", Args: cobra.NoArgs, Annotations: skip, RunE: func(cmd *cobra.Command, _ []string) error {
		ctx, cancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
		defer cancel()
		api, err := client.api(ctx)
		if err != nil {
			return err
		}
		names, err := client.prune(ctx, api, dryRun)
		if err != nil {
			return err
		}
		verb := "Deleted"
		if dryRun {
			verb = "Would delete"
		}
		if len(names) == 0 {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "No stale Boat devices.")
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", verb, strings.Join(names, ", "))
		return err
	}}
	prune.Flags().BoolVar(&dryRun, "dry-run", false, "List the devices without deleting them")
	command.AddCommand(oauth, key, enrol, status, remove, prune)
	return command
}

func statusValue(status []byte, key string) string {
	for line := range strings.Lines(string(status)) {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), key+"="); ok {
			return value
		}
	}
	return ""
}
