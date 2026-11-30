package cli

import (
	"fmt"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type vpnWebDevice struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Login    string    `json:"login"`
	LastSeen time.Time `json:"last_seen"`
}

func (v *vpnOptions) webCommand(options *globalOptions) *cobra.Command {
	command := &cobra.Command{Use: "web", Short: "Manage the gateway's tailnet controller page and phone alerts", Args: cobra.NoArgs}
	withTarget := func(args map[string]any) map[string]any {
		if v.target != "" {
			args["target"] = v.target
		}
		return args
	}

	var name string
	pair := &cobra.Command{Use: "pair", Short: "Create a single-use code that pairs one browser with the controller page", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		result, err := submitSimpleOperation[struct {
			Code   string `json:"code"`
			Target string `json:"target"`
		}](cmd, v.daemon, capability.VpnWebPairV1, withTarget(map[string]any{"name": name}))
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		target := result.Target
		if target == "" {
			target = v.target
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "On the device, with Tailscale connected, open:\n  https://%s/pair\nand enter this code within 10 minutes:\n  %s\n", target, result.Code)
		return err
	}}
	pair.Flags().StringVar(&name, "name", "", "Name for the device, for example oneplus")
	_ = pair.MarkFlagRequired("name")

	devices := &cobra.Command{Use: "devices", Short: "List paired controller devices", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		result, err := submitSimpleOperation[struct {
			Devices []vpnWebDevice `json:"devices"`
		}](cmd, v.daemon, capability.VpnWebDevicesV1, withTarget(map[string]any{}))
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result.Devices)
		}
		if len(result.Devices) == 0 {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "No paired devices.")
			return err
		}
		for _, d := range result.Devices {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s  %-16s %s  last seen %s\n", d.ID, d.Name, d.Login, d.LastSeen.Local().Format(time.DateTime)); err != nil {
				return err
			}
		}
		return nil
	}}

	revoke := &cobra.Command{Use: "revoke ID", Short: "Revoke one paired device", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		if _, err := submitSimpleOperation[map[string]any](cmd, v.daemon, capability.VpnWebRevokeV1, withTarget(map[string]any{"id": args[0]})); err != nil {
			return printRefusal(cmd, options.format, err)
		}
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "Revoked %s. Its browser can no longer use the controller page.\n", args[0])
		return err
	}}

	alerts := &cobra.Command{Use: "alerts enable|disable|test", Short: "Send generic phone alerts through ntfy.sh when the VPN needs a person", Args: cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs), ValidArgs: []string{"enable", "disable", "test"}, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		result, err := submitSimpleOperation[map[string]any](cmd, v.daemon, capability.VpnWebAlertsV1, withTarget(map[string]any{"action": args[0]}))
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		w := cmd.OutOrStdout()
		switch args[0] {
		case "enable":
			topic, _ := result["ntfy_topic"].(string)
			_, err = fmt.Fprintf(w, "Alerts enabled. In the ntfy app, subscribe to this topic on ntfy.sh:\n  %s\nAnyone who knows the topic can read the alerts, which contain only generic text.\nRun sw vpn web alerts enable again to replace the topic.\n", topic)
		case "disable":
			_, err = fmt.Fprintln(w, "Alerts disabled.")
		default:
			_, err = fmt.Fprintln(w, "Test alert sent.")
		}
		return err
	}}
	command.AddCommand(pair, devices, revoke, alerts)
	return command
}
