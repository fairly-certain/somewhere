package cli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/spf13/cobra"
)

func (v *vpnOptions) setupCommand() *cobra.Command {
	var name string
	var check, privileged bool
	command := &cobra.Command{Use: "setup", Short: "Set up the work VPN gateway for vpn.placement through swd; safe to run again", Long: `swd runs the setup as the vpn.setup.v1 Operation, one child Operation per step it fixes, and this command follows it. A step that needs root asks for your administrator password where the operating system asks for it: swd shows the system's own prompt where it can, and says what is installed and why first. Where it cannot, the step waits, and sw vpn setup --privileged runs that step here with sudo and tells swd, whose check then sees it done. The password never passes through Somewhere.

--check shows the vpn readiness checklist swd folds from its checks of vpn.placement: each step, whether it holds and what fixes it. It changes nothing; sw readiness vpn shows the same.`, Args: cobra.NoArgs, Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, _ []string) error {
		if name == "" {
			name = v.options.config.VPN.Placement
		}
		parsed, err := parseVPNPlacement(name)
		if err != nil {
			return err
		}
		if configured, err := parseVPNPlacement(v.options.config.VPN.Placement); err != nil || configured != parsed {
			return clierror.New("SW_VPN_SETUP_PLACEMENT", "swd sets up and checks the "+v.options.config.VPN.Placement+" placement, not "+parsed).
				WithHint("Switch with sw vpn use " + parsed + "; swd reads vpn.placement when it starts.")
		}
		if check {
			return printReadiness(cmd, v.options.format, v.daemon, readinessSubjectVPN)
		}
		if parsed == vpnPlacementLocal {
			return vpnPlacementUnavailable(parsed)
		}
		op, client, err := v.setupThroughDaemonWithClient(cmd, privileged)
		if err != nil {
			if structured(v.options.format) {
				_ = encodeStructuredError(cmd.OutOrStdout(), v.options.format, structuredError(err))
			}
			return err
		}
		return printSetup(cmd.Context(), client, cmd, v.options.format, op)
	}}
	command.Flags().StringVar(&name, "placement", "", "remote, local or native (default vpn.placement; swd sets up only that one)")
	command.Flags().BoolVar(&check, "check", false, "Show the vpn readiness checklist from swd; change nothing")
	command.Flags().BoolVar(&privileged, "privileged", false, "Run the steps that need root here with sudo when swd has no prompt to show, and tell swd")
	return command
}

// useCommand hands the work session to another placement through forged's vpn.use.v1.
func (v *vpnOptions) useCommand() *cobra.Command {
	return &cobra.Command{Use: "use remote|native", Short: "Switch the work VPN gateway to another placement, keeping one session", Args: cobra.ExactArgs(1), Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, args []string) error {
		target, err := parseVPNPlacement(args[0])
		if err != nil {
			return err
		}
		req := v.commonDaemonArgs()
		req["placement"] = target
		result, err := submitSimpleOperation[struct {
			Output string `json:"output"`
		}](cmd, v.daemon, capability.VpnUseV1, req)
		if err != nil {
			return printRefusal(cmd, v.options.format, err)
		}
		if result.Output != "" {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), result.Output)
		}
		return err
	}}
}
