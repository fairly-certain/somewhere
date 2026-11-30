package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// The work VPN switch on this computer, which forged turns. Where the gateway runs here, the
// native placement, off tells the gateway, which stops the tunnel, keeps itself from
// reconnecting and answers work names as public DNS does; on tells it to start the tunnel
// again. The resolver guards in /etc/resolver belong to root and stay, still naming the
// gateway, whose answers are now public. On a computer that only uses the gateway, such
// as the Linux host, the work names reach the gateway through the tailnet's split DNS, which
// Tailscale DNS applies here: off turns Tailscale DNS off on this computer, MagicDNS names
// with it, and on turns it back on. The tunnel there is the gateway host's. Either way the
// switch file records that this computer is off, which the client check reads.

// switchReading is the switch on this computer as vpn.off.v1 and vpn.on.v1 answer it: its
// state and a sentence that begins with it and says where the tunnel lives.
type switchReading struct {
	VPN    string `json:"vpn,omitempty"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// switchedOff reports whether the switch file forged writes on this computer says the work
// VPN is off here, which the client check reads.
func switchedOff() bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	data, err := os.ReadFile(filepath.Join(home, ".local", "state", "somewhere", "vpn-switch.json")) // #nosec G304 -- the owner's own switch file.
	var recorded struct {
		Off bool `json:"off"`
	}
	return err == nil && json.Unmarshal(data, &recorded) == nil && recorded.Off
}

// switchCommand is forge vpn off [name] or forge vpn on [name]: the Intent, followed to
// its end, with forged's ask answered in the terminal. Passing a profile name toggles that
// VPN independently while leaving other simultaneous VPNs running.
func (v *vpnOptions) switchCommand(options *globalOptions, capability string) *cobra.Command {
	use, short, long := "off [name]", "Turn the default or named VPN off on this host",
		`Runs vpn.off.v1 in swd, which asks before it runs unless you saved an approval. Pass an optional VPN profile name (as listed by sw vpn list) to toggle one VPN independently while leaving other simultaneous VPNs active.`
	if capability == capabilityVPNOn {
		use, short, long = "on [name]", "Turn the default or named VPN back on for this host",
			`Runs vpn.on.v1 in swd, which asks before it runs unless you saved an approval. Pass an optional VPN profile name (as listed by sw vpn list) to start one VPN independently without disturbing other active VPNs.`
	}
	return &cobra.Command{Use: use, Short: short, Long: long, Args: cobra.MaximumNArgs(1), Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, args []string) error {
		vpnName := ""
		if len(args) == 1 {
			vpnName = args[0]
		}
		reading, summary, err := v.turnSwitch(cmd, capability, vpnName)
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, reading)
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), summary)
		return err
	}}
}

// turnSwitch runs capability through forged and returns the switch after it and the
// Operation's summary.
func (v *vpnOptions) turnSwitch(cmd *cobra.Command, capability, vpnName string) (switchReading, string, error) {
	access, err := v.daemon.open(cmd)
	if err != nil {
		return switchReading{}, "", err
	}
	key, err := newIntentKey()
	if err != nil {
		return switchReading{}, "", err
	}
	args := map[string]any{}
	if vpnName != "" {
		args["vpn"] = vpnName
	}
	op, _, authority, err := access.submitRoot(cmd.Context(), capability, key, false, args)
	if err != nil {
		return switchReading{}, "", refusedAt(err)
	}
	settled, err := followWrite(cmd, access, op, authority, func(interaction *contract.Interaction) (map[string]any, error) {
		return nil, clierror.New("SW_VPN_SWITCH_INTERACTION", capability+" asked for "+interaction.Purpose)
	})
	if err != nil {
		return switchReading{}, "", err
	}
	var reading switchReading
	if err := settledResult(settled, &reading); err != nil {
		return switchReading{}, "", err
	}
	summary, _ := (*settled.Result)["summary"].(string)
	return reading, summary, nil
}
