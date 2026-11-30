package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

const watchLabel = "dev.fairlycertain.somewhere.vpn-watch"

type vpnDNSFailure struct {
	Time   time.Time `json:"time"`
	Stage  string    `json:"stage"`
	Host   string    `json:"host"`
	Client string    `json:"client,omitempty"`
	Reason string    `json:"reason"`
}

type vpnDNSStats struct {
	AssignFailed     uint64          `json:"assign_failed"`
	UpstreamFailed   uint64          `json:"upstream_failed"`
	BlockedNeedsCode uint64          `json:"blocked_needs_code"`
	Recent           []vpnDNSFailure `json:"recent,omitempty"`
}

type vpnProxyFailure struct {
	Time   time.Time `json:"time"`
	Host   string    `json:"host"`
	Port   int       `json:"port,omitempty"`
	Reason string    `json:"reason"`
}

type vpnProxyStats struct {
	Started time.Time         `json:"started"`
	Proxied uint64            `json:"proxied"`
	Failed  uint64            `json:"failed"`
	Recent  []vpnProxyFailure `json:"recent,omitempty"`
}

type vpnHealth struct {
	VPNDNS      string               `json:"vpn_dns"`
	Problems    []string             `json:"problems,omitempty"`
	AddressPool *vpnAddressPoolStats `json:"address_pool,omitempty"`
	DNS         *vpnDNSStats         `json:"dns,omitempty"`
	Proxy       *vpnProxyStats       `json:"proxy,omitempty"`
}

func printHealth(w io.Writer, h *vpnHealth) error {
	state := "ok"
	if len(h.Problems) > 0 {
		state = "problems: " + strings.Join(h.Problems, "; ")
	}
	if _, err := fmt.Fprintf(w, "health: %s\nwork DNS through VPN: %s\n", state, h.VPNDNS); err != nil {
		return err
	}
	if h.AddressPool != nil {
		p := h.AddressPool
		if _, err := fmt.Fprintf(w, "address pool (%s): %d/%d (%d%%, %d active, %d evicted)\n", p.Prefix, p.Used, p.Capacity, p.UtilizationPct, p.ActiveFlows, p.Evictions); err != nil {
			return err
		}
	}
	if h.DNS != nil && (h.DNS.AssignFailed > 0 || h.DNS.UpstreamFailed > 0 || h.DNS.BlockedNeedsCode > 0) {
		if _, err := fmt.Fprintf(w, "dns errors: %d assign, %d upstream, %d blocked (needs-code)\n", h.DNS.AssignFailed, h.DNS.UpstreamFailed, h.DNS.BlockedNeedsCode); err != nil {
			return err
		}
		recentDNS := h.DNS.Recent
		if len(recentDNS) > 5 {
			recentDNS = recentDNS[len(recentDNS)-5:]
		}
		for _, f := range recentDNS {
			from := ""
			if f.Client != "" {
				from = " (from " + f.Client + ")"
			}
			if _, err := fmt.Fprintf(w, "  %s [%s] %s%s: %s\n", f.Time.Local().Format(time.TimeOnly), f.Stage, f.Host, from, f.Reason); err != nil {
				return err
			}
		}
	}
	if h.Proxy == nil {
		return nil
	}
	if _, err := fmt.Fprintf(w, "proxy since %s: %d proxied, %d failed\n", h.Proxy.Started.Local().Format(time.DateTime), h.Proxy.Proxied, h.Proxy.Failed); err != nil {
		return err
	}
	recent := h.Proxy.Recent
	if len(recent) > 5 {
		recent = recent[len(recent)-5:]
	}
	for _, f := range recent {
		target := f.Host
		if f.Port != 0 {
			target = fmt.Sprintf("%s:%d", f.Host, f.Port)
		}
		if _, err := fmt.Fprintf(w, "  %s %s %s\n", f.Time.Local().Format(time.TimeOnly), target, f.Reason); err != nil {
			return err
		}
	}
	return nil
}

func vpnAlertFor(state string, desired bool) string {
	switch state {
	case "needs-code":
		return "The work VPN needs a fresh code."
	case "authentication-failed":
		return "The work VPN rejected the code. Enter a fresh one."
	case "manual-renewal-required":
		return "The work VPN needs manual renewal. See the gateway runbook."
	case "disconnected":
		if desired {
			return "The work VPN disconnected."
		}
	case "unreachable":
		return "The work VPN gateway is unreachable over Tailscale."
	}
	return ""
}

// watchAlert adds this Mac's recovery command to the gateway's alert wording.
func watchAlert(state string, desired bool) string {
	message := vpnAlertFor(state, desired)
	switch state {
	case "needs-code", "authentication-failed", "disconnected":
		if message != "" {
			message += " Run sw vpn connect in a terminal, or use the gateway page."
		}
	}
	return message
}

func (v *vpnOptions) watchCommand() *cobra.Command {
	var interval time.Duration
	var install, uninstall bool
	command := &cobra.Command{Use: "watch", Short: "Notify on this Mac when the work VPN needs a fresh code or is unavailable", Args: cobra.NoArgs, Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, _ []string) error {
		if runtime.GOOS != "darwin" {
			return errors.New("sw vpn watch uses macOS notifications")
		}
		if install || uninstall {
			return v.watchAgent(cmd, interval, uninstall)
		}
		return v.watch(cmd, interval)
	}}
	command.Flags().DurationVar(&interval, "interval", time.Minute, "How often to read swd's vpn View")
	command.Flags().BoolVar(&install, "install", false, "Install and start a LaunchAgent that runs watch at login")
	command.Flags().BoolVar(&uninstall, "uninstall", false, "Stop and remove the LaunchAgent")
	return command
}

// watch notifies once per change of the VPN state forged's vpn View shows, which forged
// reads from the gateway every minute and at once after each change through it; this
// command asks the gateway nothing itself. A View with no state, or a forged that does not
// answer, must miss three reads in a row before the gateway counts as unreachable.
func (v *vpnOptions) watch(cmd *cobra.Command, interval time.Duration) error {
	if interval < 15*time.Second {
		return errors.New("use an interval of at least 15s")
	}
	ctx, log := cmd.Context(), cmd.OutOrStdout()
	last, misses, alerted := "", 0, false
	for {
		state, desired := "unreachable", false
		if vpn, ok := v.viewedState(cmd); ok {
			state, desired, misses = string(vpn.State), vpn.DesiredConnected, 0
		} else if misses++; misses < 3 {
			state = last
		}
		if state != last {
			_, _ = fmt.Fprintf(log, "%s vpn %s\n", time.Now().Format(time.DateTime), state)
			// Recovery follows any earlier alert, even through connecting or authenticating.
			if message := watchAlert(state, desired); message != "" {
				notify(ctx, message)
				alerted = true
			} else if state == "connected" && alerted {
				notify(ctx, "The work VPN is connected again.")
				alerted = false
			}
			last = state
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

// viewedState is the VPN state in forged's vpn View: its placement row's, else its cloud
// gateway row's; false when forged does not answer or has not read the gateway.
func (v *vpnOptions) viewedState(cmd *cobra.Command) (contract.VPNStatus, bool) {
	rows, err := v.vpnView(cmd, false)
	if err != nil {
		return contract.VPNStatus{}, false
	}
	if row, ok := rows[contract.VPNRowKindPlacement]; ok && row.Placement != nil && row.Placement.VPN != nil {
		return *row.Placement.VPN, true
	}
	if row, ok := rows[contract.VPNRowKindGateway]; ok && row.Gateway != nil && row.Gateway.VPN != nil {
		return *row.Gateway.VPN, true
	}
	return contract.VPNStatus{}, false
}

// notify shows a fixed message; no gateway text reaches the AppleScript source.
func notify(ctx context.Context, message string) {
	script := fmt.Sprintf("display notification %q with title %q", message, "Somewhere work VPN")
	_, _ = runner.ExecRunner{}.Run(ctx, runner.Command{Name: "osascript", Args: []string{"-e", script}, DiscardOutput: true})
}

func (v *vpnOptions) watchAgent(cmd *cobra.Command, interval time.Duration, uninstall bool) error {
	binary, err := forgeBinary()
	if err != nil {
		return err
	}
	agent := launchAgent{Label: watchLabel, Log: "forge-vpn-watch.log", Args: []string{binary, "vpn", "watch", "--gateway", v.target, "--interval", interval.String()}}
	if uninstall {
		if err := agent.remove(cmd.Context()); err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "Removed the work VPN watch agent.")
		return err
	}
	logPath, err := agent.install(cmd.Context())
	if err != nil {
		return fmt.Errorf("launchctl could not start the watch agent: %w", err)
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Installed the work VPN watch agent. It runs %s and logs state changes to %s.\n", binary, logPath)
	return err
}

// forgeBinary is this forge's resolved path, for a LaunchAgent to run.
func forgeBinary() (string, error) {
	binary, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(binary)
}

// launchAgent is a per-user LaunchAgent that keeps a forge command running.
type launchAgent struct {
	Label string
	Args  []string
	// Log is the file name in ~/Library/Logs for the command's output.
	Log string
	// Throttle, when set, is the least time between restarts.
	Throttle time.Duration
}

func (a launchAgent) paths() (plist, log, domain string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", a.Label+".plist"), filepath.Join(home, "Library", "Logs", a.Log), fmt.Sprintf("gui/%d", os.Getuid()), nil
}

// install writes the plist and starts the agent in place of any earlier one. It
// returns the log path.
func (a launchAgent) install(ctx context.Context) (string, error) {
	plist, logPath, domain, err := a.paths()
	if err != nil {
		return "", err
	}
	r := runner.ExecRunner{}
	_, _ = r.Run(ctx, runner.Command{Name: "launchctl", Args: []string{"bootout", domain + "/" + a.Label}, DiscardOutput: true})
	content := a.document(logPath)
	if err := atomicfile.Write(plist, []byte(content), 0o644, 0o755); err != nil {
		return "", err
	}
	if _, err := r.Run(ctx, runner.Command{Name: "launchctl", Args: []string{"bootstrap", domain, plist}}); err != nil {
		return "", err
	}
	return logPath, nil
}

// document is the agent's property list, logging to logPath.
func (a launchAgent) document(logPath string) string {
	var program strings.Builder
	for _, arg := range a.Args {
		fmt.Fprintf(&program, "\t\t<string>%s</string>\n", xmlEscape(arg))
	}
	throttle := ""
	if a.Throttle > 0 {
		throttle = fmt.Sprintf("\t<key>ThrottleInterval</key>\n\t<integer>%d</integer>\n", int(a.Throttle.Seconds()))
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
%s	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin</string>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
%s	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, a.Label, program.String(), throttle, xmlEscape(logPath), xmlEscape(logPath))
}

// remove stops the agent and deletes its plist. Its log is kept.
func (a launchAgent) remove(ctx context.Context) error {
	plist, _, domain, err := a.paths()
	if err != nil {
		return err
	}
	_, _ = runner.ExecRunner{}.Run(ctx, runner.Command{Name: "launchctl", Args: []string{"bootout", domain + "/" + a.Label}, DiscardOutput: true})
	if err := os.Remove(plist); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func xmlEscape(value string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(value)
}
