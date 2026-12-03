package cli

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

const (
	multiVPNHelperLabel = "dev.fairlycertain.somewhere.multi-vpn"
	multiVPNHelperPlist = "/Library/LaunchDaemons/" + multiVPNHelperLabel + ".plist"
	multiVPNHelperDir   = "/usr/local/libexec/sw-vpn"
	multiVPNHelperBin   = multiVPNHelperDir + "/sw-vpnd-multi"
	multiVPNHelperLog   = "/Library/Logs/sw-multi-vpn.log"
)

func (v *vpnOptions) multiHelperCommand(options *globalOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "multi-helper",
		Short: "Install, inspect, or remove privileged OpenVPN TUN support for multi-VPN profiles",
		Args:  cobra.NoArgs,
	}
	var targetUser string
	installCmd := &cobra.Command{
		Use:         "install",
		Short:       "Install one-time privileged OpenVPN support (macOS LaunchDaemon or Linux cap_net_admin)",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMultiHelperInstall(cmd, options, targetUser)
		},
	}
	installCmd.Flags().StringVar(&targetUser, "user", "", "Local user who owns ~/.config/somewhere/vpns.yaml (defaults to SUDO_USER)")

	uninstallCmd := &cobra.Command{
		Use:         "uninstall",
		Short:       "Remove privileged OpenVPN support",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMultiHelperUninstall(cmd, options)
		},
	}

	statusCmd := &cobra.Command{
		Use:         "status",
		Short:       "Show whether privileged OpenVPN TUN support is installed and active",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMultiHelperStatus(cmd, options, targetUser)
		},
	}
	statusCmd.Flags().StringVar(&targetUser, "user", "", "Local user to inspect (defaults to SUDO_USER or current user)")

	cmd.AddCommand(installCmd, uninstallCmd, statusCmd)
	return cmd
}

func resolveTargetUser(explicit string) (*user.User, int, error) {
	name := strings.TrimSpace(explicit)
	if name == "" {
		name = strings.TrimSpace(os.Getenv("SUDO_USER"))
	}
	var u *user.User
	var err error
	if name != "" {
		u, err = user.Lookup(name)
	} else {
		u, err = user.Current()
	}
	if err != nil {
		return nil, -1, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil, -1, fmt.Errorf("parse uid %q: %w", u.Uid, err)
	}
	return u, uid, nil
}

func findVPNDForUser(home string) (string, error) {
	if bin, err := findVPND(); err == nil {
		return bin, nil
	}
	cand := filepath.Join(home, ".local", "bin", "sw-vpnd")
	if info, err := os.Stat(cand); err == nil && !info.IsDir() {
		return cand, nil
	}
	return "", clierror.New("SW_VPND_NOT_FOUND", "sw-vpnd binary not found beside sw, in ~/.local/bin, or on PATH")
}

func findHostOpenVPN() (string, error) {
	if bin, err := exec.LookPath("openvpn"); err == nil {
		return bin, nil
	}
	for _, cand := range []string{"/opt/homebrew/sbin/openvpn", "/usr/local/sbin/openvpn", "/usr/sbin/openvpn", "/usr/bin/openvpn", "/sbin/openvpn"} {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand, nil
		}
	}
	return "", clierror.New("SW_OPENVPN_NOT_FOUND", "openvpn binary not found on PATH or standard system paths")
}

func runMultiHelperInstall(cmd *cobra.Command, options *globalOptions, targetUser string) error {
	if os.Geteuid() != 0 {
		return clierror.New("SW_ADMIN_REQUIRED", "multi-helper install must run as root").
			WithHint("Run: sudo sw admin vpn multi-helper install")
	}
	switch runtime.GOOS {
	case "darwin":
		return installDarwinMultiHelper(cmd, options, targetUser)
	case "linux":
		return installLinuxMultiHelper(cmd, options)
	default:
		return clierror.New("SW_UNSUPPORTED_OS", fmt.Sprintf("multi-helper install is not supported on %s", runtime.GOOS))
	}
}

func installDarwinMultiHelper(cmd *cobra.Command, options *globalOptions, targetUser string) error {
	u, uid, err := resolveTargetUser(targetUser)
	if err != nil {
		return err
	}
	if uid == 0 {
		return clierror.New("SW_ARGUMENTS_INVALID", "could not determine non-root user; pass --user <username>")
	}
	srcBin, err := findVPNDForUser(u.HomeDir)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(srcBin)
	if err != nil {
		return fmt.Errorf("read %s: %w", srcBin, err)
	}
	if err := os.MkdirAll(multiVPNHelperDir, 0o755); err != nil {
		return err
	}
	if err := atomicfile.Write(multiVPNHelperBin, data, 0o755, 0o755); err != nil {
		return fmt.Errorf("install %s: %w", multiVPNHelperBin, err)
	}
	cfgPath := filepath.Join(u.HomeDir, ".config", "somewhere", "vpns.yaml")
	sockPath := filepath.Join(u.HomeDir, ".local", "state", "somewhere", "vpns", "control.sock")
	plist := multiVPNPlistDocument(multiVPNHelperBin, cfgPath, sockPath, uid)
	if err := atomicfile.Write(multiVPNHelperPlist, []byte(plist), 0o644, 0o755); err != nil {
		return fmt.Errorf("write %s: %w", multiVPNHelperPlist, err)
	}
	run := runner.ExecRunner{}
	ctx := cmd.Context()
	// Stop any user-owned sw-vpnd multi before loading the root LaunchDaemon.
	_, _ = run.Run(ctx, runner.Command{Name: "/usr/bin/pkill", Args: []string{"-f", "sw-vpnd multi"}, DiscardOutput: true})
	_, _ = run.Run(ctx, runner.Command{Name: "/bin/launchctl", Args: []string{"bootout", "system/" + multiVPNHelperLabel}, DiscardOutput: true})
	if res, err := run.Run(ctx, runner.Command{Name: "/bin/launchctl", Args: []string{"bootstrap", "system", multiVPNHelperPlist}}); err != nil {
		return fmt.Errorf("launchctl bootstrap %s: %s: %w", multiVPNHelperPlist, strings.TrimSpace(string(res.Stderr)), err)
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if _, pollErr := fetchMultiVPNProfiles(ctx, sockPath); pollErr == nil {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if structured(options.format) {
		return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{
			"installed": true,
			"label":     multiVPNHelperLabel,
			"plist":     multiVPNHelperPlist,
			"socket":    sockPath,
			"user":      u.Username,
		})
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Installed %s for %s.\nOpenVPN profiles can now connect from Somewhere Desktop and `sw admin vpn connect <id>` without sudo.\n", multiVPNHelperLabel, u.Username)
	return err
}

func installLinuxMultiHelper(cmd *cobra.Command, options *globalOptions) error {
	ovpn, err := findHostOpenVPN()
	if err != nil {
		return err
	}
	realBin, err := filepath.EvalSymlinks(ovpn)
	if err == nil && realBin != "" {
		ovpn = realBin
	}
	setcap, err := exec.LookPath("setcap")
	if err != nil {
		for _, cand := range []string{"/usr/sbin/setcap", "/sbin/setcap"} {
			if _, stErr := os.Stat(cand); stErr == nil {
				setcap = cand
				break
			}
		}
	}
	if setcap == "" {
		return clierror.New("SW_SETCAP_NOT_FOUND", "setcap not found (install libcap2-bin / libcap)").
			WithHint("Alternatively run: sudo sw admin vpn multi-start")
	}
	if res, err := (runner.ExecRunner{}).Run(cmd.Context(), runner.Command{
		Name: setcap,
		Args: []string{"cap_net_admin+ep", ovpn},
	}); err != nil {
		return fmt.Errorf("setcap cap_net_admin+ep %s: %s: %w", ovpn, strings.TrimSpace(string(res.Stderr)), err)
	}
	if structured(options.format) {
		return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{
			"installed": true,
			"openvpn":   ovpn,
			"caps":      "cap_net_admin+ep",
		})
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Granted cap_net_admin+ep to %s.\nOpenVPN profiles can now connect without sudo.\n", ovpn)
	return err
}

func runMultiHelperUninstall(cmd *cobra.Command, options *globalOptions) error {
	if os.Geteuid() != 0 {
		return clierror.New("SW_ADMIN_REQUIRED", "multi-helper uninstall must run as root").
			WithHint("Run: sudo sw admin vpn multi-helper uninstall")
	}
	switch runtime.GOOS {
	case "darwin":
		run := runner.ExecRunner{}
		_, _ = run.Run(cmd.Context(), runner.Command{Name: "/bin/launchctl", Args: []string{"bootout", "system/" + multiVPNHelperLabel}, DiscardOutput: true})
		_ = os.Remove(multiVPNHelperPlist)
		_ = os.Remove(multiVPNHelperBin)
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{"uninstalled": true})
		}
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "Removed %s.\n", multiVPNHelperLabel)
		return err
	case "linux":
		ovpn, err := findHostOpenVPN()
		if err != nil {
			return err
		}
		if realBin, rErr := filepath.EvalSymlinks(ovpn); rErr == nil && realBin != "" {
			ovpn = realBin
		}
		_, _ = (runner.ExecRunner{}).Run(cmd.Context(), runner.Command{Name: "setcap", Args: []string{"-r", ovpn}, DiscardOutput: true})
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{"uninstalled": true, "openvpn": ovpn})
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Cleared capabilities on %s.\n", ovpn)
		return err
	default:
		return clierror.New("SW_UNSUPPORTED_OS", fmt.Sprintf("multi-helper uninstall is not supported on %s", runtime.GOOS))
	}
}

func runMultiHelperStatus(cmd *cobra.Command, options *globalOptions, targetUser string) error {
	u, _, err := resolveTargetUser(targetUser)
	if err != nil {
		return err
	}
	sockPath := filepath.Join(u.HomeDir, ".local", "state", "somewhere", "vpns", "control.sock")
	_, sockErr := fetchMultiVPNProfiles(cmd.Context(), sockPath)
	socketAlive := sockErr == nil
	installed := false
	detail := ""
	switch runtime.GOOS {
	case "darwin":
		_, statErr := os.Stat(multiVPNHelperPlist)
		installed = statErr == nil
		if installed {
			detail = multiVPNHelperPlist
		} else {
			detail = "not installed (run: sudo sw admin vpn multi-helper install)"
		}
	case "linux":
		if ovpn, findErr := findHostOpenVPN(); findErr == nil {
			if realBin, rErr := filepath.EvalSymlinks(ovpn); rErr == nil && realBin != "" {
				ovpn = realBin
			}
			res, _ := (runner.ExecRunner{}).Run(cmd.Context(), runner.Command{Name: "getcap", Args: []string{ovpn}})
			out := strings.TrimSpace(string(res.Stdout))
			installed = strings.Contains(out, "cap_net_admin")
			if out != "" {
				detail = out
			} else {
				detail = "no cap_net_admin on " + ovpn
			}
		}
	}
	if structured(options.format) {
		return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{
			"installed":    installed,
			"socket_alive": socketAlive,
			"socket":       sockPath,
			"detail":       detail,
		})
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "installed: %v (%s)\ncontrol socket: %s (reachable=%v)\n", installed, detail, sockPath, socketAlive)
	return err
}

func multiVPNPlistDocument(bin, cfgPath, sockPath string, clientUID int) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>multi</string>
		<string>--no-autostart</string>
		<string>--config</string>
		<string>%s</string>
		<string>--socket</string>
		<string>%s</string>
		<string>--client-uid</string>
		<string>%d</string>
	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>/opt/homebrew/sbin:/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin</string>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, multiVPNHelperLabel, bin, cfgPath, sockPath, clientUID, multiVPNHelperLog, multiVPNHelperLog)
}
