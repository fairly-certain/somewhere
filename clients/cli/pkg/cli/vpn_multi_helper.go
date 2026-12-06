package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

const (
	multiVPNHelperLabel        = "dev.fairlycertain.somewhere.multi-vpn"
	multiVPNHelperPlist        = "/Library/LaunchDaemons/" + multiVPNHelperLabel + ".plist"
	multiVPNHelperSystemdUnit  = "/etc/systemd/system/sw-vpnd-multi.service"
	multiVPNHelperDirDarwin    = "/Library/PrivilegedHelperTools/somewhere"
	multiVPNHelperDirLinux     = "/usr/libexec/somewhere"
	multiVPNHelperLog          = "/Library/Logs/sw-multi-vpn.log"
	multiVPNHelperLockedPATH   = "/usr/bin:/bin:/usr/sbin:/sbin"
	multiVPNRootSocketDarwin   = "/var/run/somewhere/vpnd/control.sock"
	multiVPNRootSocketLinux    = "/run/somewhere/vpnd/control.sock"
	multiVPNRootStateDirDarwin = "/var/db/somewhere/vpnd"
	multiVPNRootStateDirLinux  = "/var/lib/somewhere/vpnd"
)

func multiVPNHelperDirForOS() string {
	if runtime.GOOS == "darwin" {
		return multiVPNHelperDirDarwin
	}
	return multiVPNHelperDirLinux
}

func multiVPNHelperBinForOS() string {
	return filepath.Join(multiVPNHelperDirForOS(), "sw-vpnd-multi")
}

func multiVPNHelperOpenVPNBinForOS() string {
	return filepath.Join(multiVPNHelperDirForOS(), "openvpn")
}

type multiHelperVersion struct {
	Protocol      int    `json:"protocol"`
	RootMode      bool   `json:"root_mode"`
	BinarySHA256  string `json:"binary_sha256,omitempty"`
	OpenVPNBinary string `json:"openvpn_binary,omitempty"`
	OpenVPNSHA256 string `json:"openvpn_sha256,omitempty"`
	StateDir      string `json:"state_dir,omitempty"`
	Warning       string `json:"warning,omitempty"`
}

func rootMultiVPNSocketForOS() string {
	if runtime.GOOS == "darwin" {
		return multiVPNRootSocketDarwin
	}
	return multiVPNRootSocketLinux
}

func (v *vpnOptions) multiHelperCommand(options *globalOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "multi-helper",
		Short: "Install, inspect, or remove the privileged multi-VPN helper (v2 content-only)",
		Args:  cobra.NoArgs,
	}
	var targetUser string
	var acceptUserWritableOpenVPN bool
	installCmd := &cobra.Command{
		Use:         "install",
		Short:       "Install one-time privileged OpenVPN helper (macOS LaunchDaemon or Linux systemd unit)",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMultiHelperInstall(cmd, options, targetUser, acceptUserWritableOpenVPN)
		},
	}
	installCmd.Flags().StringVar(&targetUser, "user", "", "Local user authorized to talk to the helper socket (defaults to SUDO_USER)")
	installCmd.Flags().BoolVar(&acceptUserWritableOpenVPN, "accept-user-writable-openvpn", false, "Allow pinning an OpenVPN binary whose dynamic libraries live under a non-root directory (e.g. Homebrew on Apple Silicon)")

	uninstallCmd := &cobra.Command{
		Use:         "uninstall",
		Short:       "Remove privileged multi-VPN helper",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMultiHelperUninstall(cmd, options)
		},
	}

	statusCmd := &cobra.Command{
		Use:         "status",
		Short:       "Show whether the privileged multi-VPN helper is installed, active, and protocol v2",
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

func resolveSystemBin(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("invalid system binary name %q", name)
	}
	for _, dir := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		cand := filepath.Join(dir, name)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand, nil
		}
	}
	return "", fmt.Errorf("system binary %q not found in %s", name, multiVPNHelperLockedPATH)
}

func findVPNDForUser(home string) (string, error) {
	if exe, err := os.Executable(); err == nil {
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil && resolved != "" {
			exe = resolved
		}
		sibling := filepath.Join(filepath.Dir(exe), "sw-vpnd")
		if info, statErr := os.Stat(sibling); statErr == nil && !info.IsDir() {
			return sibling, nil
		}
	}
	if home != "" {
		cand := filepath.Join(home, ".local", "bin", "sw-vpnd")
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
	}
	return "", clierror.New("SW_VPND_NOT_FOUND", "sw-vpnd binary not found beside sw or in target user's ~/.local/bin")
}

func findHostOpenVPN() (string, error) {
	for _, cand := range []string{
		"/usr/sbin/openvpn",
		"/usr/bin/openvpn",
		"/sbin/openvpn",
		"/bin/openvpn",
		"/opt/homebrew/sbin/openvpn",
		"/usr/local/sbin/openvpn",
	} {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand, nil
		}
	}
	return "", clierror.New("SW_OPENVPN_NOT_FOUND", "openvpn binary not found in standard system paths")
}

func runMultiHelperInstall(cmd *cobra.Command, options *globalOptions, targetUser string, acceptUserWritableOpenVPN bool) error {
	if os.Geteuid() != 0 {
		return clierror.New("SW_ADMIN_REQUIRED", "multi-helper install must run as root").
			WithHint("Run: sudo sw admin vpn multi-helper install")
	}
	switch runtime.GOOS {
	case "darwin":
		return installDarwinMultiHelper(cmd, options, targetUser, acceptUserWritableOpenVPN)
	case "linux":
		return installLinuxMultiHelper(cmd, options, targetUser, acceptUserWritableOpenVPN)
	default:
		return clierror.New("SW_UNSUPPORTED_OS", fmt.Sprintf("multi-helper install is not supported on %s", runtime.GOOS))
	}
}

func installPinnedOpenVPN(ctx context.Context, run runner.Runner, acceptUserWritable bool) (binPath, shaHex, warning string, err error) {
	src, err := findHostOpenVPN()
	if err != nil {
		return "", "", "", err
	}
	if resolved, rErr := filepath.EvalSymlinks(src); rErr == nil && resolved != "" {
		src = resolved
	}
	unsafeLibs := findNonRootSharedLibs(ctx, run, src)
	if len(unsafeLibs) > 0 {
		if !acceptUserWritable {
			return "", "", "", clierror.New(
				"SW_VPN_OPENVPN_USER_WRITABLE_DYLIBS",
				fmt.Sprintf("OpenVPN binary %s dynamically links non-root-owned libraries (e.g. %s); a user-writable library could be swapped before root launches OpenVPN", src, unsafeLibs[0]),
			).WithHint("Re-run with --accept-user-writable-openvpn if you accept this local workstation trade-off (the warning will remain visible in `sw vpn gateway verify`).")
		}
		warning = fmt.Sprintf("pinned openvpn (%s) links non-root-owned shared libraries (%s)", src, unsafeLibs[0])
	}
	data, err := os.ReadFile(src) // #nosec G304 -- resolved host openvpn binary path
	if err != nil {
		return "", "", "", fmt.Errorf("read %s: %w", src, err)
	}
	helperDir := multiVPNHelperDirForOS()
	helperOVPN := multiVPNHelperOpenVPNBinForOS()
	if err := os.MkdirAll(helperDir, 0o755); err != nil {
		return "", "", "", err
	}
	_ = os.Chown(helperDir, 0, 0)
	_ = os.Chmod(helperDir, 0o755)
	if err := verifyRootOwnedDir(helperDir); err != nil {
		return "", "", "", fmt.Errorf("helper binary dir %s is not safely root-owned: %w", helperDir, err)
	}
	if err := atomicfile.Write(helperOVPN, data, 0o755, 0o755); err != nil {
		return "", "", "", fmt.Errorf("install pinned openvpn %s: %w", helperOVPN, err)
	}
	_ = os.Chown(helperOVPN, 0, 0)
	sum := sha256.Sum256(data)
	return helperOVPN, hex.EncodeToString(sum[:]), warning, nil
}

func findNonRootSharedLibs(ctx context.Context, run runner.Runner, bin string) []string {
	var out string
	switch runtime.GOOS {
	case "darwin":
		res, err := run.Run(ctx, runner.Command{Name: "/usr/bin/otool", Args: []string{"-L", bin}})
		if err != nil {
			return nil
		}
		out = string(res.Stdout)
	case "linux":
		res, err := run.Run(ctx, runner.Command{Name: "/usr/bin/ldd", Args: []string{bin}})
		if err != nil {
			return nil
		}
		out = string(res.Stdout)
	default:
		return nil
	}
	return inspectSharedLibPaths(parseSharedLibOutput(runtime.GOOS, out))
}

func parseSharedLibOutput(goos, out string) []string {
	var paths []string
	for i, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if goos == "darwin" {
			if i == 0 && strings.HasSuffix(trimmed, ":") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) > 0 && (strings.HasPrefix(fields[0], "/") || strings.HasPrefix(fields[0], "@")) {
				paths = append(paths, fields[0])
			}
			continue
		}
		// Linux ldd: `libssl.so.3 => /usr/lib/... (0x...)` or `/lib64/ld-linux... (0x...)`
		if _, rhs, ok := strings.Cut(trimmed, "=>"); ok {
			fields := strings.Fields(rhs)
			if len(fields) > 0 && strings.HasPrefix(fields[0], "/") {
				paths = append(paths, fields[0])
			}
		} else {
			fields := strings.Fields(trimmed)
			if len(fields) > 0 && strings.HasPrefix(fields[0], "/") {
				paths = append(paths, fields[0])
			}
		}
	}
	return paths
}

func inspectSharedLibPaths(paths []string) []string {
	var unsafe []string
	for _, p := range paths {
		if strings.HasPrefix(p, "@") {
			// Unresolved @rpath / @loader_path / @executable_path dylib cannot be guaranteed root-owned after copy.
			unsafe = append(unsafe, p)
			continue
		}
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			continue
		}
		info, err := os.Stat(resolved)
		if err != nil {
			continue
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		if st.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			unsafe = append(unsafe, resolved)
		}
	}
	return unsafe
}

func verifyRootOwnedDir(dir string) error {
	cleaned := filepath.Clean(dir)
	parts := strings.Split(strings.TrimPrefix(cleaned, "/"), "/")
	cur := "/"
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			resolved, rErr := filepath.EvalSymlinks(cur)
			if rErr != nil {
				return rErr
			}
			info, err = os.Stat(resolved)
			if err != nil {
				return err
			}
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		if st.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s is owned by uid %d mode %04o (must be root-owned and not group/world writable)", cur, st.Uid, info.Mode().Perm())
		}
	}
	return nil
}

// migrateLegacyTSGatewayState safely copies a user's legacy `~/.local/state/somewhere/vpns/tsgateway`
// directory into the root-owned helper state directory (regular files only, never following symlinks)
// while the old helper is stopped, leaving the original legacy directory intact as a fallback backup.
func migrateLegacyTSGatewayState(userHome, rootStateDir string) (bool, error) {
	legacyDir := filepath.Join(userHome, ".local", "state", "somewhere", "vpns", "tsgateway")
	info, err := os.Lstat(legacyDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false, nil
	}
	destDir := filepath.Join(rootStateDir, "tsgateway")
	if _, statErr := os.Stat(filepath.Join(destDir, "tsnet")); statErr == nil {
		// Destination already populated; keep existing root state untouched.
		return false, nil
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return false, err
	}
	if err := copyRegularTreeNoSymlinks(legacyDir, destDir); err != nil {
		return false, fmt.Errorf("migrate tsgateway state: %w", err)
	}
	return true, nil
}

func copyRegularTreeNoSymlinks(srcDir, dstDir string) error {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		srcPath := filepath.Join(srcDir, entry.Name())
		dstPath := filepath.Join(dstDir, entry.Name())
		info, err := os.Lstat(srcPath)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			continue // Never follow symlinks when copying user-owned state as root.
		}
		if info.IsDir() {
			if err := os.MkdirAll(dstPath, 0o700); err != nil {
				return err
			}
			_ = os.Chown(dstPath, 0, 0)
			if err := copyRegularTreeNoSymlinks(srcPath, dstPath); err != nil {
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if err := copyRegularFileRootOnly(srcPath, dstPath); err != nil {
			return err
		}
	}
	return nil
}

func copyRegularFileRootOnly(srcPath, dstPath string) error {
	in, err := os.OpenFile(srcPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- O_NOFOLLOW migration of user state
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return err
	}
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- destination inside root-owned 0700 state dir
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, io.LimitReader(in, 32<<20)); err != nil {
		_ = out.Close()
		_ = os.Remove(dstPath)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dstPath)
		return err
	}
	_ = os.Chown(dstPath, 0, 0)
	return nil
}

func installDarwinMultiHelper(cmd *cobra.Command, options *globalOptions, targetUser string, acceptUserWritableOpenVPN bool) error {
	u, uid, err := resolveTargetUser(targetUser)
	if err != nil {
		return err
	}
	if uid == 0 {
		return clierror.New("SW_ARGUMENTS_INVALID", "could not determine non-root user; pass --user <username>")
	}
	run := runner.ExecRunner{}
	ctx := cmd.Context()

	srcBin, err := findVPNDForUser(u.HomeDir)
	if err != nil {
		return err
	}
	ovpnBin, ovpnSHA, warning, err := installPinnedOpenVPN(ctx, run, acceptUserWritableOpenVPN)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(srcBin) // #nosec G304 -- resolved sw-vpnd binary
	if err != nil {
		return fmt.Errorf("read %s: %w", srcBin, err)
	}
	helperDir := multiVPNHelperDirForOS()
	helperBin := multiVPNHelperBinForOS()
	if err := os.MkdirAll(helperDir, 0o755); err != nil {
		return err
	}
	_ = os.Chown(helperDir, 0, 0)
	if err := atomicfile.Write(helperBin, data, 0o755, 0o755); err != nil {
		return fmt.Errorf("install %s: %w", helperBin, err)
	}
	_ = os.Chown(helperBin, 0, 0)

	if err := os.MkdirAll(multiVPNRootStateDirDarwin, 0o700); err != nil {
		return err
	}
	_ = os.Chown(multiVPNRootStateDirDarwin, 0, 0)
	if err := os.MkdirAll(filepath.Dir(multiVPNRootSocketDarwin), 0o755); err != nil {
		return err
	}
	_ = os.Chown(filepath.Dir(multiVPNRootSocketDarwin), 0, 0)

	// Stop any running helper first so tsnet state migration has zero concurrent writers.
	_, _ = run.Run(ctx, runner.Command{Name: "/usr/bin/pkill", Args: []string{"-f", "sw-vpnd multi"}, DiscardOutput: true})
	_, _ = run.Run(ctx, runner.Command{Name: "/bin/launchctl", Args: []string{"bootout", "system/" + multiVPNHelperLabel}, DiscardOutput: true})
	waitLaunchdDrain(ctx, run, multiVPNHelperLabel, 10*time.Second)

	migrated, err := migrateLegacyTSGatewayState(u.HomeDir, multiVPNRootStateDirDarwin)
	if err != nil {
		return err
	}

	plist := multiVPNPlistDocument(helperBin, multiVPNRootSocketDarwin, multiVPNRootStateDirDarwin, ovpnBin, ovpnSHA, warning, uid)
	if err := atomicfile.Write(multiVPNHelperPlist, []byte(plist), 0o644, 0o755); err != nil {
		return fmt.Errorf("write %s: %w", multiVPNHelperPlist, err)
	}
	_ = os.Chown(multiVPNHelperPlist, 0, 0)

	if err := bootstrapLaunchDaemonWithRetry(ctx, run, multiVPNHelperPlist); err != nil {
		return err
	}
	// Remove stale legacy user socket so swd always connects to the v2 root socket.
	_ = os.Remove(filepath.Join(u.HomeDir, ".local", "state", "somewhere", "vpns", "control.sock"))

	var ver multiHelperVersion
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if v, pollErr := fetchMultiHelperVersion(ctx, multiVPNRootSocketDarwin); pollErr == nil && v.Protocol >= 2 {
			ver = v
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if ver.Protocol < 2 {
		return fmt.Errorf("LaunchDaemon %s started but %s did not answer with v2 protocol within 8s; check %s", multiVPNHelperLabel, multiVPNRootSocketDarwin, multiVPNHelperLog)
	}
	if structured(options.format) {
		return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{
			"installed":      true,
			"protocol":       ver.Protocol,
			"label":          multiVPNHelperLabel,
			"plist":          multiVPNHelperPlist,
			"socket":         multiVPNRootSocketDarwin,
			"state_dir":      multiVPNRootStateDirDarwin,
			"openvpn_binary": ovpnBin,
			"openvpn_sha256": ovpnSHA,
			"migrated_state": migrated,
			"warning":        warning,
			"user":           u.Username,
		})
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Installed v2 %s for %s (socket: %s).\nOpenVPN profiles can now connect from Somewhere Desktop and `sw vpn connect` without sudo.\n", multiVPNHelperLabel, u.Username, multiVPNRootSocketDarwin)
	if warning != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Warning: %s\n", warning)
	}
	return err
}

func waitLaunchdDrain(ctx context.Context, run runner.Runner, label string, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		_, err := run.Run(ctx, runner.Command{Name: "/bin/launchctl", Args: []string{"print", "system/" + label}, DiscardOutput: true})
		if err != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func bootstrapLaunchDaemonWithRetry(ctx context.Context, run runner.Runner, plist string) error {
	transient := []int{5, 37}
	backoffs := []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second}
	var lastErr string
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		res, err := run.Run(ctx, runner.Command{Name: "/bin/launchctl", Args: []string{"bootstrap", "system", plist}})
		if err == nil {
			return nil
		}
		lastErr = strings.TrimSpace(string(res.Stderr))
		if lastErr == "" {
			lastErr = err.Error()
		}
		if !slices.Contains(transient, res.ExitCode) || attempt == len(backoffs) || ctx.Err() != nil {
			return fmt.Errorf("launchctl bootstrap %s: %s (load manually with: sudo launchctl bootstrap system %s): %w", plist, lastErr, plist, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoffs[attempt]):
		}
	}
	return errors.New(lastErr)
}

func installLinuxMultiHelper(cmd *cobra.Command, options *globalOptions, targetUser string, acceptUserWritableOpenVPN bool) error {
	u, uid, err := resolveTargetUser(targetUser)
	if err != nil {
		return err
	}
	if uid == 0 {
		return clierror.New("SW_ARGUMENTS_INVALID", "could not determine non-root user; pass --user <username>")
	}
	run := runner.ExecRunner{}
	ctx := cmd.Context()

	srcBin, err := findVPNDForUser(u.HomeDir)
	if err != nil {
		return err
	}
	ovpnBin, ovpnSHA, warning, err := installPinnedOpenVPN(ctx, run, acceptUserWritableOpenVPN)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(srcBin) // #nosec G304 -- resolved sw-vpnd binary
	if err != nil {
		return fmt.Errorf("read %s: %w", srcBin, err)
	}
	helperDir := multiVPNHelperDirForOS()
	helperBin := multiVPNHelperBinForOS()
	if err := os.MkdirAll(helperDir, 0o755); err != nil {
		return err
	}
	_ = os.Chown(helperDir, 0, 0)
	if err := atomicfile.Write(helperBin, data, 0o755, 0o755); err != nil {
		return fmt.Errorf("install %s: %w", helperBin, err)
	}
	_ = os.Chown(helperBin, 0, 0)

	// Clear any legacy global cap_net_admin capability on system openvpn so non-Somewhere
	// processes cannot abuse system openvpn to manipulate host routes.
	if hostOVPN, fErr := findHostOpenVPN(); fErr == nil {
		if realBin, rErr := filepath.EvalSymlinks(hostOVPN); rErr == nil && realBin != "" {
			hostOVPN = realBin
		}
		if setcapBin, sErr := resolveSystemBin("setcap"); sErr == nil {
			_, _ = run.Run(ctx, runner.Command{Name: setcapBin, Args: []string{"-r", hostOVPN}, DiscardOutput: true})
		}
	}

	systemctlBin, err := resolveSystemBin("systemctl")
	if err != nil {
		return fmt.Errorf("locate systemctl: %w", err)
	}
	// Stop both the systemd unit and any legacy user-mode `sw-vpnd multi` before migrating tsnet state.
	_, _ = run.Run(ctx, runner.Command{Name: systemctlBin, Args: []string{"stop", "sw-vpnd-multi.service"}, DiscardOutput: true})
	if pkillBin, pErr := resolveSystemBin("pkill"); pErr == nil {
		_, _ = run.Run(ctx, runner.Command{Name: pkillBin, Args: []string{"-u", strconv.Itoa(uid), "-f", "sw-vpnd multi"}, DiscardOutput: true})
	}
	if err := os.MkdirAll(multiVPNRootStateDirLinux, 0o700); err != nil {
		return err
	}
	_ = os.Chown(multiVPNRootStateDirLinux, 0, 0)

	migrated, err := migrateLegacyTSGatewayState(u.HomeDir, multiVPNRootStateDirLinux)
	if err != nil {
		return err
	}

	unit := multiVPNSystemdUnitDocument(helperBin, multiVPNRootSocketLinux, multiVPNRootStateDirLinux, ovpnBin, ovpnSHA, warning, uid)
	if err := atomicfile.Write(multiVPNHelperSystemdUnit, []byte(unit), 0o644, 0o755); err != nil {
		return fmt.Errorf("write %s: %w", multiVPNHelperSystemdUnit, err)
	}
	if res, err := run.Run(ctx, runner.Command{Name: systemctlBin, Args: []string{"daemon-reload"}}); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %s: %w", strings.TrimSpace(string(res.Stderr)), err)
	}
	if res, err := run.Run(ctx, runner.Command{Name: systemctlBin, Args: []string{"enable", "--now", "sw-vpnd-multi.service"}}); err != nil {
		return fmt.Errorf("systemctl enable --now sw-vpnd-multi.service: %s: %w", strings.TrimSpace(string(res.Stderr)), err)
	}
	_ = os.Remove(filepath.Join(u.HomeDir, ".local", "state", "somewhere", "vpns", "control.sock"))

	var ver multiHelperVersion
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if v, pollErr := fetchMultiHelperVersion(ctx, multiVPNRootSocketLinux); pollErr == nil && v.Protocol >= 2 {
			ver = v
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if ver.Protocol < 2 {
		return fmt.Errorf("systemd unit sw-vpnd-multi.service started but %s did not answer with v2 protocol within 8s; check journalctl -u sw-vpnd-multi.service", multiVPNRootSocketLinux)
	}
	if structured(options.format) {
		return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{
			"installed":      true,
			"protocol":       ver.Protocol,
			"unit":           multiVPNHelperSystemdUnit,
			"socket":         multiVPNRootSocketLinux,
			"state_dir":      multiVPNRootStateDirLinux,
			"openvpn_binary": ovpnBin,
			"openvpn_sha256": ovpnSHA,
			"migrated_state": migrated,
			"warning":        warning,
			"user":           u.Username,
		})
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Installed v2 sw-vpnd-multi.service for %s (socket: %s).\nOpenVPN profiles can now connect without sudo.\n", u.Username, multiVPNRootSocketLinux)
	if warning != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Warning: %s\n", warning)
	}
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
		_ = os.Remove(multiVPNHelperBinForOS())
		_ = os.Remove(multiVPNHelperOpenVPNBinForOS())
		_ = os.Remove(filepath.Join(multiVPNHelperDirLinux, "sw-vpnd-multi"))
		_ = os.Remove(filepath.Join(multiVPNHelperDirLinux, "openvpn"))
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{"uninstalled": true})
		}
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "Removed %s.\n", multiVPNHelperLabel)
		return err
	case "linux":
		run := runner.ExecRunner{}
		systemctlBin, systemctlErr := resolveSystemBin("systemctl")
		if systemctlErr == nil {
			_, _ = run.Run(cmd.Context(), runner.Command{Name: systemctlBin, Args: []string{"disable", "--now", "sw-vpnd-multi.service"}, DiscardOutput: true})
		}
		_ = os.Remove(multiVPNHelperSystemdUnit)
		_ = os.Remove(multiVPNHelperBinForOS())
		_ = os.Remove(multiVPNHelperOpenVPNBinForOS())
		if systemctlErr == nil {
			_, _ = run.Run(cmd.Context(), runner.Command{Name: systemctlBin, Args: []string{"daemon-reload"}, DiscardOutput: true})
		}
		if ovpn, findErr := findHostOpenVPN(); findErr == nil {
			if realBin, rErr := filepath.EvalSymlinks(ovpn); rErr == nil && realBin != "" {
				ovpn = realBin
			}
			if setcapBin, sErr := resolveSystemBin("setcap"); sErr == nil {
				_, _ = run.Run(cmd.Context(), runner.Command{Name: setcapBin, Args: []string{"-r", ovpn}, DiscardOutput: true})
			}
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{"uninstalled": true})
		}
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "Removed sw-vpnd-multi.service.\n")
		return err
	default:
		return clierror.New("SW_UNSUPPORTED_OS", fmt.Sprintf("multi-helper uninstall is not supported on %s", runtime.GOOS))
	}
}

func fetchMultiHelperVersion(ctx context.Context, sockPath string) (multiHelperVersion, error) {
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, "unix", sockPath)
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/version", http.NoBody)
	if err != nil {
		return multiHelperVersion{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return multiHelperVersion{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return multiHelperVersion{Protocol: 1}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return multiHelperVersion{}, fmt.Errorf("version status %d", resp.StatusCode)
	}
	var ver multiHelperVersion
	if err := json.NewDecoder(resp.Body).Decode(&ver); err != nil {
		return multiHelperVersion{}, err
	}
	if ver.Protocol == 0 {
		ver.Protocol = 1
	}
	return ver, nil
}

func runMultiHelperStatus(cmd *cobra.Command, options *globalOptions, targetUser string) error {
	u, _, err := resolveTargetUser(targetUser)
	if err != nil {
		return err
	}
	rootSock := rootMultiVPNSocketForOS()
	legacySock := filepath.Join(u.HomeDir, ".local", "state", "somewhere", "vpns", "control.sock")
	sockPath := rootSock
	ver, verErr := fetchMultiHelperVersion(cmd.Context(), rootSock)
	socketAlive := verErr == nil
	if !socketAlive {
		if legacyVer, lErr := fetchMultiHelperVersion(cmd.Context(), legacySock); lErr == nil {
			sockPath = legacySock
			ver = legacyVer
			socketAlive = true
		}
	}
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
		_, statErr := os.Stat(multiVPNHelperSystemdUnit)
		installed = statErr == nil
		if installed {
			detail = multiVPNHelperSystemdUnit
		} else {
			detail = "not installed (run: sudo sw admin vpn multi-helper install)"
		}
	}
	if structured(options.format) {
		return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{
			"installed":    installed,
			"socket_alive": socketAlive,
			"socket":       sockPath,
			"protocol":     ver.Protocol,
			"root_mode":    ver.RootMode,
			"warning":      ver.Warning,
			"detail":       detail,
		})
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "installed: %v (%s)\ncontrol socket: %s (reachable=%v, protocol=v%d)\n", installed, detail, sockPath, socketAlive, ver.Protocol)
	if ver.Warning != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "warning: %s\n", ver.Warning)
	}
	return err
}

func multiVPNPlistDocument(bin, sockPath, stateDir, openvpnBin, openvpnSHA, warning string, clientUID int) string {
	args := []string{
		bin,
		"multi",
		"--no-autostart",
		"--socket", sockPath,
		"--state-dir", stateDir,
		"--openvpn-binary", openvpnBin,
		"--openvpn-sha256", openvpnSHA,
		"--client-uid", strconv.Itoa(clientUID),
	}
	if strings.TrimSpace(warning) != "" {
		args = append(args, "--warning", warning)
	}
	var argXML strings.Builder
	for _, a := range args {
		fmt.Fprintf(&argXML, "\t\t<string>%s</string>\n", xmlEscapeText(a))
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
		<string>%s</string>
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
`, multiVPNHelperLabel, argXML.String(), multiVPNHelperLockedPATH, multiVPNHelperLog, multiVPNHelperLog)
}

func multiVPNSystemdUnitDocument(bin, sockPath, stateDir, openvpnBin, openvpnSHA, warning string, clientUID int) string {
	execParts := []string{
		bin,
		"multi",
		"--no-autostart",
		"--socket", sockPath,
		"--state-dir", stateDir,
		"--openvpn-binary", openvpnBin,
		"--openvpn-sha256", openvpnSHA,
		"--client-uid", strconv.Itoa(clientUID),
	}
	if strings.TrimSpace(warning) != "" {
		execParts = append(execParts, "--warning", strconv.Quote(warning))
	}
	return fmt.Sprintf(`[Unit]
Description=Somewhere Multi-VPN Root Helper (v2)
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
Type=simple
Environment=PATH=%s
RuntimeDirectory=somewhere/vpnd
RuntimeDirectoryMode=0755
StateDirectory=somewhere/vpnd
StateDirectoryMode=0700
ExecStart=%s
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
`, multiVPNHelperLockedPATH, strings.Join(execParts, " "))
}

func xmlEscapeText(s string) string {
	replacer := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
	)
	return replacer.Replace(s)
}
