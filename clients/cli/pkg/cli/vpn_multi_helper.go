package cli

import (
	"context"
	"crypto/sha256"
	"debug/elf"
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
	// Canonical sw-netd privileged helper paths (matching somewhere-net/pkg/helper).
	netdHelperLabel        = "dev.fairlycertain.somewhere.netd"
	netdHelperPlist        = "/Library/LaunchDaemons/" + netdHelperLabel + ".plist"
	netdHelperSystemdUnit  = "/etc/systemd/system/sw-netd.service"
	netdHelperBinDarwin    = "/Library/Application Support/SomewhereNet/bin/sw-netd"
	netdHelperBinLinux     = "/usr/libexec/somewhere-net/sw-netd"
	netdRootSocketDarwin   = "/var/run/somewhere/netd/control.sock"
	netdRootSocketLinux    = "/run/somewhere/netd/control.sock"
	netdRootStateDirDarwin = "/var/db/somewhere/netd"
	netdRootStateDirLinux  = "/var/lib/somewhere/netd"

	// Legacy sw-vpnd-multi helper paths swept cleanly during straight-over cutover/uninstall.
	multiVPNHelperLabel       = "dev.fairlycertain.somewhere.multi-vpn"
	multiVPNHelperPlist       = "/Library/LaunchDaemons/" + multiVPNHelperLabel + ".plist"
	multiVPNHelperSystemdUnit = "/etc/systemd/system/sw-vpnd-multi.service"
	multiVPNHelperDirDarwin   = "/Library/PrivilegedHelperTools/somewhere"
	multiVPNHelperDirLinux    = "/usr/libexec/somewhere"
	multiVPNHelperLockedPATH  = "/usr/bin:/bin:/usr/sbin:/sbin"
	multiVPNRootSocketDarwin  = "/var/run/somewhere/vpnd/control.sock"
	multiVPNRootSocketLinux   = "/run/somewhere/vpnd/control.sock"
)

func multiVPNHelperDirForOS() string {
	if runtime.GOOS == "darwin" {
		return multiVPNHelperDirDarwin
	}
	return multiVPNHelperDirLinux
}

func netdHelperBinForOS() string {
	if runtime.GOOS == "darwin" {
		return netdHelperBinDarwin
	}
	return netdHelperBinLinux
}

func netdRootSocketForOS() string {
	if runtime.GOOS == "darwin" {
		return netdRootSocketDarwin
	}
	return netdRootSocketLinux
}

func netdRootStateDirForOS() string {
	if runtime.GOOS == "darwin" {
		return netdRootStateDirDarwin
	}
	return netdRootStateDirLinux
}

func netdHelperInstallArgs(uid int) []string {
	return []string{"helper", "install", "--owner-uid", strconv.Itoa(uid), "--compat-vpnd"}
}

func multiVPNHelperOpenVPNBinForOS() string {
	return filepath.Join(multiVPNHelperDirForOS(), "openvpn")
}

type multiHelperVersion struct {
	Protocol      int      `json:"protocol"`
	RootMode      bool     `json:"root_mode"`
	BinarySHA256  string   `json:"binary_sha256,omitempty"`
	OpenVPNBinary string   `json:"openvpn_binary,omitempty"`
	OpenVPNSHA256 string   `json:"openvpn_sha256,omitempty"`
	StateDir      string   `json:"state_dir,omitempty"`
	Warning       string   `json:"warning,omitempty"`
	Features      []string `json:"features,omitempty"`
	RestoreErrors []string `json:"restore_errors,omitempty"`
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
	var openVPNSHA256 string
	installCmd := &cobra.Command{
		Use:         "install",
		Short:       "Install one-time privileged OpenVPN helper (macOS LaunchDaemon or Linux systemd unit)",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMultiHelperInstall(cmd, options, targetUser, openVPNSHA256, acceptUserWritableOpenVPN)
		},
	}
	installCmd.Flags().StringVar(&targetUser, "user", "", "Local user authorized to talk to the helper socket (defaults to SUDO_USER)")
	installCmd.Flags().StringVar(&openVPNSHA256, "openvpn-sha256", "", "Expected SHA-256 hex digest for pinning a non-root-owned bundled OpenVPN binary (e.g. from `make openvpn`)")
	installCmd.Flags().BoolVar(&acceptUserWritableOpenVPN, "accept-user-writable-openvpn", false, "Allow pinning a non-root-owned OpenVPN binary or one whose dynamic libraries live under a non-root directory (e.g. Homebrew on Apple Silicon)")

	var removeOpenVPN bool
	uninstallCmd := &cobra.Command{
		Use:         "uninstall",
		Short:       "Remove privileged multi-VPN helper (preserves bundled OpenVPN by default)",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMultiHelperUninstall(cmd, options, removeOpenVPN)
		},
	}
	uninstallCmd.Flags().BoolVar(&removeOpenVPN, "remove-openvpn", false, "Also delete the bundled OpenVPN binary (by default it is preserved for sw-netd cutover)")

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

func findNetdForUser(home string) (string, error) {
	if exe, err := os.Executable(); err == nil {
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil && resolved != "" {
			exe = resolved
		}
		sibling := filepath.Join(filepath.Dir(exe), "sw-netd")
		if info, statErr := os.Stat(sibling); statErr == nil && !info.IsDir() {
			return sibling, nil
		}
	}
	if home != "" {
		cand := filepath.Join(home, ".local", "bin", "sw-netd")
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
	}
	return "", clierror.New("SW_NETD_NOT_FOUND", "sw-netd binary not found beside sw or in target user's ~/.local/bin")
}

type sharedLibInspector func(ctx context.Context, bin string) ([]string, error)

var systemOpenVPNPaths = []string{
	"/usr/sbin/openvpn",
	"/usr/bin/openvpn",
	"/sbin/openvpn",
	"/bin/openvpn",
}

func findSystemOpenVPN() (string, error) {
	return findSystemOpenVPNIn(systemOpenVPNPaths)
}

func findSystemOpenVPNIn(paths []string) (string, error) {
	for _, cand := range paths {
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			continue
		}
		resolved := cand
		if r, rErr := filepath.EvalSymlinks(cand); rErr == nil && r != "" {
			resolved = r
		}
		return resolved, nil
	}
	return "", clierror.New("SW_OPENVPN_NOT_FOUND", "system openvpn binary not found in standard root-owned paths")
}

func hostOpenVPNCandidates(exePath, home, goos string) []string {
	var raw []string
	// 1. Root-owned system binaries take highest precedence.
	raw = append(raw, systemOpenVPNPaths...)
	// 2. Already-installed root-owned Darwin helper binary.
	if goos == "darwin" {
		raw = append(raw, filepath.Join(multiVPNHelperDirDarwin, "openvpn"))
	}
	// 3. Package-manager OpenVPN binaries (checked for non-root dylibs & provenance).
	raw = append(raw,
		"/opt/homebrew/sbin/openvpn",
		"/usr/local/sbin/openvpn",
	)
	// 4. Bundled user-owned sw-openvpn (requires clean dylibs plus --openvpn-sha256 or --accept-user-writable-openvpn).
	if strings.TrimSpace(exePath) != "" {
		resolvedExe := exePath
		if r, err := filepath.EvalSymlinks(exePath); err == nil && r != "" {
			resolvedExe = r
		}
		raw = append(raw, filepath.Join(filepath.Dir(resolvedExe), "sw-openvpn"))
	}
	if strings.TrimSpace(home) != "" {
		raw = append(raw,
			filepath.Join(home, ".local", "bin", "sw-openvpn"),
			filepath.Join(home, ".local", "libexec", "somewhere", "openvpn"),
		)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, cand := range raw {
		cleaned := filepath.Clean(cand)
		if _, ok := seen[cleaned]; ok {
			continue
		}
		seen[cleaned] = struct{}{}
		out = append(out, cleaned)
	}
	return out
}

func selectHostOpenVPN(
	ctx context.Context,
	candidates []string,
	pinnedDarwinPath string,
	verifyRoot func(string, os.FileInfo) error,
	inspect sharedLibInspector,
) (string, []string, error) {
	var fallbackPath string
	var fallbackUnsafe []string
	var firstInspectErr error
	for _, cand := range candidates {
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			continue
		}
		resolved := cand
		if r, rErr := filepath.EvalSymlinks(cand); rErr == nil && r != "" {
			resolved = r
		}
		isPinnedDarwin := pinnedDarwinPath != "" && filepath.Clean(cand) == filepath.Clean(pinnedDarwinPath)
		if isPinnedDarwin && verifyRoot != nil {
			resolvedInfo, rStatErr := os.Stat(resolved)
			if rStatErr != nil || verifyRoot(resolved, resolvedInfo) != nil {
				continue
			}
		}
		if inspect == nil {
			return "", nil, clierror.New("SW_VPN_OPENVPN_INSPECT_FAILED", "shared library inspector is required")
		}
		unsafe, inspectErr := inspect(ctx, resolved)
		if inspectErr != nil {
			if firstInspectErr == nil {
				firstInspectErr = fmt.Errorf("inspect %s: %w", resolved, inspectErr)
			}
			continue
		}
		if len(unsafe) == 0 {
			return resolved, nil, nil
		}
		// Already-pinned Darwin helper OpenVPN is reused only if it is root-owned and links zero non-root libraries.
		if isPinnedDarwin {
			continue
		}
		if fallbackPath == "" {
			fallbackPath = resolved
			fallbackUnsafe = unsafe
		}
	}
	if fallbackPath != "" {
		return fallbackPath, fallbackUnsafe, nil
	}
	if firstInspectErr != nil {
		return "", nil, clierror.New("SW_VPN_OPENVPN_INSPECT_FAILED", fmt.Sprintf("failed to inspect OpenVPN shared libraries: %v", firstInspectErr))
	}
	return "", nil, clierror.New("SW_OPENVPN_NOT_FOUND", "openvpn binary not found in bundled or standard system paths")
}

func userWritableOpenVPNHint(goos string) string {
	if goos == "darwin" {
		return "Build the bundled static OpenVPN (`make openvpn`, which stages dist/darwin-arm64/sw-openvpn) and re-run install with --openvpn-sha256 <sha256>, or pass --accept-user-writable-openvpn as an explicit local workstation fallback (the warning will remain visible in `sw vpn gateway verify`)."
	}
	return "Install the system OpenVPN package (e.g. /usr/sbin/openvpn), pin a bundled binary with --openvpn-sha256 <sha256>, or pass --accept-user-writable-openvpn if you accept this local workstation trade-off (the warning will remain visible in `sw vpn gateway verify`)."
}

var (
	multiHelperEuidFn        = os.Geteuid
	multiHelperInteractiveFn = defaultMultiHelperInteractive
	multiHelperElevateFn     = defaultMultiHelperElevate
)

func defaultMultiHelperInteractive() bool {
	info, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func defaultMultiHelperElevate(ctx context.Context, cmd *cobra.Command) error {
	sudoBin, err := resolveSystemBin("sudo")
	if err != nil {
		return err
	}
	selfExe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve sw executable: %w", err)
	}
	if resolved, rErr := filepath.EvalSymlinks(selfExe); rErr == nil && resolved != "" {
		selfExe = resolved
	}
	args := make([]string, 0, len(os.Args)+1)
	args = append(args, "--", selfExe)
	if len(os.Args) > 1 {
		args = append(args, os.Args[1:]...)
	}
	res, runErr := (runner.ExecRunner{}).Run(ctx, runner.Command{
		Name:   sudoBin,
		Args:   args,
		Stdin:  os.Stdin,
		Stdout: cmd.OutOrStdout(),
		Stderr: cmd.ErrOrStderr(),
	})
	if runErr != nil {
		if res.ExitCode != 0 {
			return clierror.New("SW_ADMIN_REQUIRED", fmt.Sprintf("elevated command exited with status %d", res.ExitCode))
		}
		return runErr
	}
	return nil
}

func maybeElevateMultiHelper(cmd *cobra.Command, options *globalOptions, action string) (bool, error) {
	if multiHelperEuidFn() == 0 {
		return false, nil
	}
	if !options.nonInteractive && multiHelperInteractiveFn() {
		return true, multiHelperElevateFn(cmd.Context(), cmd)
	}
	return true, clierror.New("SW_ADMIN_REQUIRED", fmt.Sprintf("multi-helper %s must run as root", action)).
		WithHint(fmt.Sprintf(`Run interactively as: sw admin vpn multi-helper %s (or with full path: sudo "$HOME/.local/bin/sw" admin vpn multi-helper %s)`, action, action))
}

func runMultiHelperInstall(cmd *cobra.Command, options *globalOptions, targetUser, openVPNSHA256 string, acceptUserWritableOpenVPN bool) error {
	if handled, err := maybeElevateMultiHelper(cmd, options, "install"); handled {
		return err
	}
	switch runtime.GOOS {
	case "darwin":
		return installDarwinMultiHelper(cmd, options, targetUser, openVPNSHA256, acceptUserWritableOpenVPN)
	case "linux":
		return installLinuxMultiHelper(cmd, options, targetUser, openVPNSHA256, acceptUserWritableOpenVPN)
	default:
		return clierror.New("SW_UNSUPPORTED_OS", fmt.Sprintf("multi-helper install is not supported on %s", runtime.GOOS))
	}
}

type openVPNInstallOptions struct {
	goos               string
	candidates         []string
	pinnedDarwinPath   string
	helperDir          string
	helperOVPN         string
	expectedSHA256     string
	acceptUserWritable bool
	verifyHelperDir    func(string) error
	verifySourceFile   func(path string, info os.FileInfo) error
	inspectSharedLibs  sharedLibInspector
	chownRoot          bool
}

type stagedOpenVPNCandidate struct {
	src        string
	tmpPath    string
	shaHex     string
	unsafeLibs []string
	rootErr    error
}

func openRegularFileNoFollow(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- resolved host openvpn candidate path
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, info, nil
}

func writeStagedRootTempFile(dir string, data []byte, chownRoot bool) (string, error) {
	f, err := os.CreateTemp(dir, ".openvpn-stage-*")
	if err != nil {
		return "", err
	}
	tmpPath := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}
	if chownRoot {
		if err := f.Chown(0, 0); err != nil {
			cleanup()
			return "", err
		}
	}
	if err := f.Chmod(0o755); err != nil {
		cleanup()
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return "", err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

func renameWithinHelperDir(parentDir, oldName, newName string) error {
	root, err := os.OpenRoot(parentDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return root.Rename(oldName, newName)
}

func installPinnedOpenVPN(ctx context.Context, run runner.Runner, home, expectedSHA256 string, acceptUserWritable bool) (binPath, shaHex, warning string, err error) {
	exe, _ := os.Executable()
	pinnedDarwin := ""
	if runtime.GOOS == "darwin" {
		pinnedDarwin = filepath.Join(multiVPNHelperDirDarwin, "openvpn")
	}
	return installPinnedOpenVPNWithOptions(ctx, openVPNInstallOptions{
		goos:               runtime.GOOS,
		candidates:         hostOpenVPNCandidates(exe, home, runtime.GOOS),
		pinnedDarwinPath:   pinnedDarwin,
		helperDir:          multiVPNHelperDirForOS(),
		helperOVPN:         multiVPNHelperOpenVPNBinForOS(),
		expectedSHA256:     expectedSHA256,
		acceptUserWritable: acceptUserWritable,
		verifyHelperDir:    verifyRootOwnedDir,
		verifySourceFile:   verifyRootOwnedFile,
		inspectSharedLibs: func(c context.Context, path string) ([]string, error) {
			return findNonRootSharedLibs(c, run, path)
		},
		chownRoot: true,
	})
}

func installPinnedOpenVPNWithOptions(ctx context.Context, opts openVPNInstallOptions) (binPath, shaHex, warning string, err error) {
	expectedSHA := strings.ToLower(strings.TrimSpace(opts.expectedSHA256))
	if expectedSHA != "" {
		if len(expectedSHA) != 64 {
			return "", "", "", clierror.New("SW_ARGUMENTS_INVALID", fmt.Sprintf("invalid --openvpn-sha256 %q: must be 64 hex characters", opts.expectedSHA256))
		}
		if _, decErr := hex.DecodeString(expectedSHA); decErr != nil {
			return "", "", "", clierror.New("SW_ARGUMENTS_INVALID", fmt.Sprintf("invalid --openvpn-sha256 %q: must be valid hex", opts.expectedSHA256))
		}
	}
	if opts.inspectSharedLibs == nil {
		return "", "", "", clierror.New("SW_VPN_OPENVPN_INSPECT_FAILED", "shared library inspector is required")
	}
	if err := os.MkdirAll(opts.helperDir, 0o755); err != nil {
		return "", "", "", err
	}
	if opts.chownRoot {
		_ = os.Chown(opts.helperDir, 0, 0)
	}
	_ = os.Chmod(opts.helperDir, 0o755)
	if opts.verifyHelperDir != nil {
		if err := opts.verifyHelperDir(opts.helperDir); err != nil {
			return "", "", "", fmt.Errorf("helper binary dir %s is not safely root-owned: %w", opts.helperDir, err)
		}
	}

	var chosen *stagedOpenVPNCandidate
	var fallback *stagedOpenVPNCandidate
	var pinnedMismatch *stagedOpenVPNCandidate
	var firstInspectErr error
	var firstUnprovenancedErr error
	var firstSHAMismatchErr error

	cleanupCandidate := func(c *stagedOpenVPNCandidate) {
		if c != nil && c.tmpPath != "" {
			_ = os.Remove(c.tmpPath)
			c.tmpPath = ""
		}
	}
	defer func() {
		cleanupCandidate(chosen)
		cleanupCandidate(fallback)
		cleanupCandidate(pinnedMismatch)
	}()

	for _, cand := range opts.candidates {
		resolved, rErr := filepath.EvalSymlinks(cand)
		if rErr != nil || resolved == "" {
			continue
		}
		f, info, openErr := openRegularFileNoFollow(resolved)
		if openErr != nil {
			continue
		}
		if info.Mode()&0o111 == 0 {
			_ = f.Close()
			continue
		}
		data, readErr := io.ReadAll(f)
		_ = f.Close()
		if readErr != nil {
			return "", "", "", fmt.Errorf("read %s: %w", resolved, readErr)
		}
		var rootErr error
		if opts.verifySourceFile != nil {
			rootErr = opts.verifySourceFile(resolved, info)
		}
		isPinnedDarwin := opts.pinnedDarwinPath != "" && filepath.Clean(cand) == filepath.Clean(opts.pinnedDarwinPath)
		if isPinnedDarwin && rootErr != nil {
			continue
		}

		// Establish provenance BEFORE staging or running any dependency inspector.
		sum := sha256.Sum256(data)
		candSHA := hex.EncodeToString(sum[:])
		if expectedSHA != "" && candSHA != expectedSHA {
			if firstSHAMismatchErr == nil {
				firstSHAMismatchErr = clierror.New(
					"SW_VPN_OPENVPN_SHA256_MISMATCH",
					fmt.Sprintf("OpenVPN binary %s SHA-256 %s does not match expected --openvpn-sha256 %s", resolved, candSHA, expectedSHA),
				)
			}
			continue
		}
		if rootErr != nil && expectedSHA == "" && !opts.acceptUserWritable {
			if firstUnprovenancedErr == nil {
				firstUnprovenancedErr = clierror.New(
					"SW_VPN_OPENVPN_USER_WRITABLE_BINARY",
					fmt.Sprintf("OpenVPN binary %s is not safely root-owned (%v); refusing to inspect or copy a user-writable binary into root helper dir without --openvpn-sha256 or --accept-user-writable-openvpn", resolved, rootErr),
				).WithHint(fmt.Sprintf("Verify the binary digest and re-run with --openvpn-sha256 %s, or pass --accept-user-writable-openvpn if you accept this local workstation trade-off.", candSHA))
			}
			continue
		}

		tmpPath, writeErr := writeStagedRootTempFile(opts.helperDir, data, opts.chownRoot)
		if writeErr != nil {
			return "", "", "", fmt.Errorf("stage pinned openvpn from %s: %w", resolved, writeErr)
		}
		// Inspect the root-owned staged copy (never the user-writable source path) to eliminate TOCTOU.
		unsafeLibs, inspectErr := opts.inspectSharedLibs(ctx, tmpPath)
		if inspectErr != nil {
			_ = os.Remove(tmpPath)
			if firstInspectErr == nil {
				firstInspectErr = fmt.Errorf("inspect %s: %w", resolved, inspectErr)
			}
			continue
		}
		staged := &stagedOpenVPNCandidate{
			src:        resolved,
			tmpPath:    tmpPath,
			shaHex:     candSHA,
			unsafeLibs: unsafeLibs,
			rootErr:    rootErr,
		}
		if len(unsafeLibs) == 0 {
			chosen = staged
			break
		}
		if isPinnedDarwin {
			cleanupCandidate(staged)
			continue
		}
		if fallback == nil {
			fallback = staged
		} else {
			cleanupCandidate(staged)
		}
	}

	if chosen == nil {
		if fallback != nil {
			chosen = fallback
			fallback = nil
		} else if pinnedMismatch != nil {
			chosen = pinnedMismatch
			pinnedMismatch = nil
		}
	}
	if chosen == nil {
		if firstInspectErr != nil {
			return "", "", "", clierror.New("SW_VPN_OPENVPN_INSPECT_FAILED", fmt.Sprintf("failed to inspect OpenVPN shared libraries: %v", firstInspectErr))
		}
		if firstUnprovenancedErr != nil {
			return "", "", "", firstUnprovenancedErr
		}
		if firstSHAMismatchErr != nil {
			return "", "", "", firstSHAMismatchErr
		}
		return "", "", "", clierror.New("SW_OPENVPN_NOT_FOUND", "openvpn binary not found in bundled or standard system paths")
	}

	var warnings []string
	if len(chosen.unsafeLibs) > 0 {
		if !opts.acceptUserWritable {
			return "", "", "", clierror.New(
				"SW_VPN_OPENVPN_USER_WRITABLE_DYLIBS",
				fmt.Sprintf("OpenVPN binary %s dynamically links non-root-owned libraries (e.g. %s); a user-writable library could be swapped before root launches OpenVPN", chosen.src, chosen.unsafeLibs[0]),
			).WithHint(userWritableOpenVPNHint(opts.goos))
		}
		warnings = append(warnings, fmt.Sprintf("pinned openvpn (%s) links non-root-owned shared libraries (%s)", chosen.src, chosen.unsafeLibs[0]))
	}

	if expectedSHA != "" && chosen.shaHex != expectedSHA {
		return "", "", "", clierror.New(
			"SW_VPN_OPENVPN_SHA256_MISMATCH",
			fmt.Sprintf("OpenVPN binary %s SHA-256 %s does not match expected --openvpn-sha256 %s", chosen.src, chosen.shaHex, expectedSHA),
		)
	}

	if chosen.rootErr != nil {
		if expectedSHA == "" {
			if !opts.acceptUserWritable {
				return "", "", "", clierror.New(
					"SW_VPN_OPENVPN_USER_WRITABLE_BINARY",
					fmt.Sprintf("OpenVPN binary %s is not safely root-owned (%v); refusing to copy a user-writable binary into root helper dir without --openvpn-sha256 or --accept-user-writable-openvpn", chosen.src, chosen.rootErr),
				).WithHint(fmt.Sprintf("Verify the binary digest and re-run with --openvpn-sha256 %s, or pass --accept-user-writable-openvpn if you accept this local workstation trade-off.", chosen.shaHex))
			}
			warnings = append(warnings, fmt.Sprintf("pinned openvpn (%s) copied from non-root-owned path (%v)", chosen.src, chosen.rootErr))
		}
	}

	if err := renameWithinHelperDir(opts.helperDir, filepath.Base(chosen.tmpPath), filepath.Base(opts.helperOVPN)); err != nil {
		return "", "", "", fmt.Errorf("install pinned openvpn %s: %w", opts.helperOVPN, err)
	}
	chosen.tmpPath = ""
	if opts.chownRoot {
		_ = os.Chown(opts.helperOVPN, 0, 0)
	}
	return opts.helperOVPN, chosen.shaHex, strings.Join(warnings, "; "), nil
}

func findNonRootSharedLibs(ctx context.Context, run runner.Runner, bin string) ([]string, error) {
	return findNonRootSharedLibsForOS(ctx, run, runtime.GOOS, bin)
}

func findNonRootSharedLibsForOS(ctx context.Context, run runner.Runner, goos, bin string) ([]string, error) {
	switch goos {
	case "darwin":
		cmd := runner.Command{Name: "/usr/bin/otool", Args: []string{"-L", bin}}
		res, err := run.Run(ctx, cmd)
		if err != nil {
			detail := strings.TrimSpace(string(res.Stderr))
			if detail == "" {
				detail = strings.TrimSpace(string(res.Stdout))
			}
			if detail != "" {
				return nil, fmt.Errorf("%s %s failed: %s: %w", cmd.Name, bin, detail, err)
			}
			return nil, fmt.Errorf("%s %s failed: %w", cmd.Name, bin, err)
		}
		return inspectSharedLibPathsForOS(goos, parseSharedLibOutput(goos, string(res.Stdout))), nil
	case "linux":
		// Parse ELF headers statically without invoking ldd or the dynamic linker on untrusted binaries.
		return inspectLinuxELFSharedLibs(bin)
	default:
		return nil, fmt.Errorf("shared library inspection is unsupported on %s", goos)
	}
}

func inspectLinuxELFSharedLibs(bin string) ([]string, error) {
	defaultSearchDirs := []string{
		"/lib/x86_64-linux-gnu",
		"/usr/lib/x86_64-linux-gnu",
		"/lib/aarch64-linux-gnu",
		"/usr/lib/aarch64-linux-gnu",
		"/lib64",
		"/usr/lib64",
		"/lib",
		"/usr/lib",
	}
	var unsafe []string
	visited := make(map[string]bool)
	var walk func(target string, isRootBin bool) error
	walk = func(target string, isRootBin bool) error {
		key := filepath.Clean(target)
		if visited[key] {
			return nil
		}
		visited[key] = true

		ef, err := elf.Open(target)
		if err != nil {
			if isRootBin {
				return fmt.Errorf("parse ELF %s: %w", target, err)
			}
			unsafe = append(unsafe, target)
			return nil
		}
		defer func() { _ = ef.Close() }()

		var searchDirs []string
		// Inspect PT_INTERP dynamic loader path if present.
		for _, prog := range ef.Progs {
			if prog.Type == elf.PT_INTERP {
				interpBytes, rErr := io.ReadAll(prog.Open())
				if rErr != nil {
					return fmt.Errorf("read PT_INTERP from %s: %w", target, rErr)
				}
				interp := strings.TrimRight(string(interpBytes), "\x00")
				if interp != "" && !isSafeRootSharedLibPath("linux", interp) {
					unsafe = append(unsafe, interp)
				}
			}
		}

		// Inspect DT_RPATH / DT_RUNPATH entries (reject empty entries, relative/$ORIGIN, or non-root dirs).
		for _, tag := range []elf.DynTag{elf.DT_RPATH, elf.DT_RUNPATH} {
			vals, dErr := ef.DynString(tag)
			if dErr != nil {
				continue
			}
			for _, raw := range vals {
				for _, dir := range strings.Split(raw, ":") {
					if dir == "" {
						// Dynamic loader treats empty RPATH/RUNPATH elements as CWD.
						unsafe = append(unsafe, "<empty-rpath>")
						continue
					}
					if !filepath.IsAbs(dir) || strings.Contains(dir, "$") {
						unsafe = append(unsafe, dir)
						continue
					}
					if err := verifyRootOwnedDirForOS("linux", dir); err != nil {
						unsafe = append(unsafe, dir)
						continue
					}
					searchDirs = append(searchDirs, dir)
				}
			}
		}
		searchDirs = append(searchDirs, defaultSearchDirs...)

		needed, err := ef.ImportedLibraries()
		if err != nil {
			return fmt.Errorf("read DT_NEEDED from %s: %w", target, err)
		}
		for _, lib := range needed {
			if strings.HasPrefix(lib, "/") {
				if !isSafeRootSharedLibPath("linux", lib) {
					unsafe = append(unsafe, lib)
					continue
				}
				if err := walk(lib, false); err != nil {
					return err
				}
				continue
			}
			found := ""
			for _, dir := range searchDirs {
				cand := filepath.Join(dir, lib)
				if _, statErr := os.Stat(cand); statErr == nil {
					found = cand
					break
				}
			}
			if found == "" {
				unsafe = append(unsafe, "not found: "+lib)
				continue
			}
			if !isSafeRootSharedLibPath("linux", found) {
				unsafe = append(unsafe, found)
				continue
			}
			if err := walk(found, false); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(bin, true); err != nil {
		return nil, err
	}
	return unsafe, nil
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
		// Linux ldd: `libssl.so.3 => /usr/lib/... (0x...)`, `libfoo.so => not found`, or `/lib64/ld-linux... (0x...)`
		if lhs, rhs, ok := strings.Cut(trimmed, "=>"); ok {
			rhsTrim := strings.TrimSpace(rhs)
			if strings.HasPrefix(strings.ToLower(rhsTrim), "not found") {
				libName := strings.TrimSpace(lhs)
				paths = append(paths, "not found: "+libName)
				continue
			}
			fields := strings.Fields(rhsTrim)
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

func inspectSharedLibPathsForOS(goos string, paths []string) []string {
	var unsafe []string
	for _, p := range paths {
		if !isSafeRootSharedLibPath(goos, p) {
			unsafe = append(unsafe, p)
		}
	}
	return unsafe
}

func isSafeRootSharedLibPath(goos, p string) bool {
	if strings.HasPrefix(p, "@") || strings.HasPrefix(p, "not found:") || !filepath.IsAbs(p) {
		return false
	}
	cur := filepath.Clean(p)
	const maxSymlinkHops = 40
	for hop := 0; hop < maxSymlinkHops; hop++ {
		if dirErr := verifyRootOwnedDirForOS(goos, filepath.Dir(cur)); dirErr != nil {
			// macOS Big Sur+ keeps /usr/lib and /System/Library frameworks inside the dyld shared cache.
			if hop == 0 && goos == "darwin" && (strings.HasPrefix(cur, "/usr/lib/") || strings.HasPrefix(cur, "/System/Library/")) {
				if _, statErr := os.Lstat(cur); errors.Is(statErr, os.ErrNotExist) {
					return true
				}
			}
			return false
		}
		linfo, lerr := os.Lstat(cur)
		if lerr != nil {
			if goos == "darwin" && (strings.HasPrefix(cur, "/usr/lib/") || strings.HasPrefix(cur, "/System/Library/")) {
				return true
			}
			return false
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			st, ok := linfo.Sys().(*syscall.Stat_t)
			if !ok || st.Uid != 0 {
				return false
			}
			target, rErr := os.Readlink(cur)
			if rErr != nil || target == "" {
				return false
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(cur), target)
			}
			cur = filepath.Clean(target)
			continue
		}
		return checkRootOwnedModeForOS(goos, cur, linfo) == nil
	}
	return false
}

type rootDirOps struct {
	lstat        func(string) (os.FileInfo, error)
	evalSymlinks func(string) (string, error)
	checkMode    func(string, os.FileInfo) error
}

func defaultRootDirOps(goos string) rootDirOps {
	return rootDirOps{
		lstat:        os.Lstat,
		evalSymlinks: filepath.EvalSymlinks,
		checkMode: func(path string, info os.FileInfo) error {
			return checkRootOwnedModeForOS(goos, path, info)
		},
	}
}

func isTrustedSystemSymlink(path string) bool {
	switch path {
	case "/var", "/var/run", "/tmp", "/etc", "/lib", "/lib64":
		return true
	default:
		return false
	}
}

func checkRootOwnedModeForOS(goos, path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("unable to inspect ownership of %s", path)
	}
	return validateRootOwnedStat(goos, path, st.Uid, st.Gid, info.Mode())
}

func validateRootOwnedStat(goos, path string, uid, gid uint32, mode os.FileMode) error {
	cleaned := filepath.Clean(path)
	if uid != 0 {
		return fmt.Errorf("%s is owned by uid %d (must be root uid 0)", cleaned, uid)
	}
	if mode&os.ModeSymlink != 0 {
		return nil
	}
	perm := mode.Perm()
	if perm&0o002 != 0 {
		return fmt.Errorf("%s has mode %04o (must not be world-writable)", cleaned, perm)
	}
	if perm&0o020 != 0 {
		// macOS ships /private/var/run (and /var/run) as 0775 root:daemon (gid 1).
		if goos == "darwin" && (cleaned == "/var/run" || cleaned == "/private/var/run") && gid <= 1 {
			return nil
		}
		return fmt.Errorf("%s has mode %04o (must not be group/world-writable)", cleaned, perm)
	}
	return nil
}

func verifyRootOwnedDir(dir string) error {
	return verifyRootOwnedDirForOS(runtime.GOOS, dir)
}

func verifyRootOwnedDirForOS(goos, dir string) error {
	return verifyRootOwnedDirWithOps(dir, defaultRootDirOps(goos))
}

func verifyRootOwnedFile(path string, fileInfo os.FileInfo) error {
	return verifyRootOwnedFileWithOps(path, fileInfo, defaultRootDirOps(runtime.GOOS))
}

func verifyRootOwnedFileWithOps(path string, fileInfo os.FileInfo, ops rootDirOps) error {
	cleaned := filepath.Clean(path)
	if !filepath.IsAbs(cleaned) {
		return fmt.Errorf("path %q must be absolute", path)
	}
	if fileInfo == nil {
		return fmt.Errorf("missing file metadata for %s", cleaned)
	}
	if !fileInfo.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular file (mode %v)", cleaned, fileInfo.Mode())
	}
	if err := ops.checkMode(cleaned, fileInfo); err != nil {
		return err
	}
	return verifyRootOwnedDirWithOps(filepath.Dir(cleaned), ops)
}

func verifyRootOwnedDirWithOps(dir string, ops rootDirOps) error {
	cleaned := filepath.Clean(dir)
	if !filepath.IsAbs(cleaned) {
		return fmt.Errorf("path %q must be absolute", dir)
	}
	root := string(filepath.Separator)
	rootInfo, err := ops.lstat(root)
	if err != nil {
		return err
	}
	if err := ops.checkMode(root, rootInfo); err != nil {
		return err
	}
	parts := strings.Split(strings.TrimPrefix(cleaned, root), root)
	cur := root
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := ops.lstat(cur)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if !isTrustedSystemSymlink(cur) {
				return fmt.Errorf("%s must not be a symlink", cur)
			}
			if err := ops.checkMode(cur, info); err != nil {
				return err
			}
			resolved, rErr := ops.evalSymlinks(cur)
			if rErr != nil {
				return rErr
			}
			if err := verifyResolvedDirComponents(resolved, ops); err != nil {
				return err
			}
			continue
		}
		if err := ops.checkMode(cur, info); err != nil {
			return err
		}
	}
	return nil
}

func verifyResolvedDirComponents(resolved string, ops rootDirOps) error {
	cleaned := filepath.Clean(resolved)
	if !filepath.IsAbs(cleaned) {
		return fmt.Errorf("resolved path %q must be absolute", resolved)
	}
	root := string(filepath.Separator)
	parts := strings.Split(strings.TrimPrefix(cleaned, root), root)
	cur := root
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := ops.lstat(cur)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("resolved component %s must not be a symlink", cur)
		}
		if err := ops.checkMode(cur, info); err != nil {
			return err
		}
	}
	return nil
}

func legacyRootVPNDTSGatewayDirForOS(goos string) string {
	if goos == "darwin" {
		return "/var/db/somewhere/vpnd/tsgateway"
	}
	return "/var/lib/somewhere/vpnd/tsgateway"
}

// migrateLegacyTSGatewayState safely copies legacy tsgateway state into the root-owned
// helper state directory (regular files only, never following symlinks) while the old
// helper is stopped, preferring the legacy root privileged vpnd state directory before
// falling back to `~/.local/state/somewhere/vpns/tsgateway`.
func migrateLegacyTSGatewayState(userHome, rootStateDir string) (bool, error) {
	return migrateLegacyTSGatewayStateFromSources(
		[]string{
			legacyRootVPNDTSGatewayDirForOS(runtime.GOOS),
			filepath.Join(userHome, ".local", "state", "somewhere", "vpns", "tsgateway"),
		},
		rootStateDir,
	)
}

func migrateLegacyTSGatewayStateFromSources(sources []string, rootStateDir string) (bool, error) {
	destDir := filepath.Join(rootStateDir, "tsgateway")
	if _, statErr := os.Stat(filepath.Join(destDir, "tsnet")); statErr == nil {
		// Destination already populated; keep existing root state untouched.
		return false, nil
	}
	for _, legacyDir := range sources {
		if strings.TrimSpace(legacyDir) == "" {
			continue
		}
		info, err := os.Lstat(legacyDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return false, err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if err := os.MkdirAll(destDir, 0o700); err != nil {
			return false, err
		}
		if err := copyRegularTreeNoSymlinks(legacyDir, destDir); err != nil {
			return false, fmt.Errorf("migrate tsgateway state from %s: %w", legacyDir, err)
		}
		return true, nil
	}
	return false, nil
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

func installDarwinMultiHelper(cmd *cobra.Command, options *globalOptions, targetUser, openVPNSHA256 string, acceptUserWritableOpenVPN bool) error {
	u, uid, err := resolveTargetUser(targetUser)
	if err != nil {
		return err
	}
	if uid == 0 {
		return clierror.New("SW_ARGUMENTS_INVALID", "could not determine non-root user; pass --user <username>")
	}
	run := runner.ExecRunner{}
	ctx := cmd.Context()

	srcBin, err := findNetdForUser(u.HomeDir)
	if err != nil {
		return err
	}
	ovpnBin, ovpnSHA, warning, err := installPinnedOpenVPN(ctx, run, u.HomeDir, openVPNSHA256, acceptUserWritableOpenVPN)
	if err != nil {
		return err
	}

	// Stop & remove any legacy sw-vpnd-multi service and binary first (preserving bundled OpenVPN)
	// so `sw-netd helper install --compat-vpnd` encounters no legacy socket contention.
	_, _ = run.Run(ctx, runner.Command{Name: "/usr/bin/pkill", Args: []string{"-f", "sw-vpnd multi"}, DiscardOutput: true})
	_, _ = run.Run(ctx, runner.Command{Name: "/bin/launchctl", Args: []string{"bootout", "system/" + multiVPNHelperLabel}, DiscardOutput: true})
	waitLaunchdDrain(ctx, run, multiVPNHelperLabel, 10*time.Second)
	_ = os.Remove(multiVPNHelperPlist)
	_ = os.Remove(filepath.Join(multiVPNHelperDirDarwin, "sw-vpnd-multi"))
	_ = os.Remove(filepath.Join(u.HomeDir, ".local", "state", "somewhere", "vpns", "control.sock"))

	data, err := os.ReadFile(srcBin) // #nosec G304 -- resolved sw-netd binary
	if err != nil {
		return fmt.Errorf("read %s: %w", srcBin, err)
	}
	helperBin := netdHelperBinForOS()
	helperDir := filepath.Dir(helperBin)
	if err := os.MkdirAll(helperDir, 0o755); err != nil {
		return err
	}
	_ = os.Chown(helperDir, 0, 0)
	_ = os.Chmod(helperDir, 0o755)
	if err := atomicfile.Write(helperBin, data, 0o755, 0o755); err != nil {
		return fmt.Errorf("install %s: %w", helperBin, err)
	}
	_ = os.Chown(helperBin, 0, 0)
	_ = os.Chmod(helperBin, 0o755)

	rootStateDir := netdRootStateDirForOS()
	if err := os.MkdirAll(rootStateDir, 0o700); err != nil {
		return err
	}
	_ = os.Chown(rootStateDir, 0, 0)
	if err := verifyRootOwnedDir(rootStateDir); err != nil {
		return fmt.Errorf("helper state dir %s is not safely root-owned: %w", rootStateDir, err)
	}
	rootSock := netdRootSocketForOS()
	if err := os.MkdirAll(filepath.Dir(rootSock), 0o755); err != nil {
		return err
	}
	_ = os.Chown(filepath.Dir(rootSock), 0, 0)
	if err := verifyRootOwnedDir(filepath.Dir(rootSock)); err != nil {
		return fmt.Errorf("helper socket dir %s is not safely root-owned: %w", filepath.Dir(rootSock), err)
	}

	migrated, err := migrateLegacyTSGatewayState(u.HomeDir, rootStateDir)
	if err != nil {
		return err
	}

	if res, runErr := run.Run(ctx, runner.Command{Name: helperBin, Args: netdHelperInstallArgs(uid)}); runErr != nil {
		return fmt.Errorf("sw-netd helper install: %s: %w", strings.TrimSpace(string(res.Stderr)), runErr)
	}

	ver, ok := waitForMultiHelperVersion(ctx, rootSock, 8*time.Second)
	if !ok {
		return fmt.Errorf("LaunchDaemon %s started but %s did not answer with v2 protocol within 8s", netdHelperLabel, rootSock)
	}
	if structured(options.format) {
		return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{
			"installed":      true,
			"helper":         "sw-netd",
			"protocol":       ver.Protocol,
			"label":          netdHelperLabel,
			"plist":          netdHelperPlist,
			"socket":         rootSock,
			"compat_socket":  multiVPNRootSocketDarwin,
			"state_dir":      rootStateDir,
			"openvpn_binary": ovpnBin,
			"openvpn_sha256": ovpnSHA,
			"migrated_state": migrated,
			"warning":        warning,
			"user":           u.Username,
		})
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Installed sw-netd helper %s for %s (socket: %s).\nOpenVPN profiles can now connect from Somewhere Desktop and `sw vpn connect` without sudo.\n", netdHelperLabel, u.Username, rootSock)
	if warning != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Warning: %s\n", warning)
	}
	return err
}

func waitForMultiHelperVersion(ctx context.Context, sockPath string, timeout time.Duration) (multiHelperVersion, bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if v, pollErr := fetchMultiHelperVersion(ctx, sockPath); pollErr == nil && v.Protocol >= 2 {
			return v, true
		}
		select {
		case <-ctx.Done():
			return multiHelperVersion{}, false
		case <-time.After(150 * time.Millisecond):
		}
	}
	return multiHelperVersion{}, false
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

func installLinuxMultiHelper(cmd *cobra.Command, options *globalOptions, targetUser, openVPNSHA256 string, acceptUserWritableOpenVPN bool) error {
	u, uid, err := resolveTargetUser(targetUser)
	if err != nil {
		return err
	}
	if uid == 0 {
		return clierror.New("SW_ARGUMENTS_INVALID", "could not determine non-root user; pass --user <username>")
	}
	run := runner.ExecRunner{}
	ctx := cmd.Context()

	srcBin, err := findNetdForUser(u.HomeDir)
	if err != nil {
		return err
	}
	ovpnBin, ovpnSHA, warning, err := installPinnedOpenVPN(ctx, run, u.HomeDir, openVPNSHA256, acceptUserWritableOpenVPN)
	if err != nil {
		return err
	}

	// Clear any legacy global cap_net_admin capability on system openvpn so non-Somewhere
	// processes cannot abuse system openvpn to manipulate host routes.
	if hostOVPN, fErr := findSystemOpenVPN(); fErr == nil {
		if info, sErr := os.Stat(hostOVPN); sErr == nil && verifyRootOwnedFile(hostOVPN, info) == nil {
			if setcapBin, cErr := resolveSystemBin("setcap"); cErr == nil {
				_, _ = run.Run(ctx, runner.Command{Name: setcapBin, Args: []string{"-r", hostOVPN}, DiscardOutput: true})
			}
		}
	}

	systemctlBin, err := resolveSystemBin("systemctl")
	if err != nil {
		return fmt.Errorf("locate systemctl: %w", err)
	}
	// Stop & remove any legacy sw-vpnd-multi service and binary first (preserving bundled OpenVPN)
	// so `sw-netd helper install --compat-vpnd` encounters no legacy socket contention.
	_, _ = run.Run(ctx, runner.Command{Name: systemctlBin, Args: []string{"disable", "--now", "sw-vpnd-multi.service"}, DiscardOutput: true})
	if pkillBin, pErr := resolveSystemBin("pkill"); pErr == nil {
		_, _ = run.Run(ctx, runner.Command{Name: pkillBin, Args: []string{"-u", strconv.Itoa(uid), "-f", "sw-vpnd multi"}, DiscardOutput: true})
	}
	_ = os.Remove(multiVPNHelperSystemdUnit)
	_ = os.Remove(filepath.Join(multiVPNHelperDirLinux, "sw-vpnd-multi"))
	_ = os.Remove(filepath.Join(u.HomeDir, ".local", "state", "somewhere", "vpns", "control.sock"))

	data, err := os.ReadFile(srcBin) // #nosec G304 -- resolved sw-netd binary
	if err != nil {
		return fmt.Errorf("read %s: %w", srcBin, err)
	}
	helperBin := netdHelperBinForOS()
	helperDir := filepath.Dir(helperBin)
	if err := os.MkdirAll(helperDir, 0o755); err != nil {
		return err
	}
	_ = os.Chown(helperDir, 0, 0)
	_ = os.Chmod(helperDir, 0o755)
	if err := atomicfile.Write(helperBin, data, 0o755, 0o755); err != nil {
		return fmt.Errorf("install %s: %w", helperBin, err)
	}
	_ = os.Chown(helperBin, 0, 0)
	_ = os.Chmod(helperBin, 0o755)

	rootStateDir := netdRootStateDirForOS()
	if err := os.MkdirAll(rootStateDir, 0o700); err != nil {
		return err
	}
	_ = os.Chown(rootStateDir, 0, 0)
	if err := verifyRootOwnedDir(rootStateDir); err != nil {
		return fmt.Errorf("helper state dir %s is not safely root-owned: %w", rootStateDir, err)
	}

	migrated, err := migrateLegacyTSGatewayState(u.HomeDir, rootStateDir)
	if err != nil {
		return err
	}

	if res, runErr := run.Run(ctx, runner.Command{Name: helperBin, Args: netdHelperInstallArgs(uid)}); runErr != nil {
		return fmt.Errorf("sw-netd helper install: %s: %w", strings.TrimSpace(string(res.Stderr)), runErr)
	}

	rootSock := netdRootSocketForOS()
	ver, ok := waitForMultiHelperVersion(ctx, rootSock, 8*time.Second)
	if !ok {
		return fmt.Errorf("systemd unit sw-netd.service started but %s did not answer with v2 protocol within 8s; check journalctl -u sw-netd.service", rootSock)
	}
	if structured(options.format) {
		return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{
			"installed":      true,
			"helper":         "sw-netd",
			"protocol":       ver.Protocol,
			"unit":           netdHelperSystemdUnit,
			"socket":         rootSock,
			"compat_socket":  multiVPNRootSocketLinux,
			"state_dir":      rootStateDir,
			"openvpn_binary": ovpnBin,
			"openvpn_sha256": ovpnSHA,
			"migrated_state": migrated,
			"warning":        warning,
			"user":           u.Username,
		})
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Installed sw-netd.service for %s (socket: %s).\nOpenVPN profiles can now connect without sudo.\n", u.Username, rootSock)
	if warning != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Warning: %s\n", warning)
	}
	return err
}

func multiHelperUninstallPaths(goos string, removeOpenVPN bool) []string {
	switch goos {
	case "darwin":
		paths := []string{
			netdHelperPlist,
			netdHelperBinDarwin,
			multiVPNHelperPlist,
			filepath.Join(multiVPNHelperDirDarwin, "sw-vpnd-multi"),
			filepath.Join(multiVPNHelperDirLinux, "sw-vpnd-multi"),
		}
		if removeOpenVPN {
			paths = append(paths,
				filepath.Join(multiVPNHelperDirDarwin, "openvpn"),
				filepath.Join(multiVPNHelperDirLinux, "openvpn"),
			)
		}
		return paths
	case "linux":
		paths := []string{
			netdHelperSystemdUnit,
			netdHelperBinLinux,
			multiVPNHelperSystemdUnit,
			filepath.Join(multiVPNHelperDirLinux, "sw-vpnd-multi"),
		}
		if removeOpenVPN {
			paths = append(paths, filepath.Join(multiVPNHelperDirLinux, "openvpn"))
		}
		return paths
	default:
		return nil
	}
}

func runMultiHelperUninstall(cmd *cobra.Command, options *globalOptions, removeOpenVPN bool) error {
	if handled, err := maybeElevateMultiHelper(cmd, options, "uninstall"); handled {
		return err
	}
	paths := multiHelperUninstallPaths(runtime.GOOS, removeOpenVPN)
	switch runtime.GOOS {
	case "darwin":
		run := runner.ExecRunner{}
		_, _ = run.Run(cmd.Context(), runner.Command{Name: "/bin/launchctl", Args: []string{"bootout", "system/" + netdHelperLabel}, DiscardOutput: true})
		_, _ = run.Run(cmd.Context(), runner.Command{Name: "/bin/launchctl", Args: []string{"bootout", "system/" + multiVPNHelperLabel}, DiscardOutput: true})
		for _, p := range paths {
			_ = os.Remove(p)
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{
				"uninstalled":    true,
				"remove_openvpn": removeOpenVPN,
			})
		}
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "Removed %s (and any legacy %s).\n", netdHelperLabel, multiVPNHelperLabel)
		return err
	case "linux":
		run := runner.ExecRunner{}
		systemctlBin, systemctlErr := resolveSystemBin("systemctl")
		if systemctlErr == nil {
			_, _ = run.Run(cmd.Context(), runner.Command{Name: systemctlBin, Args: []string{"disable", "--now", "sw-netd.service"}, DiscardOutput: true})
			_, _ = run.Run(cmd.Context(), runner.Command{Name: systemctlBin, Args: []string{"disable", "--now", "sw-vpnd-multi.service"}, DiscardOutput: true})
		}
		for _, p := range paths {
			_ = os.Remove(p)
		}
		if systemctlErr == nil {
			_, _ = run.Run(cmd.Context(), runner.Command{Name: systemctlBin, Args: []string{"daemon-reload"}, DiscardOutput: true})
		}
		if ovpn, findErr := findSystemOpenVPN(); findErr == nil {
			if info, sErr := os.Stat(ovpn); sErr == nil && verifyRootOwnedFile(ovpn, info) == nil {
				if setcapBin, cErr := resolveSystemBin("setcap"); cErr == nil {
					_, _ = run.Run(cmd.Context(), runner.Command{Name: setcapBin, Args: []string{"-r", ovpn}, DiscardOutput: true})
				}
			}
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{
				"uninstalled":    true,
				"remove_openvpn": removeOpenVPN,
			})
		}
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "Removed sw-netd.service (and any legacy sw-vpnd-multi.service).\n")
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
	netdSock := netdRootSocketForOS()
	legacyRootSock := rootMultiVPNSocketForOS()
	legacySock := filepath.Join(u.HomeDir, ".local", "state", "somewhere", "vpns", "control.sock")
	sockPath := netdSock
	ver, verErr := fetchMultiHelperVersion(cmd.Context(), netdSock)
	socketAlive := verErr == nil
	if !socketAlive {
		if legacyVer, lErr := fetchMultiHelperVersion(cmd.Context(), legacyRootSock); lErr == nil {
			sockPath = legacyRootSock
			ver = legacyVer
			socketAlive = true
		} else if legacyVer, lErr := fetchMultiHelperVersion(cmd.Context(), legacySock); lErr == nil {
			sockPath = legacySock
			ver = legacyVer
			socketAlive = true
		}
	}
	installed := false
	legacyInstalled := false
	detail := ""
	switch runtime.GOOS {
	case "darwin":
		_, statErr := os.Stat(netdHelperPlist)
		installed = statErr == nil
		_, legErr := os.Stat(multiVPNHelperPlist)
		legacyInstalled = legErr == nil
		switch {
		case installed:
			detail = netdHelperPlist
		case legacyInstalled:
			detail = fmt.Sprintf("legacy %s installed (run: sw admin vpn multi-helper install to cut over to sw-netd)", multiVPNHelperPlist)
		default:
			detail = "not installed (run: sw admin vpn multi-helper install)"
		}
	case "linux":
		_, statErr := os.Stat(netdHelperSystemdUnit)
		installed = statErr == nil
		_, legErr := os.Stat(multiVPNHelperSystemdUnit)
		legacyInstalled = legErr == nil
		switch {
		case installed:
			detail = netdHelperSystemdUnit
		case legacyInstalled:
			detail = fmt.Sprintf("legacy %s installed (run: sw admin vpn multi-helper install to cut over to sw-netd)", multiVPNHelperSystemdUnit)
		default:
			detail = "not installed (run: sw admin vpn multi-helper install)"
		}
	}
	legacyOnly := !installed && legacyInstalled
	warning := ver.Warning
	if legacyOnly && warning == "" {
		warning = "legacy sw-vpnd-multi helper is still installed; run `sw admin vpn multi-helper install` to cut over to sw-netd"
	}
	if structured(options.format) {
		payload := map[string]any{
			"helper":           "sw-netd",
			"installed":        installed,
			"legacy_installed": legacyInstalled,
			"legacy_only":      legacyOnly,
			"socket_alive":     socketAlive,
			"socket":           sockPath,
			"protocol":         ver.Protocol,
			"root_mode":        ver.RootMode,
			"warning":          warning,
			"detail":           detail,
		}
		if len(ver.Features) > 0 {
			payload["features"] = ver.Features
		}
		if len(ver.RestoreErrors) > 0 {
			payload["restore_errors"] = ver.RestoreErrors
		}
		return output.Encode(cmd.OutOrStdout(), options.format, payload)
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "helper: sw-netd\ninstalled: %v (%s)\ncontrol socket: %s (reachable=%v, protocol=v%d)\n", installed, detail, sockPath, socketAlive, ver.Protocol)
	if len(ver.Features) > 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "features: %s\n", strings.Join(ver.Features, ", "))
	}
	if len(ver.RestoreErrors) > 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "restore errors: %s\n", strings.Join(ver.RestoreErrors, "; "))
	}
	if warning != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "warning: %s\n", warning)
	}
	return err
}
