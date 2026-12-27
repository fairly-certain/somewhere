package cli

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/spf13/cobra"
)

type machineCPResult struct {
	Machine            string `json:"machine" yaml:"machine"`
	Instance           string `json:"instance,omitempty" yaml:"instance,omitempty"`
	SourceMachine      string `json:"source_machine,omitempty" yaml:"source_machine,omitempty"`
	DestinationMachine string `json:"destination_machine,omitempty" yaml:"destination_machine,omitempty"`
	Direction          string `json:"direction" yaml:"direction"`
	Source             string `json:"source" yaml:"source"`
	Destination        string `json:"destination" yaml:"destination"`
	Bytes              int64  `json:"bytes" yaml:"bytes"`
	ResumedBytes       int64  `json:"resumed_bytes,omitempty" yaml:"resumed_bytes,omitempty"`
	Chunks             int    `json:"chunks,omitempty" yaml:"chunks,omitempty"`
	Route              string `json:"route,omitempty" yaml:"route,omitempty"`
	SHA256             string `json:"sha256" yaml:"sha256"`
}

const (
	defaultMachineCPTimeoutSeconds = 300
	maxMachineCPTimeoutSeconds     = 86400
)

func resolveMachineCPTimeout(timeoutSeconds int) int {
	if timeoutSeconds > 0 {
		return min(timeoutSeconds, maxMachineCPTimeoutSeconds)
	}
	return defaultMachineCPTimeoutSeconds
}

func newMachineCP(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var modeText string
	var resume bool
	var networkScopeFlag string
	var noNetwork bool
	timeoutFlag := newDurationSecondsFlag(0, "")
	command := &cobra.Command{
		Use:   "cp <source> <destination>",
		Short: "Copy a file between this host and a running machine (or between two machines) through swd",
		Long: "Copies a single file between the local host and a running machine, or between two running machines\n" +
			"across providers and federated hosts (Firecracker, Apple, Docker, Boat.dev, and other providers) through swd.\n\n" +
			"Prefix a remote side with `<machine>:` (for example `boat-android/my-vm:/tmp/app.tar.gz` or `my-vm:app.apk`).\n" +
			"Relative remote paths resolve under the guest user's home directory. Verifies SHA-256 on both upload and download.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			err := runMachineCP(cmd, options, daemon, args, modeText, resume, networkScopeFlag, noNetwork, timeoutFlag.seconds())
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			return nil
		},
	}
	command.Flags().StringVar(&modeText, "mode", "", "Octal file permissions on upload (defaults to local file mode)")
	command.Flags().BoolVar(&resume, "resume", false, "Retain and reuse verified partial staging chunks on download")
	command.Flags().StringVar(&networkScopeFlag, "network-scope", "", "Allowed network boundary: local_only, existing_control_only, or approved_network")
	command.Flags().BoolVar(&noNetwork, "no-network", false, "Forbid cloud and cross-host peer transfers (shorthand for --network-scope=local_only)")
	command.Flags().Var(timeoutFlag, "timeout", "Command timeout in seconds or a Go duration (e.g. 10m; 1..=86400; defaults to 300)")
	return command
}

func runMachineCP(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, args []string, modeText string, resume bool, networkScopeFlag string, noNetwork bool, timeoutSeconds int) error {
	if cmd.Flags().Changed("timeout") && (timeoutSeconds < 1 || timeoutSeconds > maxMachineCPTimeoutSeconds) {
		return clierror.New(
			"SW_CP_TIMEOUT_INVALID",
			fmt.Sprintf("--timeout %d must be between 1 and %d seconds", timeoutSeconds, maxMachineCPTimeoutSeconds),
		)
	}
	networkScope, scopeErr := resolveMachineCPNetworkScope(networkScopeFlag, noNetwork)
	if scopeErr != nil {
		return scopeErr
	}
	srcMachine, srcPath, srcRemote := parseRemotePath(args[0])
	dstMachine, dstPath, dstRemote := parseRemotePath(args[1])
	if !srcRemote && !dstRemote {
		return clierror.New(
			"SW_CP_TARGET_INVALID",
			"at least one of <source> or <destination> must be a remote <machine>:<path>",
		).WithHint("Example upload: sw machine cp ./app.tar.gz boat/my-vm:/tmp/app.tar.gz\nExample download: sw machine cp boat/my-vm:/tmp/app.apk ./app.apk\nExample cross-machine: sw machine cp docker/app:/out/app.bin apple/mac:/tmp/app.bin").
			WithNextCommand("sw machine cp --help")
	}

	access, err := daemon.open(cmd)
	if err != nil {
		return err
	}
	localHost := localHostName(options.config)

	if srcRemote && dstRemote {
		if strings.TrimSpace(srcPath) == "" || strings.TrimSpace(dstPath) == "" {
			return clierror.New("SW_CP_TARGET_INVALID", "both remote source and destination paths must not be empty")
		}
		mode := os.FileMode(0o644)
		modeExplicit := strings.TrimSpace(modeText) != ""
		if modeExplicit {
			parsed, parseErr := strconv.ParseUint(strings.TrimSpace(modeText), 8, 32)
			if parseErr != nil || parsed > 0o777 {
				return clierror.New("SW_CP_MODE_INVALID", fmt.Sprintf("--mode %q must be an octal permission such as 0644 or 0755", modeText))
			}
			mode = os.FileMode(parsed)
		}
		srcRow, err := ensureDaemonMachine(cmd.Context(), access, localHost, "", srcMachine, false)
		if err != nil {
			return err
		}
		dstRow, err := ensureDaemonMachine(cmd.Context(), access, localHost, "", dstMachine, false)
		if err != nil {
			return err
		}
		if err := enforceMachineCPNetworkScope(networkScope, localHost, srcRow, dstRow); err != nil {
			return err
		}
		res, err := copyMachineToMachine(cmd.Context(), access, localHost, srcRow, srcPath, dstRow, dstPath, mode, modeExplicit, networkScope, resume, timeoutSeconds)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return encodeOutput(cmd.OutOrStdout(), options.format, res)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "copied %s -> %s (%d bytes, route=%s, sha256:%s)\n",
			res.Source, res.Destination, res.Bytes, res.Route, res.SHA256[:min(12, len(res.SHA256))])
		return err
	}

	if dstRemote {
		if strings.TrimSpace(dstPath) == "" {
			return clierror.New("SW_CP_TARGET_INVALID", "remote destination path must not be empty")
		}
		info, statErr := os.Stat(srcPath)
		if statErr != nil {
			return clierror.New("SW_CP_SOURCE_UNREADABLE", fmt.Sprintf("cannot read %q", srcPath)).WithCause(statErr)
		}
		if info.IsDir() {
			return clierror.New("SW_CP_SOURCE_IS_DIR", fmt.Sprintf("%q is a directory; archive it first (for example tar -czf)", srcPath))
		}
		mode := info.Mode().Perm()
		if mode == 0 {
			mode = 0o644
		}
		if strings.TrimSpace(modeText) != "" {
			parsed, parseErr := strconv.ParseUint(strings.TrimSpace(modeText), 8, 32)
			if parseErr != nil || parsed > 0o777 {
				return clierror.New("SW_CP_MODE_INVALID", fmt.Sprintf("--mode %q must be an octal permission such as 0644 or 0755", modeText))
			}
			mode = os.FileMode(parsed)
		}
		row, err := ensureDaemonMachine(cmd.Context(), access, localHost, "", dstMachine, false)
		if err != nil {
			return err
		}
		if err := enforceMachineCPNetworkScope(networkScope, localHost, row); err != nil {
			return err
		}
		var res machineCPResult
		handled := false
		if !resume {
			res, handled, err = tryNativeMachineTransfer(cmd, options, access, localHost, row, "upload", srcPath, dstPath, mode, true, networkScope)
			if err != nil {
				return err
			}
		}
		if !handled {
			targetName := qualifiedMachineTarget(row)
			upRes, upErr := pushFileFromDiskViaDaemonExec(cmd.Context(), access, localHost, targetName, srcPath, dstPath, mode, timeoutSeconds)
			if upErr != nil {
				return upErr
			}
			res = machineCPResult{
				Machine:     row.Machine,
				Instance:    row.ProviderInstance,
				Direction:   "upload",
				Source:      srcPath,
				Destination: dstPath,
				Bytes:       int64(upRes.Bytes),
				Chunks:      upRes.Chunks,
				Route:       "exec-ranges",
				SHA256:      upRes.SHA256,
			}
			if upRes.Chunks <= 1 {
				res.Route = "exec-inline"
			}
		}
		if structured(options.format) {
			return encodeOutput(cmd.OutOrStdout(), options.format, res)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "uploaded %s -> %s:%s (%d bytes, sha256:%s)\n",
			srcPath, cmpOr(row.ProviderInstance, row.Fleet.Provider)+"/"+row.Fleet.Name, dstPath, res.Bytes, res.SHA256[:min(12, len(res.SHA256))])
		return err
	}

	// Download: guest -> host.
	if strings.TrimSpace(srcPath) == "" {
		return clierror.New("SW_CP_TARGET_INVALID", "remote source path must not be empty")
	}
	row, err := ensureDaemonMachine(cmd.Context(), access, localHost, "", srcMachine, false)
	if err != nil {
		return err
	}
	if err := enforceMachineCPNetworkScope(networkScope, localHost, row); err != nil {
		return err
	}
	localDst := dstPath
	if info, statErr := os.Stat(localDst); statErr == nil && info.IsDir() {
		localDst = filepath.Join(localDst, filepath.Base(srcPath))
	}
	var res machineCPResult
	handled := false
	if !resume {
		res, handled, err = tryNativeMachineTransfer(cmd, options, access, localHost, row, "download", localDst, srcPath, 0, false, networkScope)
		if err != nil {
			return err
		}
	}
	if !handled {
		targetName := qualifiedMachineTarget(row)
		dlRes, dlErr := downloadVerifiedFileViaDaemonExec(cmd.Context(), access, verifiedDownloadRequest{
			Machine:            targetName,
			LocalHost:          localHost,
			RemotePath:         srcPath,
			LocalPath:          localDst,
			ExpandRelativeHome: true,
			Resume:             resume,
			TimeoutSeconds:     resolveMachineCPTimeout(timeoutSeconds),
			Arg0:               "forge-cp",
		})
		if dlErr != nil {
			return dlErr
		}
		res = machineCPResult{
			Machine:      row.Machine,
			Instance:     row.ProviderInstance,
			Direction:    "download",
			Source:       srcPath,
			Destination:  localDst,
			Bytes:        dlRes.Bytes,
			ResumedBytes: dlRes.ResumedBytes,
			Chunks:       dlRes.Chunks,
			Route:        dlRes.Route,
			SHA256:       dlRes.SHA256,
		}
	}
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, res)
	}
	extra := ""
	if res.Chunks > 1 {
		extra = fmt.Sprintf(", %d chunks", res.Chunks)
		if res.ResumedBytes > 0 {
			extra += fmt.Sprintf(", %d bytes resumed", res.ResumedBytes)
		}
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "downloaded %s:%s -> %s (%d bytes%s, sha256:%s)\n",
		cmpOr(row.ProviderInstance, row.Fleet.Provider)+"/"+row.Fleet.Name, srcPath, localDst, res.Bytes, extra, res.SHA256[:min(12, len(res.SHA256))])
	return err
}

// parseRemotePath splits `<machine>:<path>` while treating local paths (starting with
// `/`, `./`, `../`, or `~`, or containing no `:`) as host paths.
func parseRemotePath(spec string) (machineName, path string, isRemote bool) {
	if strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") || strings.HasPrefix(spec, "~") {
		return "", spec, false
	}
	head, tail, ok := strings.Cut(spec, ":")
	if !ok || strings.TrimSpace(head) == "" {
		return "", spec, false
	}
	// Avoid mistaking Windows drive letters like C:\foo.
	if len(head) == 1 && (strings.HasPrefix(tail, `\`) || strings.HasPrefix(tail, "/")) {
		return "", spec, false
	}
	return head, tail, true
}

func pushFileBytesViaDaemonExec(ctx context.Context, access daemonAccess, localHost, target string, data []byte, remotePath string, mode os.FileMode, wantSHA256 string, timeoutSeconds int) error {
	_ = wantSHA256
	execTimeout := resolveMachineCPTimeout(timeoutSeconds)
	octalMode := fmt.Sprintf("%04o", mode.Perm())
	_, err := uploadVerifiedFileViaDaemonExec(ctx, access, verifiedUploadRequest{
		Machine:            target,
		LocalHost:          localHost,
		TargetPath:         remotePath,
		ExpandRelativeHome: true,
		Mkdir:              true,
		Mode:               octalMode,
		Data:               data,
		TimeoutSeconds:     execTimeout,
		Arg0:               "forge-cp",
		FailCode:           "SW_CP_UPLOAD_FAILED",
		MismatchCode:       "SW_CP_CHECKSUM_MISMATCH",
	})
	return err
}

func pushFileFromDiskViaDaemonExec(ctx context.Context, access daemonAccess, localHost, target, localPath, remotePath string, mode os.FileMode, timeoutSeconds int) (verifiedUploadResult, error) {
	execTimeout := resolveMachineCPTimeout(timeoutSeconds)
	octalMode := fmt.Sprintf("%04o", mode.Perm())
	return uploadVerifiedFileFromDiskViaDaemonExec(ctx, access, verifiedUploadRequest{
		Machine:            target,
		LocalHost:          localHost,
		TargetPath:         remotePath,
		ExpandRelativeHome: true,
		Mkdir:              true,
		Mode:               octalMode,
		DataPath:           localPath,
		TimeoutSeconds:     execTimeout,
		Arg0:               "forge-cp",
		FailCode:           "SW_CP_UPLOAD_FAILED",
		MismatchCode:       "SW_CP_CHECKSUM_MISMATCH",
	})
}

func pullFileViaDaemonExec(ctx context.Context, access daemonAccess, localHost, target, remotePath, localPath string, timeoutSeconds int) (int64, string, error) {
	res, err := downloadVerifiedFileViaDaemonExec(ctx, access, verifiedDownloadRequest{
		Machine:            target,
		LocalHost:          localHost,
		RemotePath:         remotePath,
		LocalPath:          localPath,
		ExpandRelativeHome: true,
		Resume:             false,
		TimeoutSeconds:     resolveMachineCPTimeout(timeoutSeconds),
		Arg0:               "forge-cp",
	})
	if err != nil {
		return 0, "", err
	}
	return res.Bytes, res.SHA256, nil
}

func resolveNativeTransferLocalPath(raw string) (string, bool) {
	if strings.TrimSpace(raw) == "" || strings.ContainsRune(raw, 0) {
		return "", false
	}
	abs, err := filepath.Abs(raw)
	if err != nil || !filepath.IsAbs(abs) {
		return "", false
	}
	for _, seg := range strings.Split(filepath.ToSlash(abs), "/") {
		if seg == ".." {
			return "", false
		}
	}
	return abs, true
}

func isNativeTransferFallbackError(err error) bool {
	if err == nil {
		return false
	}
	switch cliErrorCode(err) {
	case "SW_CAPABILITY_UNKNOWN", "SW_TRANSFER_UNSUPPORTED", "SW_TRANSFER_PATH_UNSAFE":
		return true
	}
	return false
}

func decodeTransferPlanRoute(res *map[string]any) string {
	if res == nil || len(*res) == 0 {
		return ""
	}
	if route, ok := (*res)["route_kind"].(string); ok && strings.TrimSpace(route) != "" {
		return strings.TrimSpace(route)
	}
	if route, ok := (*res)["route"].(string); ok && strings.TrimSpace(route) != "" {
		return strings.TrimSpace(route)
	}
	if nested, ok := (*res)["machine"].(map[string]any); ok {
		if route, ok := nested["route_kind"].(string); ok && strings.TrimSpace(route) != "" {
			return strings.TrimSpace(route)
		}
	}
	return ""
}

// tryNativeMachineTransfer routes local-host upload/download transfers through
// machine.transfer.plan.v1 and machine.transfer.v1 when the provider advertises
// a native Tier A/B route (local_binary or broker_stream). It returns handled=false
// for bounded_exec or capability/path fallbacks so exec transfer takes over cleanly.
func tryNativeMachineTransfer(
	cmd *cobra.Command,
	options *globalOptions,
	access daemonAccess,
	localHost string,
	row viewMachine,
	direction string,
	localPath string,
	remotePath string,
	mode os.FileMode,
	includeMode bool,
	networkScope string,
) (machineCPResult, bool, error) {
	if requiredScopeForMachine(localHost, row) == transferScopeApprovedNetwork {
		return machineCPResult{}, false, nil
	}
	if strings.HasPrefix(strings.TrimSpace(remotePath), "~") {
		return machineCPResult{}, false, nil
	}
	absLocalPath, ok := resolveNativeTransferLocalPath(localPath)
	if !ok {
		return machineCPResult{}, false, nil
	}
	targetName := qualifiedMachineTarget(row)
	planArgs := map[string]any{
		"machine":       targetName,
		"direction":     direction,
		"remote_path":   remotePath,
		"network_scope": networkScope,
	}
	if inst := strings.TrimSpace(row.ProviderInstance); inst != "" {
		planArgs["instance"] = inst
	}
	planOp, err := submitAndFollowUp(cmd, options, access, capability.MachineTransferPlanV1, "", false, planArgs)
	if err != nil {
		if isNativeTransferFallbackError(err) {
			return machineCPResult{}, false, nil
		}
		return machineCPResult{}, false, err
	}
	route := decodeTransferPlanRoute(planOp.Result)
	if route != "local_binary" && route != "broker_stream" {
		return machineCPResult{}, false, nil
	}

	txArgs := map[string]any{
		"machine":       targetName,
		"direction":     direction,
		"local_path":    absLocalPath,
		"remote_path":   remotePath,
		"network_scope": networkScope,
	}
	if inst := strings.TrimSpace(row.ProviderInstance); inst != "" {
		txArgs["instance"] = inst
	}
	if includeMode {
		txArgs["mode"] = uint32(mode.Perm())
	}
	txOp, err := submitAndFollowUp(cmd, options, access, capability.MachineTransferV1, "", false, txArgs)
	if err != nil {
		if isNativeTransferFallbackError(err) {
			return machineCPResult{}, false, nil
		}
		return machineCPResult{}, false, err
	}
	tr, ok := decodeTransferRowFromResult(txOp.Result)
	if !ok {
		return machineCPResult{}, false, clierror.New("SW_TRANSFER_FAILED", "swd returned an unreadable machine.transfer.v1 result")
	}
	src := localPath
	dst := remotePath
	if direction == "download" {
		src = remotePath
		dst = localPath
	}
	sizeBytes := int64(math.MaxInt64)
	if tr.SizeBytes <= math.MaxInt64 {
		sizeBytes = int64(tr.SizeBytes)
	}
	return machineCPResult{
		Machine:     row.Machine,
		Instance:    row.ProviderInstance,
		Direction:   direction,
		Source:      src,
		Destination: dst,
		Bytes:       sizeBytes,
		Route:       cmpOr(tr.RouteKind, route),
		SHA256:      tr.SHA256,
	}, true, nil
}
