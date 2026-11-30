package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type machineCPResult struct {
	Machine     string `json:"machine" yaml:"machine"`
	Instance    string `json:"instance,omitempty" yaml:"instance,omitempty"`
	Direction   string `json:"direction" yaml:"direction"`
	Source      string `json:"source" yaml:"source"`
	Destination string `json:"destination" yaml:"destination"`
	Bytes       int64  `json:"bytes" yaml:"bytes"`
	SHA256      string `json:"sha256" yaml:"sha256"`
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
	var timeoutSeconds int
	command := &cobra.Command{
		Use:   "cp <source> <destination>",
		Short: "Copy a file between this host and a running machine through swd",
		Long: "Copies a single file between the local host and a running machine across any compute provider\n" +
			"(Firecracker, Apple, Docker, Boat.dev, or other remote providers) through swd's machine.exec.v1.\n\n" +
			"Prefix the remote side with `<machine>:` (for example `boat-android/my-vm:/tmp/app.tar.gz` or `my-vm:app.apk`).\n" +
			"Relative remote paths resolve under the guest user's home directory. Verifies SHA-256 on both upload and download.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("timeout") && (timeoutSeconds < 1 || timeoutSeconds > maxMachineCPTimeoutSeconds) {
				return clierror.New(
					"SW_CP_TIMEOUT_INVALID",
					fmt.Sprintf("--timeout %d must be between 1 and %d seconds", timeoutSeconds, maxMachineCPTimeoutSeconds),
				)
			}
			srcMachine, srcPath, srcRemote := parseRemotePath(args[0])
			dstMachine, dstPath, dstRemote := parseRemotePath(args[1])
			if srcRemote == dstRemote {
				return clierror.New(
					"SW_CP_TARGET_INVALID",
					"exactly one of <source> or <destination> must be a remote <machine>:<path>",
				).WithHint("Example upload: sw machine cp ./app.tar.gz boat/my-vm:/tmp/app.tar.gz\nExample download: sw machine cp boat/my-vm:/tmp/app.apk ./app.apk")
			}

			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			localHost := localHostName(options.config)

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
				data, readErr := os.ReadFile(srcPath) // #nosec G304 -- user-selected local source path
				if readErr != nil {
					return clierror.New("SW_CP_SOURCE_UNREADABLE", fmt.Sprintf("cannot read %q", srcPath)).WithCause(readErr)
				}
				sum := sha256.Sum256(data)
				digest := hex.EncodeToString(sum[:])

				row, err := ensureDaemonMachine(cmd.Context(), access, localHost, "", dstMachine, false)
				if err != nil {
					return err
				}
				targetName := cmpOr(row.ProviderInstance, row.Fleet.Provider) + "/" + row.Fleet.Name
				if row.ProviderInstance == "" && row.Fleet.Provider == "" {
					targetName = row.Machine
				}
				if err := pushFileBytesViaDaemonExec(cmd.Context(), access, localHost, targetName, data, dstPath, mode, digest, timeoutSeconds); err != nil {
					return err
				}
				res := machineCPResult{
					Machine:     row.Machine,
					Instance:    row.ProviderInstance,
					Direction:   "upload",
					Source:      srcPath,
					Destination: dstPath,
					Bytes:       int64(len(data)),
					SHA256:      digest,
				}
				if structured(options.format) {
					return output.Encode(cmd.OutOrStdout(), options.format, res)
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "uploaded %s -> %s:%s (%d bytes, sha256:%s)\n",
					srcPath, cmpOr(row.ProviderInstance, row.Fleet.Provider)+"/"+row.Fleet.Name, dstPath, res.Bytes, res.SHA256[:12])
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
			targetName := cmpOr(row.ProviderInstance, row.Fleet.Provider) + "/" + row.Fleet.Name
			if row.ProviderInstance == "" && row.Fleet.Provider == "" {
				targetName = row.Machine
			}
			localDst := dstPath
			if info, statErr := os.Stat(localDst); statErr == nil && info.IsDir() {
				localDst = filepath.Join(localDst, filepath.Base(srcPath))
			}
			nBytes, digest, err := pullFileViaDaemonExec(cmd.Context(), access, localHost, targetName, srcPath, localDst, timeoutSeconds)
			if err != nil {
				return err
			}
			res := machineCPResult{
				Machine:     row.Machine,
				Instance:    row.ProviderInstance,
				Direction:   "download",
				Source:      srcPath,
				Destination: localDst,
				Bytes:       nBytes,
				SHA256:      digest,
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, res)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "downloaded %s:%s -> %s (%d bytes, sha256:%s)\n",
				cmpOr(row.ProviderInstance, row.Fleet.Provider)+"/"+row.Fleet.Name, srcPath, localDst, res.Bytes, res.SHA256[:12])
			return err
		},
	}
	command.Flags().StringVar(&modeText, "mode", "", "Octal file permissions on upload (defaults to local file mode)")
	command.Flags().IntVar(&timeoutSeconds, "timeout", 0, "Command timeout in seconds (1..=86400; defaults to 300)")
	return command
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
	execTimeout := resolveMachineCPTimeout(timeoutSeconds)
	octalMode := fmt.Sprintf("%04o", mode.Perm())
	script := `set -e; target="$1"; case "$target" in /*) ;; *) target="$HOME/$target" ;; esac; mkdir -p "$(dirname "$target")"; tmp="$target.sw-cp.$$"; cat > "$tmp"; if [ -n "$3" ]; then got=$(sha256sum "$tmp" | awk '{print $1}'); if [ "$got" != "$3" ]; then rm -f "$tmp"; echo "sha256 mismatch: got $got want $3" >&2; exit 1; fi; fi; chmod "$2" "$tmp"; mv -f "$tmp" "$target"`
	if len(data) <= 1400 {
		encoded := base64.StdEncoding.EncodeToString(data)
		inlineScript := `set -e; target="$1"; case "$target" in /*) ;; *) target="$HOME/$target" ;; esac; mkdir -p "$(dirname "$target")"; tmp="$target.sw-cp.$$"; base64 -d > "$tmp"; if [ -n "$3" ]; then got=$(sha256sum "$tmp" | awk '{print $1}'); if [ "$got" != "$3" ]; then rm -f "$tmp"; echo "sha256 mismatch: got $got want $3" >&2; exit 1; fi; fi; chmod "$2" "$tmp"; mv -f "$tmp" "$target"`
		res, execErr := runDaemonExec(ctx, access, daemonExecRequest{
			Machine:        target,
			Argv:           []string{"sh", "-c", inlineScript, "forge-cp", remotePath, octalMode, wantSHA256},
			Stdin:          encoded,
			TimeoutSeconds: execTimeout,
			LocalHost:      localHost,
		})
		if execErr != nil {
			return execErr
		}
		if res.Status != 0 {
			return clierror.New("SW_CP_UPLOAD_FAILED", fmt.Sprintf("guest file write failed (exit %d): %s", res.Status, strings.TrimSpace(res.Stderr)))
		}
		return nil
	}
	var outBuf, errBuf bytes.Buffer
	res, execErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:        target,
		Argv:           []string{"sh", "-c", script, "forge-cp", remotePath, octalMode, wantSHA256},
		TimeoutSeconds: execTimeout,
		Stream:         true,
		LocalHost:      localHost,
		StdinReader:    bytes.NewReader(data),
		StdoutWriter:   &outBuf,
		StderrWriter:   &errBuf,
	})
	if execErr != nil {
		return execErr
	}
	if res.Status != 0 {
		return clierror.New("SW_CP_UPLOAD_FAILED", fmt.Sprintf("guest file stream failed (exit %d): %s", res.Status, strings.TrimSpace(errBuf.String()+res.Stderr)))
	}
	return nil
}

func pullFileViaDaemonExec(ctx context.Context, access daemonAccess, localHost, target, remotePath, localPath string, timeoutSeconds int) (int64, string, error) {
	script := `set -e; target="$1"; case "$target" in /*) ;; *) target="$HOME/$target" ;; esac; if [ ! -f "$target" ]; then echo "file not found: $target" >&2; exit 2; fi; sha256sum "$target" | awk '{print $1}'; base64 "$target"`
	var outBuf, errBuf bytes.Buffer
	res, execErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:        target,
		Argv:           []string{"sh", "-c", script, "forge-cp", remotePath},
		TimeoutSeconds: resolveMachineCPTimeout(timeoutSeconds),
		LocalHost:      localHost,
		StdoutWriter:   &outBuf,
		StderrWriter:   &errBuf,
	})
	if execErr != nil {
		return 0, "", execErr
	}
	if res.Status != 0 {
		return 0, "", clierror.New("SW_CP_DOWNLOAD_FAILED", fmt.Sprintf("guest file read failed (exit %d): %s", res.Status, strings.TrimSpace(errBuf.String()+res.Stderr)))
	}
	rawOut := outBuf.String()
	if rawOut == "" {
		rawOut = res.Stdout
	}
	wantSHA, b64Body, ok := strings.Cut(rawOut, "\n")
	if !ok {
		return 0, "", clierror.New("SW_CP_DOWNLOAD_FAILED", "unexpected guest response while downloading file")
	}
	wantSHA = strings.TrimSpace(wantSHA)
	decoded, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, strings.NewReader(b64Body)))
	if err != nil {
		return 0, "", clierror.New("SW_CP_DOWNLOAD_FAILED", "cannot decode downloaded file stream").WithCause(err)
	}
	sum := sha256.Sum256(decoded)
	gotSHA := hex.EncodeToString(sum[:])
	if wantSHA != "" && gotSHA != wantSHA {
		return 0, "", clierror.New("SW_CP_CHECKSUM_MISMATCH", fmt.Sprintf("downloaded file checksum mismatch: got %s want %s", gotSHA, wantSHA))
	}
	if err := atomicfile.Write(localPath, decoded, 0o644, 0o755); err != nil {
		return 0, "", clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot write %q", localPath)).WithCause(err)
	}
	return int64(len(decoded)), gotSHA, nil
}
