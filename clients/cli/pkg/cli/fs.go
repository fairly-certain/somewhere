package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

func newFSCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{
		Use:   "fs",
		Short: "Read, write, patch, search, list, and run commands inside a running machine through swd",
		Long: "First-class guest filesystem primitives backed by swd's workspace verbs: read, search and ls are answered by " +
			"workspace.{read,search,list}.v1 outside any Operation (falling back to the matching workspace Intent " +
			"when policy declines fast reads), write and exact patches are workspace.patch.v1 steps that " +
			"workspace.revert.v1 can undo, sync uploads many files in one verified archive, " +
			"and run executes commands via workspace.run.v1 without a login shell. " +
			"Absolute paths, binary files, --mode, --diff, payloads over 4 MiB and older daemons use machine.exec.v1. " +
			"Supports --repo for manifest repositories under ~/stack, --root for arbitrary relative paths under ~, and -o json.",
		Args: cobra.NoArgs,
	}
	command.AddCommand(
		newFSReadCommand(options, daemon),
		newFSWriteCommand(options, daemon),
		newFSSyncCommand(options, daemon),
		newFSPatchCommand(options, daemon),
		newFSLSCommand(options, daemon),
		newFSSearchCommand(options, daemon),
		newFSOutlineCommand(options, daemon),
		newFSCapsuleCommand(options, daemon),
		newFSEvalCommand(options, daemon),
		newFSRunCommand(options, daemon),
		newTransferCommand(options, daemon),
		newArtifactsCommand(options, daemon),
	)
	return command
}

func resolveFSScope(repoName, rootDir string) (execDir, resolvedRepo, resolvedRoot string, err error) {
	if strings.TrimSpace(repoName) != "" && strings.TrimSpace(rootDir) != "" {
		return "", "", "", clierror.New("SW_FS_SCOPE_INVALID", "specify either --repo or --root, not both")
	}
	if strings.TrimSpace(repoName) != "" {
		dir, repo, repoErr := resolveFSRepoDir(repoName)
		return dir, repo, "", repoErr
	}
	if strings.TrimSpace(rootDir) == "" {
		return "", "", "", nil
	}
	dir, root, rootErr := resolveFSRootDir(rootDir)
	return dir, "", root, rootErr
}

func resolveFSRootDir(rootDir string) (execDir, resolvedRoot string, err error) {
	for _, r := range rootDir {
		if r < 0x20 || r == 0x7f {
			return "", "", clierror.New("SW_FS_ROOT_INVALID", fmt.Sprintf("invalid --root %q: control characters are not allowed", rootDir))
		}
	}
	trimmed := strings.TrimSpace(rootDir)
	if trimmed == "~" || trimmed == "~/" || trimmed == "." {
		return "", "~", nil
	}
	trimmed = strings.TrimPrefix(trimmed, "~/")
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "~") || strings.Contains(trimmed, "\\") {
		return "", "", clierror.New("SW_FS_ROOT_INVALID", fmt.Sprintf("invalid --root %q: must be ~ or a clean relative path under ~", rootDir))
	}
	candidate := strings.TrimSuffix(trimmed, "/")
	for _, part := range strings.Split(candidate, "/") {
		if part == "" || part == "." || part == ".." {
			return "", "", clierror.New("SW_FS_ROOT_INVALID", fmt.Sprintf("invalid --root %q: must be ~ or a clean relative path under ~", rootDir))
		}
	}
	clean := path.Clean(candidate)
	if clean != candidate || clean == "." || clean == ".." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") {
		return "", "", clierror.New("SW_FS_ROOT_INVALID", fmt.Sprintf("invalid --root %q: must be ~ or a clean relative path under ~", rootDir))
	}
	return clean, "~/" + clean, nil
}

func resolveFSRepoDir(repoName string) (dir, resolvedRepo string, err error) {
	for _, r := range repoName {
		if r < 0x20 || r == 0x7f {
			return "", "", clierror.New("SW_REPOSITORY_REFERENCE_INVALID", fmt.Sprintf("invalid --repo %q: control characters are not allowed", repoName))
		}
	}
	trimmed := strings.TrimSpace(repoName)
	if trimmed == "" {
		return "", "", nil
	}
	manifest, err := loadEmbeddedRepoManifest()
	if err != nil {
		return "", "", err
	}
	entry, err := manifest.Resolve(trimmed)
	if err == nil {
		return path.Join("stack", entry.Path), entry.Path, nil
	}
	var typed *clierror.Error
	if errors.As(err, &typed) && typed.Code == "SW_REPOSITORY_REFERENCE_AMBIGUOUS" {
		return "", "", err
	}
	clean, cleanErr := cleanRelativeRepoPath(trimmed)
	if cleanErr != nil {
		return "", "", cleanErr
	}
	return path.Join("stack", clean), clean, nil
}

// cleanRelativeRepoPath validates a non-manifest --repo value as a clean relative path under ~/stack.
func cleanRelativeRepoPath(trimmed string) (string, error) {
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "~") || strings.Contains(trimmed, "\\") {
		return "", clierror.New("SW_REPOSITORY_REFERENCE_INVALID", fmt.Sprintf("invalid --repo %q: must be a clean relative path under ~/stack", trimmed))
	}
	candidate := strings.TrimSuffix(trimmed, "/")
	if candidate == "" || candidate == "." {
		return "", clierror.New("SW_REPOSITORY_REFERENCE_INVALID", fmt.Sprintf("invalid --repo %q: must be a clean relative path under ~/stack", trimmed))
	}
	for _, part := range strings.Split(candidate, "/") {
		if part == "" || part == "." || part == ".." {
			return "", clierror.New("SW_REPOSITORY_REFERENCE_INVALID", fmt.Sprintf("invalid --repo %q: must be a clean relative path under ~/stack", trimmed))
		}
	}
	clean := path.Clean(candidate)
	if clean != candidate || clean == "." || clean == ".." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") {
		return "", clierror.New("SW_REPOSITORY_REFERENCE_INVALID", fmt.Sprintf("invalid --repo %q: must be a clean relative path under ~/stack", trimmed))
	}
	return clean, nil
}

// parseLineRange parses 1-indexed inclusive line ranges: "10:50", ":50", "10:", or "42".
func parseLineRange(spec string) (startLine, endLine int, err error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, 0, nil
	}
	if !strings.Contains(spec, ":") {
		n, convErr := strconv.Atoi(spec)
		if convErr != nil || n < 1 {
			return 0, 0, clierror.New("SW_FS_LINES_INVALID", fmt.Sprintf("invalid --lines %q: expected start:end or a positive line number", spec))
		}
		return n, n, nil
	}
	left, right, _ := strings.Cut(spec, ":")
	startLine = 1
	if strings.TrimSpace(left) != "" {
		n, convErr := strconv.Atoi(strings.TrimSpace(left))
		if convErr != nil || n < 1 {
			return 0, 0, clierror.New("SW_FS_LINES_INVALID", fmt.Sprintf("invalid --lines start %q: must be >= 1", left))
		}
		startLine = n
	}
	if strings.TrimSpace(right) != "" {
		n, convErr := strconv.Atoi(strings.TrimSpace(right))
		if convErr != nil || n < startLine {
			return 0, 0, clierror.New("SW_FS_LINES_INVALID", fmt.Sprintf("invalid --lines end %q: must be >= %d", right, startLine))
		}
		endLine = n
	}
	return startLine, endLine, nil
}

type fsReadRecord struct {
	Machine   string `json:"machine" yaml:"machine"`
	Path      string `json:"path" yaml:"path"`
	Repo      string `json:"repo,omitempty" yaml:"repo,omitempty"`
	Lines     string `json:"lines,omitempty" yaml:"lines,omitempty"`
	Content   string `json:"content" yaml:"content"`
	Bytes     int    `json:"bytes" yaml:"bytes"`
	Truncated bool   `json:"truncated" yaml:"truncated"`
}

func newFSReadCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var repoName, rootDir, lineSpec string
	command := &cobra.Command{
		Use:   "read <machine> <path>",
		Short: "Read a file (or line range) from a running machine",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, resolvedRepo, resolvedRoot, err := resolveFSScope(repoName, rootDir)
			if err != nil {
				return err
			}
			startLine, endLine, err := parseLineRange(lineSpec)
			if err != nil {
				return err
			}
			targetPath := args[1]
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			if workspaceScoped(targetPath) {
				machine, _, err := resolveDaemonMachine(cmd.Context(), access, localHostName(options.config), args[0])
				if err != nil {
					return err
				}
				content, err := fastReadFile(cmd, access, machine, resolvedRepo, resolvedRoot, targetPath, startLine, endLine)
				if err == nil {
					return writeFSRead(cmd, options, fsReadRecord{
						Machine: machine, Path: targetPath, Repo: resolvedRepo, Lines: lineSpec,
						Content: content, Bytes: len(content),
					})
				}
				if !errors.Is(err, errFSFallback) {
					return err
				}
			}
			var argv []string
			// Encode whole-file fallback reads with base64 so binary bytes survive
			// machine.exec.v1's UTF-8 stdout framing without U+FFFD corruption.
			base64Whole := startLine == 0 && endLine == 0
			if isGuestTildePath(targetPath) {
				// Expand a leading "~" or "~/" to the guest $HOME; the path stays a
				// positional "$1", never interpolated, so hostile paths stay safe.
				// Use stdin redirection so GNU, BusyBox, and BSD base64/sed behave identically
				// and dash-leading filenames never parse as options.
				var command string
				switch {
				case base64Whole:
					command = `base64 < "$target"`
				case endLine == 0:
					command = fmt.Sprintf(`sed -n '%d,$p' < "$target"`, startLine)
				default:
					command = fmt.Sprintf(`sed -n '%d,%dp' < "$target"`, startLine, endLine)
				}
				argv = []string{"sh", "-c", guestTargetPrefix(false) + command, "forge-fs-read", targetPath}
			} else {
				var command string
				switch {
				case base64Whole:
					command = `base64 < "$1"`
				case endLine == 0:
					command = fmt.Sprintf(`sed -n '%d,$p' < "$1"`, startLine)
				default:
					command = fmt.Sprintf(`sed -n '%d,%dp' < "$1"`, startLine, endLine)
				}
				argv = []string{"sh", "-c", command, "forge-fs-read", targetPath}
			}
			res, err := runDaemonExec(cmd.Context(), access, daemonExecRequest{
				Machine:   args[0],
				Argv:      argv,
				Dir:       dir,
				LocalHost: localHostName(options.config),
			})
			if err != nil {
				return err
			}
			if res.Status != 0 {
				msg := strings.TrimSpace(res.Stderr)
				if msg == "" {
					msg = fmt.Sprintf("cannot read %q (exit %d)", targetPath, res.Status)
				}
				return clierror.New("SW_FS_READ_FAILED", msg).WithExitCode(res.Status)
			}
			content := res.Stdout
			if base64Whole {
				if res.Truncated {
					return clierror.New("SW_FS_READ_TRUNCATED", fmt.Sprintf("cannot read %q: fallback output was truncated before base64 decoding", targetPath))
				}
				decoded, decErr := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.ReplaceAll(content, "\n", ""), "\r", ""))
				if decErr != nil {
					return clierror.New("SW_FS_READ_FAILED", fmt.Sprintf("cannot decode %q: %v", targetPath, decErr))
				}
				content = string(decoded)
			}
			return writeFSRead(cmd, options, fsReadRecord{
				Machine:   res.Machine,
				Path:      targetPath,
				Repo:      resolvedRepo,
				Lines:     lineSpec,
				Content:   content,
				Bytes:     len(content),
				Truncated: res.Truncated,
			})
		},
	}
	command.Flags().StringVar(&lineSpec, "lines", "", "1-indexed inclusive line range (e.g. 10:50, :100, 20:, or 42)")
	command.Flags().StringVar(&repoName, "repo", "", "Resolve relative paths inside a manifest repository or a relative path under ~/stack")
	command.Flags().StringVar(&rootDir, "root", "", "Resolve relative paths inside a directory under ~ (e.g. ~/work or eval-bench/turn8)")
	return command
}

// writeFSRead prints what forge fs read read: the record, or the content alone.
func writeFSRead(cmd *cobra.Command, options *globalOptions, rec fsReadRecord) error {
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, rec)
	}
	_, err := io.WriteString(cmd.OutOrStdout(), rec.Content)
	return err
}

type fsWriteRecord struct {
	// Operation is the workspace.patch.v1 step that wrote the file, which workspace.revert.v1 undoes.
	Operation string `json:"operation,omitempty" yaml:"operation,omitempty"`
	Machine   string `json:"machine" yaml:"machine"`
	Path      string `json:"path" yaml:"path"`
	Repo      string `json:"repo,omitempty" yaml:"repo,omitempty"`
	Bytes     int    `json:"bytes" yaml:"bytes"`
	SHA256    string `json:"sha256,omitempty" yaml:"sha256,omitempty"`
	Written   bool   `json:"written" yaml:"written"`
}

func newFSWriteCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var repoName, rootDir, fromFile, mode string
	var mkdir, stream bool
	command := &cobra.Command{
		Use:   "write <machine> <path>",
		Short: "Atomically write stdin or a local file into a running machine",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, resolvedRepo, resolvedRoot, err := resolveFSScope(repoName, rootDir)
			if err != nil {
				return err
			}
			if mode != "" {
				if _, parseErr := strconv.ParseUint(mode, 8, 32); parseErr != nil {
					return clierror.New("SW_FS_MODE_INVALID", fmt.Sprintf("invalid octal --mode %q", mode))
				}
			}
			var data []byte
			if fromFile != "" {
				data, err = os.ReadFile(fromFile) // #nosec G304 -- user-selected local source file
				if err != nil {
					return clierror.New("SW_FS_SOURCE_UNREADABLE", fmt.Sprintf("cannot read --from %q", fromFile)).WithCause(err)
				}
			} else {
				data, err = io.ReadAll(cmd.InOrStdin())
				if err != nil {
					return err
				}
			}
			targetPath := args[1]
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			if !stream && mode == "" && workspaceScoped(targetPath) {
				machine, _, err := resolveDaemonMachine(cmd.Context(), access, localHostName(options.config), args[0])
				if err != nil {
					return err
				}
				patch := workspaceArguments(machine, resolvedRepo, resolvedRoot)
				patch["edits"] = []any{writeFileEdit(targetPath, data, mkdir)}
				out, err := workspacePatch(cmd, access, patch)
				if err == nil {
					return writeFSWrite(cmd, options, fsWriteRecord{
						Operation: out.Operation, Machine: machine, Path: targetPath, Repo: resolvedRepo,
						Bytes: len(data), Written: true,
					})
				}
				if !errors.Is(err, errFSFallback) {
					return err
				}
			}
			uploaded, err := uploadVerifiedFileViaDaemonExec(cmd.Context(), access, verifiedUploadRequest{
				Machine:      args[0],
				Dir:          dir,
				LocalHost:    localHostName(options.config),
				TargetPath:   targetPath,
				Mkdir:        mkdir,
				Mode:         mode,
				ForceStream:  stream,
				Data:         data,
				Arg0:         "forge-fs-write",
				FailCode:     "SW_FS_WRITE_FAILED",
				MismatchCode: "SW_FS_WRITE_CHECKSUM_MISMATCH",
			})
			if err != nil {
				return err
			}
			return writeFSWrite(cmd, options, fsWriteRecord{
				Machine: uploaded.Machine,
				Path:    targetPath,
				Repo:    resolvedRepo,
				Bytes:   uploaded.Bytes,
				SHA256:  uploaded.SHA256,
				Written: true,
			})
		},
	}
	command.Flags().StringVar(&fromFile, "from", "", "Read file bytes from this host path instead of stdin")
	command.Flags().StringVar(&repoName, "repo", "", "Resolve relative paths inside a manifest repository or a relative path under ~/stack")
	command.Flags().StringVar(&rootDir, "root", "", "Resolve relative paths inside a directory under ~ (e.g. ~/work or eval-bench/turn8)")
	command.Flags().BoolVar(&mkdir, "mkdir", true, "Create parent directories if they do not exist")
	command.Flags().StringVar(&mode, "mode", "", "Optional octal file mode (e.g. 0644 or 0755)")
	command.Flags().BoolVar(&stream, "stream", false, "Stream file bytes over the terminal channel instead of inlining stdin in the operation intent")
	return command
}

// writeFSWrite prints what forge fs write wrote.
func writeFSWrite(cmd *cobra.Command, options *globalOptions, rec fsWriteRecord) error {
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, rec)
	}
	if !options.quiet && options.format != output.Quiet {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "wrote %d bytes to %s:%s\n", rec.Bytes, rec.Machine, rec.Path)
	}
	return nil
}

const guestExactPatchPy = `import json, os, sys
req = json.load(sys.stdin)
path, old, new, replace_all = req["path"], req["old"], req["new"], req.get("all", False)
if path == "~":
    path = os.path.expanduser("~")
elif path.startswith("~/"):
    path = os.path.expanduser("~") + path[1:]
with open(path, "r", encoding="utf-8") as fh:
    data = fh.read()
count = data.count(old)
if count == 0:
    sys.stderr.write("pattern not found in " + path + "\n")
    sys.exit(2)
if count > 1 and not replace_all:
    sys.stderr.write(f"pattern matched {count} times in {path}; pass --all or a more specific --old\n")
    sys.exit(3)
updated = data.replace(old, new) if replace_all else data.replace(old, new, 1)
st = os.stat(path)
tmp = f"{path}.sw.tmp.{os.getpid()}"
with open(tmp, "w", encoding="utf-8") as fh:
    fh.write(updated)
os.chmod(tmp, st.st_mode & 0o7777)
os.replace(tmp, path)
print(json.dumps({"replacements": count if replace_all else 1, "bytes": len(updated.encode("utf-8"))}))
`

type fsPatchRecord struct {
	// Operation is the workspace.patch.v1 step that patched the file, which workspace.revert.v1 undoes.
	Operation    string `json:"operation,omitempty" yaml:"operation,omitempty"`
	Machine      string `json:"machine" yaml:"machine"`
	Path         string `json:"path" yaml:"path"`
	Repo         string `json:"repo,omitempty" yaml:"repo,omitempty"`
	Mode         string `json:"mode" yaml:"mode"`
	Replacements int    `json:"replacements,omitempty" yaml:"replacements,omitempty"`
	Bytes        int    `json:"bytes,omitempty" yaml:"bytes,omitempty"`
	Patched      bool   `json:"patched" yaml:"patched"`
}

func newFSPatchCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var repoName, rootDir, oldStr, newStr, diffFile string
	var replaceAll bool
	command := &cobra.Command{
		Use:   "patch <machine> <path>",
		Short: "Patch a file inside a running machine via exact replace or unified diff",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, resolvedRepo, resolvedRoot, err := resolveFSScope(repoName, rootDir)
			if err != nil {
				return err
			}
			hasExact := cmd.Flags().Changed("old") || cmd.Flags().Changed("new")
			hasDiff := cmd.Flags().Changed("diff")
			if hasExact == hasDiff {
				return clierror.New("SW_FS_PATCH_MODE_INVALID", "specify either --old/--new or --diff <file|->")
			}
			if hasExact && (!cmd.Flags().Changed("old") || oldStr == "") {
				return clierror.New("SW_FS_PATCH_MODE_INVALID", "--old must be a non-empty string")
			}
			targetPath := args[1]
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}

			if hasExact && workspaceScoped(targetPath) {
				machine, _, err := resolveDaemonMachine(cmd.Context(), access, localHostName(options.config), args[0])
				if err != nil {
					return err
				}
				edit := map[string]any{"path": targetPath, "op": "replace_exact", "target": oldStr, "replacement": newStr}
				if replaceAll {
					edit["replace_all"] = true
				}
				patch := workspaceArguments(machine, resolvedRepo, resolvedRoot)
				patch["edits"] = []any{edit}
				out, err := workspacePatch(cmd, access, patch)
				if err == nil {
					rec := fsPatchRecord{
						Operation: out.Operation, Machine: machine, Path: targetPath, Repo: resolvedRepo,
						Mode: "exact", Patched: true,
					}
					if !replaceAll {
						rec.Replacements = 1
					}
					return writeFSPatch(cmd, options, rec)
				}
				if !errors.Is(err, errFSFallback) {
					return err
				}
			}
			var argv []string
			var payload []byte
			patchMode := "exact"
			if hasExact {
				payload, err = json.Marshal(map[string]any{
					"path": targetPath,
					"old":  oldStr,
					"new":  newStr,
					"all":  replaceAll,
				})
				if err != nil {
					return err
				}
				argv = []string{"python3", "-c", guestExactPatchPy}
			} else {
				patchMode = "diff"
				if diffFile == "-" {
					payload, err = io.ReadAll(cmd.InOrStdin())
				} else {
					payload, err = os.ReadFile(diffFile) // #nosec G304 -- user-selected local patch file
				}
				if err != nil {
					return clierror.New("SW_FS_DIFF_UNREADABLE", "cannot read unified diff input").WithCause(err)
				}
				if isGuestTildePath(targetPath) {
					argv = []string{"sh", "-c", guestTargetPrefix(false) + `patch --batch --forward -u -- "$target"`, "forge-fs-patch", targetPath}
				} else {
					argv = []string{"patch", "--batch", "--forward", "-u", "--", targetPath}
				}
			}

			req := daemonExecRequest{
				Machine:   args[0],
				Argv:      argv,
				Dir:       dir,
				LocalHost: localHostName(options.config),
			}
			if len(payload) > maxInlineIntentPayload {
				req.Stream = true
				req.StdinReader = bytes.NewReader(payload)
			} else {
				req.Stdin = string(payload)
			}
			res, err := runDaemonExec(cmd.Context(), access, req)
			if err != nil {
				return err
			}
			if res.Status != 0 {
				msg := strings.TrimSpace(res.Stderr)
				if msg == "" {
					msg = strings.TrimSpace(res.Stdout)
				}
				if msg == "" {
					msg = fmt.Sprintf("patch failed for %q (exit %d)", targetPath, res.Status)
				}
				return clierror.New("SW_FS_PATCH_FAILED", msg).WithExitCode(res.Status)
			}

			rec := fsPatchRecord{
				Machine: res.Machine,
				Path:    targetPath,
				Repo:    resolvedRepo,
				Mode:    patchMode,
				Patched: true,
			}
			if hasExact {
				var stats struct {
					Replacements int `json:"replacements"`
					Bytes        int `json:"bytes"`
				}
				if json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &stats) == nil {
					rec.Replacements = stats.Replacements
					rec.Bytes = stats.Bytes
				}
			}
			return writeFSPatch(cmd, options, rec)
		},
	}
	command.Flags().StringVar(&oldStr, "old", "", "Exact text to replace")
	command.Flags().StringVar(&newStr, "new", "", "Replacement text")
	command.Flags().BoolVar(&replaceAll, "all", false, "Replace all occurrences of --old instead of requiring a unique match")
	command.Flags().StringVar(&diffFile, "diff", "", "Apply a unified diff from this host file (or - for stdin)")
	command.Flags().StringVar(&repoName, "repo", "", "Resolve relative paths inside a manifest repository or a relative path under ~/stack")
	command.Flags().StringVar(&rootDir, "root", "", "Resolve relative paths inside a directory under ~ (e.g. ~/work or eval-bench/turn8)")
	return command
}

// writeFSPatch prints what forge fs patch changed.
func writeFSPatch(cmd *cobra.Command, options *globalOptions, rec fsPatchRecord) error {
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, rec)
	}
	if !options.quiet && options.format != output.Quiet {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "patched %s:%s (%s)\n", rec.Machine, rec.Path, rec.Mode)
	}
	return nil
}

const guestListDirPy = `import json, os, stat, sys
target = sys.argv[1]
show_all = sys.argv[2] == "1"
out = []
for entry in sorted(os.scandir(target), key=lambda e: e.name):
    if not show_all and entry.name.startswith("."):
        continue
    st = entry.stat(follow_symlinks=False)
    kind = "file"
    if stat.S_ISDIR(st.st_mode):
        kind = "dir"
    elif stat.S_ISLNK(st.st_mode):
        kind = "symlink"
    out.append({"name": entry.name, "type": kind, "size": st.st_size, "mode": oct(stat.S_IMODE(st.st_mode))[2:].zfill(4), "mtime": int(st.st_mtime)})
print(json.dumps(out))
`

type fsListEntry struct {
	Name  string `json:"name" yaml:"name"`
	Type  string `json:"type" yaml:"type"`
	Size  int64  `json:"size" yaml:"size"`
	Mode  string `json:"mode" yaml:"mode"`
	Mtime int64  `json:"mtime" yaml:"mtime"`
}

type fsListRecord struct {
	Machine   string        `json:"machine" yaml:"machine"`
	Path      string        `json:"path" yaml:"path"`
	Repo      string        `json:"repo,omitempty" yaml:"repo,omitempty"`
	Entries   []fsListEntry `json:"entries" yaml:"entries"`
	Truncated bool          `json:"truncated" yaml:"truncated"`
}

func newFSLSCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var repoName, rootDir string
	var showAll bool
	command := &cobra.Command{
		Use:   "ls <machine> [path]",
		Short: "List directory entries inside a running machine",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, resolvedRepo, resolvedRoot, err := resolveFSScope(repoName, rootDir)
			if err != nil {
				return err
			}
			targetPath := "."
			if len(args) == 2 && strings.TrimSpace(args[1]) != "" {
				targetPath = args[1]
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			if workspaceScoped(targetPath) {
				machine, _, err := resolveDaemonMachine(cmd.Context(), access, localHostName(options.config), args[0])
				if err != nil {
					return err
				}
				entries, truncated, err := fastListDir(cmd, access, machine, resolvedRepo, resolvedRoot, targetPath, showAll)
				if err == nil {
					return writeFSList(cmd, options, fsListRecord{
						Machine:   machine,
						Path:      targetPath,
						Repo:      resolvedRepo,
						Entries:   entries,
						Truncated: truncated,
					})
				}
				if !errors.Is(err, errFSFallback) {
					return err
				}
			}
			allFlag := "0"
			if showAll {
				allFlag = "1"
			}
			argv := []string{"python3", "-c", guestListDirPy, targetPath, allFlag}
			if isGuestTildePath(targetPath) {
				// Expand a leading "~" or "~/" to the guest $HOME; the path stays a
				// positional "$1" (the Python source and show-all flag ride in "$2"/"$3").
				argv = []string{"sh", "-c", guestTargetPrefix(false) + `python3 -c "$2" "$target" "$3"`, "forge-fs-ls", targetPath, guestListDirPy, allFlag}
			}
			res, err := runDaemonExec(cmd.Context(), access, daemonExecRequest{
				Machine:   args[0],
				Argv:      argv,
				Dir:       dir,
				LocalHost: localHostName(options.config),
			})
			if err != nil {
				return err
			}
			if res.Status != 0 {
				msg := strings.TrimSpace(res.Stderr)
				if msg == "" {
					msg = fmt.Sprintf("cannot list %q (exit %d)", targetPath, res.Status)
				}
				return clierror.New("SW_FS_LS_FAILED", msg).WithExitCode(res.Status)
			}
			var entries []fsListEntry
			if err := json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &entries); err != nil {
				return clierror.New("SW_FS_LS_INVALID", "guest directory listing was unreadable").WithCause(err)
			}
			if entries == nil {
				entries = []fsListEntry{}
			}
			return writeFSList(cmd, options, fsListRecord{
				Machine:   res.Machine,
				Path:      targetPath,
				Repo:      resolvedRepo,
				Entries:   entries,
				Truncated: res.Truncated,
			})
		},
	}
	command.Flags().StringVar(&repoName, "repo", "", "Resolve relative paths inside a manifest repository or a relative path under ~/stack")
	command.Flags().StringVar(&rootDir, "root", "", "Resolve relative paths inside a directory under ~ (e.g. ~/work or eval-bench/turn8)")
	command.Flags().BoolVarP(&showAll, "all", "a", false, "Include hidden entries starting with .")
	return command
}

func newFSSearchCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var repoName, rootDir, subPath string
	var globs []string
	var literal, ignoreCase bool
	var maxMatches, contextLines int
	command := &cobra.Command{
		Use:   "search <machine> <pattern>",
		Short: "Search files inside a running machine via workspace.search.v1",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, resolvedRepo, resolvedRoot, err := resolveFSScope(repoName, rootDir)
			if err != nil {
				return err
			}
			pattern := args[1]
			if pattern == "" {
				return clierror.New("SW_FS_SEARCH_INVALID", "search pattern must be non-empty")
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			machine, _, err := resolveDaemonMachine(cmd.Context(), access, localHostName(options.config), args[0])
			if err != nil {
				return err
			}
			req := workspaceArguments(machine, resolvedRepo, resolvedRoot)
			req["pattern"] = pattern
			if strings.TrimSpace(subPath) != "" {
				req["path"] = subPath
			}
			if literal {
				req["literal"] = true
			}
			if ignoreCase {
				req["case_sensitive"] = false
			}
			if len(globs) > 0 {
				req["globs"] = globs
			}
			if maxMatches > 0 {
				req["max_matches"] = maxMatches
			}
			if contextLines > 0 {
				req["context_lines"] = contextLines
			}
			out, err := fastSearchWorkspace(cmd, access, req)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, out)
			}
			for _, m := range out.Matches {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s:%d:%s\n", m.Path, m.Line, m.Text); err != nil {
					return err
				}
			}
			if out.Truncated {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: warning: search results truncated at %d matches\n", len(out.Matches))
			}
			return nil
		},
	}
	command.Flags().StringVar(&repoName, "repo", "", "Resolve paths inside a manifest repository or a relative path under ~/stack")
	command.Flags().StringVar(&rootDir, "root", "", "Resolve paths inside a directory under ~ (e.g. ~/work or eval-bench/turn8)")
	command.Flags().StringVar(&subPath, "path", "", "Optional subdirectory under the repo/root to search")
	command.Flags().StringSliceVar(&globs, "glob", nil, "Optional ripgrep glob filters (repeatable)")
	command.Flags().BoolVarP(&literal, "literal", "F", false, "Treat pattern as a literal string")
	command.Flags().BoolVarP(&ignoreCase, "ignore-case", "i", false, "Case-insensitive search")
	command.Flags().IntVar(&maxMatches, "max-matches", 0, "Maximum number of matches to return")
	command.Flags().IntVarP(&contextLines, "context-lines", "C", 0, "Context lines before and after each match")
	return command
}

func newFSOutlineCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var repoName, rootDir string
	var files []string
	var depth, maxFiles int
	var includeImports, excludeTests, exportedOnly bool
	command := &cobra.Command{
		Use:   "outline <machine> [path]",
		Short: "Extract compact structural symbol outlines across files or a directory via workspace.outline.v1",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, resolvedRepo, resolvedRoot, err := resolveFSScope(repoName, rootDir)
			if err != nil {
				return err
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			machine, _, err := resolveDaemonMachine(cmd.Context(), access, localHostName(options.config), args[0])
			if err != nil {
				return err
			}
			req := workspaceArguments(machine, resolvedRepo, resolvedRoot)
			if len(files) > 0 {
				req["paths"] = files
			} else if len(args) == 2 && strings.TrimSpace(args[1]) != "" {
				req["path"] = args[1]
			}
			if depth > 0 {
				req["depth"] = depth
			}
			if maxFiles > 0 {
				req["max_files"] = maxFiles
			}
			if includeImports {
				req["include_imports"] = true
			}
			if excludeTests {
				req["exclude_tests"] = true
			}
			if exportedOnly {
				req["exported_only"] = true
			}
			out, err := fastOutlineWorkspace(cmd, access, req)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, out)
			}
			for _, f := range out.Files {
				lines := uint64(0)
				if f.Lines != nil {
					lines = *f.Lines
				}
				sha := ""
				if f.Sha256 != nil {
					sha = *f.Sha256
					if len(sha) > 19 {
						sha = sha[:19]
					}
				}
				if f.Error != nil {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: ERROR %s: %s\n", f.Path, f.Error.Code, f.Error.Message)
					continue
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s (%d lines, %s)\n", f.Path, lines, sha)
				for _, imp := range f.Imports {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  import %s\n", imp)
				}
				for _, sym := range f.Symbols {
					exp := ""
					if sym.Exported {
						exp = "export "
					}
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  L%d-%d %s%s %s — %s\n", sym.Line, sym.EndLine, exp, sym.Kind, sym.Name, sym.Signature)
				}
			}
			if out.Truncated {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: warning: outline truncated at %d files\n", out.FileCount)
			}
			return nil
		},
	}
	command.Flags().StringVar(&repoName, "repo", "", "Resolve paths inside a manifest repository or a relative path under ~/stack")
	command.Flags().StringVar(&rootDir, "root", "", "Resolve paths inside a directory under ~ (e.g. ~/work or eval-bench/turn8)")
	command.Flags().StringSliceVar(&files, "files", nil, "Explicit relative file paths to outline (repeatable)")
	command.Flags().IntVar(&depth, "depth", 0, "Directory traversal depth when outlining a directory (default 4)")
	command.Flags().IntVar(&maxFiles, "max-files", 0, "Maximum files to outline (default 40, max 80)")
	command.Flags().BoolVar(&includeImports, "imports", false, "Include import/use statements per file")
	command.Flags().BoolVar(&excludeTests, "exclude-tests", false, "Skip test/spec files when outlining a directory")
	command.Flags().BoolVar(&exportedOnly, "exported-only", false, "Return only exported/public symbols")
	return command
}

func newFSCapsuleCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var repoName, rootDir string
	var maxDepth int
	command := &cobra.Command{
		Use:   "capsule <machine>",
		Short: "Return a compact workspace orientation capsule (ecosystems, commands, scripts, hints, layout) via workspace.capsule.v1",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, resolvedRepo, resolvedRoot, err := resolveFSScope(repoName, rootDir)
			if err != nil {
				return err
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			machine, _, err := resolveDaemonMachine(cmd.Context(), access, localHostName(options.config), args[0])
			if err != nil {
				return err
			}
			req := workspaceArguments(machine, resolvedRepo, resolvedRoot)
			if maxDepth > 0 {
				req["max_depth"] = maxDepth
			}
			out, err := fastCapsuleWorkspace(cmd, access, req)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, out)
			}
			w := cmd.OutOrStdout()
			title := out.Root
			if out.PackageName != nil && *out.PackageName != "" {
				title += " (" + *out.PackageName + ")"
			}
			_, _ = fmt.Fprintf(w, "%s on %s\n", title, out.Machine)
			if len(out.Ecosystems) > 0 {
				_, _ = fmt.Fprintf(w, "ecosystems: %s\n", strings.Join(out.Ecosystems, ", "))
			}
			if len(out.RecommendedCommands) > 0 {
				_, _ = fmt.Fprintln(w, "recommended commands:")
				for _, c := range out.RecommendedCommands {
					_, _ = fmt.Fprintf(w, "  %-10s %s (%s)\n", c.Kind, strings.Join(c.Command, " "), c.Note)
				}
			}
			if len(out.Hints) > 0 {
				_, _ = fmt.Fprintln(w, "hints:")
				for _, h := range out.Hints {
					_, _ = fmt.Fprintf(w, "  %s\n", h)
				}
			}
			if len(out.TopEntries) > 0 {
				_, _ = fmt.Fprintf(w, "entries: %s\n", strings.Join(out.TopEntries, ", "))
			}
			return nil
		},
	}
	command.Flags().StringVar(&repoName, "repo", "", "Inspect a manifest repository or a relative path under ~/stack")
	command.Flags().StringVar(&rootDir, "root", "", "Inspect a directory under ~ (e.g. ~/work or eval-bench/turn8)")
	command.Flags().IntVar(&maxDepth, "depth", 0, "Directory listing depth (default 2, max 3)")
	return command
}

func newFSEvalCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var repoName, rootDir, code, lang string
	var allowWrite bool
	var maxOutputBytes int
	timeoutFlag := newDurationSecondsFlag(0, "")
	command := &cobra.Command{
		Use:   "eval <machine>",
		Short: "Run a JS (Node.js) or Python Code-Mode script with the `ws` SDK inside a running machine",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, resolvedRepo, resolvedRoot, err := resolveFSScope(repoName, rootDir)
			if err != nil {
				return err
			}
			script := code
			if strings.TrimSpace(script) == "" {
				raw, readErr := io.ReadAll(cmd.InOrStdin())
				if readErr != nil {
					return readErr
				}
				script = string(raw)
			}
			if strings.TrimSpace(script) == "" {
				return clierror.New("SW_FS_EVAL_INVALID", "provide script via --code or stdin")
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			machine, _, err := resolveDaemonMachine(cmd.Context(), access, localHostName(options.config), args[0])
			if err != nil {
				return err
			}
			req := workspaceArguments(machine, resolvedRepo, resolvedRoot)
			req["code"] = script
			if strings.TrimSpace(lang) != "" {
				req["language"] = strings.TrimSpace(lang)
			}
			if allowWrite {
				req["write"] = true
			}
			if timeoutSec := timeoutFlag.seconds(); timeoutSec > 0 {
				req["timeout_seconds"] = timeoutSec
			}
			if maxOutputBytes > 0 {
				req["max_output_bytes"] = maxOutputBytes
			}
			out, err := workspaceEval(cmd, access, req)
			if err != nil {
				return err
			}
			if structured(options.format) {
				if err := encodeOutput(cmd.OutOrStdout(), options.format, out); err != nil {
					return err
				}
			} else {
				if out.Stdout != "" {
					if _, err := io.WriteString(cmd.OutOrStdout(), out.Stdout); err != nil {
						return err
					}
					if !strings.HasSuffix(out.Stdout, "\n") {
						_, _ = io.WriteString(cmd.OutOrStdout(), "\n")
					}
				}
				if out.Result != nil {
					encoded, encErr := json.MarshalIndent(out.Result, "", "  ")
					if encErr == nil {
						_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(encoded))
					}
				}
				if out.Stderr != "" {
					_, _ = io.WriteString(cmd.ErrOrStderr(), out.Stderr)
				}
				if out.Error != nil && *out.Error != "" {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), *out.Error)
				}
			}
			if !out.OK {
				msg := "workspace.eval.v1 script failed"
				if out.RolledBack {
					msg += " (all writes rolled back)"
				}
				if out.Error != nil && strings.TrimSpace(*out.Error) != "" {
					firstLine, _, _ := strings.Cut(strings.TrimSpace(*out.Error), "\n")
					if len(firstLine) > 300 {
						firstLine = firstLine[:300] + "..."
					}
					msg += ": " + firstLine
				}
				return clierror.New("SW_FS_EVAL_FAILED", msg).WithExitCode(1)
			}
			return nil
		},
	}
	command.Flags().StringVar(&repoName, "repo", "", "Run inside a manifest repository or a relative path under ~/stack")
	command.Flags().StringVar(&rootDir, "root", "", "Run inside a directory under ~ (e.g. ~/work or eval-bench/turn8)")
	command.Flags().StringVar(&code, "code", "", "Script source (if omitted, reads from stdin)")
	command.Flags().StringVar(&lang, "lang", "js", "Runtime language: js (default) or python")
	command.Flags().BoolVar(&allowWrite, "write", false, "Enable transactional ws.write/ws.replace under the ExclusiveWrite lease")
	command.Flags().Var(timeoutFlag, "timeout", "Optional script timeout in seconds or a Go duration (e.g. 30s; default 30, max 120)")
	command.Flags().IntVar(&maxOutputBytes, "max-output", 0, "Optional max output bytes kept")
	return command
}

func parseRunStepSpec(spec string) ([]string, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, clierror.New("SW_FS_RUN_INVALID", "empty --step command")
	}
	if strings.HasPrefix(trimmed, "[") {
		var argv []string
		if err := json.Unmarshal([]byte(trimmed), &argv); err != nil || len(argv) == 0 {
			return nil, clierror.New("SW_FS_RUN_INVALID", fmt.Sprintf("invalid JSON --step %q", spec))
		}
		return argv, nil
	}
	argv := strings.Fields(trimmed)
	if len(argv) == 0 {
		return nil, clierror.New("SW_FS_RUN_INVALID", "empty --step command")
	}
	return argv, nil
}

// parseFSRunTimeoutSeconds parses --timeout as either plain integer seconds
// (e.g. "3", "120") or Go duration syntax (e.g. "3s", "1m30s", "500ms"),
// returning SW_FS_RUN_INVALID for a malformed value. The parsing and rounding
// logic is shared with durationSecondsFlag via parseDurationSeconds.
func parseFSRunTimeoutSeconds(raw string) (int, error) {
	secs, err := parseDurationSeconds(raw, false)
	if err != nil {
		return 0, clierror.New("SW_FS_RUN_INVALID", err.Error())
	}
	return secs, nil
}

func newFSRunCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var repoName, rootDir, grepPattern string
	var stepSpecs []string
	var exclusiveWrite, parallel, rawANSI, keepStderr bool
	var tailLines, stdoutTail, stderrTail, contextLines, maxOutputBytes int
	timeoutFlag := newDurationSecondsFlag(0, "SW_FS_RUN_INVALID")
	command := &cobra.Command{
		Use:   "run <machine> [-- <argv...>]",
		Short: "Run a command or parallel steps inside a running machine via workspace.run.v1 without a login shell",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			execDir, resolvedRepo, resolvedRoot, err := resolveFSScope(repoName, rootDir)
			if err != nil {
				return err
			}
			timeoutSec := timeoutFlag.seconds()
			hasCmd := len(args) > 1
			hasSteps := len(stepSpecs) > 0
			if hasCmd == hasSteps {
				return clierror.New("SW_FS_RUN_INVALID", "specify either -- <argv...> or one or more --step commands, not both")
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			machine, _, err := resolveDaemonMachine(cmd.Context(), access, localHostName(options.config), args[0])
			if err != nil {
				return err
			}
			req := workspaceArguments(machine, resolvedRepo, resolvedRoot)
			if hasCmd {
				req["command"] = args[1:]
			} else {
				steps := make([]any, 0, len(stepSpecs))
				for _, spec := range stepSpecs {
					argv, parseErr := parseRunStepSpec(spec)
					if parseErr != nil {
						return parseErr
					}
					steps = append(steps, map[string]any{"command": argv})
				}
				req["steps"] = steps
			}
			if parallel {
				req["parallel"] = true
			}
			if rawANSI {
				req["strip_ansi"] = false
			}
			if tailLines > 0 {
				req["tail_lines"] = tailLines
			}
			if stdoutTail > 0 {
				req["stdout_tail_lines"] = stdoutTail
			}
			if stderrTail > 0 {
				req["stderr_tail_lines"] = stderrTail
			}
			if keepStderr {
				req["omit_stderr_on_success"] = false
			}
			if grepPattern != "" {
				req["grep"] = grepPattern
			}
			if cmd.Flags().Changed("context-lines") {
				req["context_lines"] = contextLines
			}
			if exclusiveWrite {
				req["exclusive_write"] = true
			}
			if timeoutSec > 0 {
				req["timeout_seconds"] = timeoutSec
			}
			if maxOutputBytes > 0 {
				req["max_output_bytes"] = maxOutputBytes
			}
			out, err := workspaceRun(cmd, access, req)
			if errors.Is(err, errFSFallback) && hasCmd {
				res, execErr := runDaemonExec(cmd.Context(), access, daemonExecRequest{
					Machine:        args[0],
					Argv:           args[1:],
					Dir:            execDir,
					TimeoutSeconds: timeoutSec,
					LocalHost:      localHostName(options.config),
				})
				timedOut := isTimeoutError(execErr)
				exitCode := res.Status
				if execErr != nil && exitCode == 0 {
					if timedOut {
						exitCode = 124
					} else {
						exitCode = 1
					}
				}
				// machine.exec.v1 says that it cut the output, not which stream it cut.
				step := fsRunStepResult{
					ExitCode:  exitCode,
					Stdout:    res.Stdout,
					Stderr:    res.Stderr,
					Truncated: res.Truncated,
					TimedOut:  timedOut,
				}
				if stdoutTail > 0 {
					step.Stdout, _ = tailString(step.Stdout, stdoutTail)
				} else if tailLines > 0 {
					step.Stdout, _ = tailString(step.Stdout, tailLines)
				}
				if stderrTail > 0 {
					step.Stderr, _ = tailString(step.Stderr, stderrTail)
				} else if tailLines > 0 {
					step.Stderr, _ = tailString(step.Stderr, tailLines)
				}
				out = fsRunOutput{
					Machine:  cmpOr(res.Machine, machine),
					Root:     cmpOr(resolvedRoot, resolvedRepo),
					OK:       execErr == nil && res.Status == 0,
					ExitCode: exitCode,
					Steps:    []fsRunStepResult{step},
				}
				if execErr != nil {
					if writeErr := writeFSRunOutput(cmd, options, out); writeErr != nil {
						return writeErr
					}
					return normalizeFSRunError(execErr, timeoutSec)
				}
				err = nil
			}
			if err != nil {
				if hasFSRunOutput(out) {
					if writeErr := writeFSRunOutput(cmd, options, out); writeErr != nil {
						return writeErr
					}
				}
				return normalizeFSRunError(err, timeoutSec)
			}
			if err := writeFSRunOutput(cmd, options, out); err != nil {
				return err
			}
			timedOut := false
			for _, step := range out.Steps {
				if step.TimedOut {
					timedOut = true
					break
				}
			}
			if timedOut {
				code := out.ExitCode
				if code <= 0 {
					code = 124
				}
				msg := fmt.Sprintf("command timed out after %d ms", out.DurationMs)
				if timeoutSec > 0 {
					msg = fmt.Sprintf("command timed out after %ds (%d ms)", timeoutSec, out.DurationMs)
				}
				return clierror.New("SW_FS_RUN_TIMEOUT", msg).WithExitCode(code)
			}
			if !out.OK {
				code := out.ExitCode
				if code <= 0 {
					code = 1
				}
				return clierror.New("SW_FS_RUN_FAILED", fmt.Sprintf("command exited with status %d", code)).WithExitCode(code)
			}
			return nil
		},
	}
	command.Flags().StringVar(&repoName, "repo", "", "Run inside a manifest repository or a relative path under ~/stack")
	command.Flags().StringVar(&rootDir, "root", "", "Run inside a directory under ~ (e.g. ~/work or eval-bench/turn8)")
	command.Flags().StringArrayVar(&stepSpecs, "step", nil, "Step command (repeatable; whitespace-separated or JSON argv array) for multi-step or --parallel runs")
	command.Flags().BoolVar(&parallel, "parallel", false, "Run all --step commands concurrently and print results in input order")
	command.Flags().BoolVar(&rawANSI, "raw-ansi", false, "Preserve raw ANSI escape sequences instead of stripping them")
	command.Flags().BoolVar(&keepStderr, "keep-stderr", false, "Keep stderr output even when a step exits 0 (omitted by default on success)")
	command.Flags().IntVar(&tailLines, "tail", 0, "Keep at most the last N lines per stream on each step")
	command.Flags().IntVar(&stdoutTail, "stdout-tail", 0, "Keep at most the last N stdout lines per step (overrides --tail for stdout)")
	command.Flags().IntVar(&stderrTail, "stderr-tail", 0, "Keep at most the last N stderr lines per step (overrides --tail for stderr)")
	command.Flags().StringVar(&grepPattern, "grep", "", "Keep only lines matching '|' separated case-insensitive substrings (e.g. 'not ok|FAIL|Error')")
	command.Flags().IntVar(&contextLines, "context-lines", 2, "Lines of context kept around each --grep match (0..20)")
	command.Flags().BoolVar(&exclusiveWrite, "exclusive-write", false, "Acquire the workspace exclusive writer lease while running")
	command.Flags().Var(timeoutFlag, "timeout", "Optional command timeout (integer seconds or Go duration, e.g. 30, 3s, 1m30s, 500ms)")
	command.Flags().IntVar(&maxOutputBytes, "max-output", 0, "Bytes of output kept per stream and step (default 32768, max 1048576); a step that wrote more reports truncated")
	return command
}

func hasFSRunOutput(out fsRunOutput) bool {
	for _, step := range out.Steps {
		if step.Stdout != "" || step.Stderr != "" {
			return true
		}
	}
	return false
}

func writeFSRunOutput(cmd *cobra.Command, options *globalOptions, out fsRunOutput) error {
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, out)
	}
	for i, step := range out.Steps {
		if len(out.Steps) > 1 {
			statusLabel := fmt.Sprintf("exit %d, %d ms", step.ExitCode, step.DurationMs)
			if step.TimedOut {
				statusLabel += ", TIMED OUT"
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "=== step %d (%s) ===\n", i+1, statusLabel)
		}
		if step.Stdout != "" {
			if _, err := io.WriteString(cmd.OutOrStdout(), step.Stdout); err != nil {
				return err
			}
		}
		if step.Stderr != "" {
			if _, err := io.WriteString(cmd.ErrOrStderr(), step.Stderr); err != nil {
				return err
			}
		}
		if warning := truncatedStepWarning(step); warning != "" {
			// A stream cut at its budget seldom ends at a line's end.
			if step.Stderr != "" && !strings.HasSuffix(step.Stderr, "\n") {
				_, _ = io.WriteString(cmd.ErrOrStderr(), "\n")
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: warning: step %d %s\n", i+1, warning)
		}
	}
	return nil
}

// truncatedStepWarning says which streams of a step were cut, and how to keep more when
// workspace.run.v1 cut them: its budget is --max-output. It is empty for a whole step.
func truncatedStepWarning(step fsRunStepResult) string {
	const raise = "; raise --max-output to keep more"
	switch {
	case step.StdoutTruncated && step.StderrTruncated:
		return "wrote more stdout and stderr than was kept" + raise
	case step.StdoutTruncated:
		return "wrote more stdout than was kept" + raise
	case step.StderrTruncated:
		return "wrote more stderr than was kept" + raise
	case step.Truncated:
		return "wrote more output than was kept"
	}
	return ""
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var typed *clierror.Error
	if errors.As(err, &typed) {
		code := strings.ToUpper(typed.Code)
		if strings.Contains(code, "TIMEOUT") || strings.Contains(code, "TIMED_OUT") {
			return true
		}
		msg := strings.ToLower(typed.Message)
		if strings.Contains(msg, "timed out") || strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded") {
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "timed out") || strings.Contains(msg, "deadline exceeded")
}

func normalizeFSRunError(err error, timeoutSec int) error {
	if err == nil {
		return nil
	}
	if !isTimeoutError(err) {
		return err
	}
	var typed *clierror.Error
	if errors.As(err, &typed) {
		code := strings.ToUpper(typed.Code)
		if strings.Contains(code, "TIMEOUT") || strings.Contains(code, "TIMED_OUT") {
			if typed.Status <= 1 {
				return typed.WithExitCode(124)
			}
			return typed
		}
	}
	msg := err.Error()
	if timeoutSec > 0 && !strings.Contains(strings.ToLower(msg), "timed out") {
		msg = fmt.Sprintf("command timed out after %ds: %s", timeoutSec, msg)
	}
	return clierror.New("SW_FS_RUN_TIMEOUT", msg).WithCause(err).WithExitCode(124)
}

// writeFSList prints what forge fs ls listed: the record, or a table.
func writeFSList(cmd *cobra.Command, options *globalOptions, rec fsListRecord) error {
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, rec)
	}
	table := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(table, "TYPE\tMODE\tSIZE\tNAME")
	for _, e := range rec.Entries {
		_, _ = fmt.Fprintf(table, "%s\t%s\t%d\t%s\n", e.Type, e.Mode, e.Size, e.Name)
	}
	if err := table.Flush(); err != nil {
		return err
	}
	if rec.Truncated {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: warning: directory listing for %s:%s was truncated at %d entries\n", rec.Machine, rec.Path, len(rec.Entries))
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "... (truncated: showing %d entries; narrow the path or raise max_entries)\n", len(rec.Entries))
		return err
	}
	return nil
}
