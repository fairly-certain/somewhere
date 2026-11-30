package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/spf13/cobra"
)

func newShCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		cwd        string
		shell      string
		commandStr string
		key        string
	)
	cmd := &cobra.Command{
		Use:     "sh [target]",
		Aliases: []string{"ssh"},
		Short:   "Open an interactive shell inside a running local container/VM or cloud sandbox",
		Long: "Attaches an interactive PTY session inside a running workspace over swd's machine.exec.v1 " +
			"and /v1/terminal/{op} streaming endpoint (or streams non-TTY standard input when piped).",
		Args: cobra.MaximumNArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := daemon.openAtDir(cmd, commandWorkingDir(cmd))
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			targetArg := ""
			if len(args) == 1 {
				targetArg = strings.TrimSpace(args[0])
			}
			row, err := resolveWorkspaceMachineRow(cmd.Context(), access, options, targetArg, "")
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			shellBin := strings.TrimSpace(shell)
			var argv []string
			if strings.TrimSpace(commandStr) != "" {
				shExe := cmpOr(shellBin, "/bin/sh")
				argv = []string{shExe, "-lc", commandStr}
			} else if shellBin != "" {
				argv = []string{shellBin}
			} else {
				argv = []string{"/bin/sh", "-c", `exec "${SHELL:-/bin/sh}" -l`}
			}
			dir := ""
			cleanCwd := strings.TrimSpace(cwd)
			if cleanCwd == "" && targetArg == "" {
				cleanCwd = inferProjectGuestWorkdir()
			}
			if cleanCwd != "" {
				if strings.HasPrefix(cleanCwd, "/") {
					argv = append([]string{"/bin/sh", "-c", `cd "$1" && shift && exec "$@"`, "--", cleanCwd}, argv...)
				} else {
					dir = cleanCwd
				}
			}
			_, _, isTTY := terminalWindow(cmd.InOrStdin())
			interactive := isTTY && strings.TrimSpace(commandStr) == ""
			stream := !interactive && strings.TrimSpace(commandStr) == ""
			res, err := runDaemonExec(cmd.Context(), access, daemonExecRequest{
				Machine:      execTargetForRow(row),
				Argv:         argv,
				Dir:          dir,
				Interactive:  interactive,
				Stream:       stream,
				Key:          key,
				LocalHost:    localHostName(options.config),
				StdinReader:  cmd.InOrStdin(),
				StdoutWriter: cmd.OutOrStdout(),
				StderrWriter: cmd.ErrOrStderr(),
			})
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if res.Status != 0 {
				return clierror.New("SW_SH_FAILED", fmt.Sprintf("shell exited with status %d", res.Status)).WithQuiet().WithExitCode(res.Status)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&cwd, "cwd", "", "Working directory inside the workspace")
	cmd.Flags().StringVar(&shell, "shell", "", "Explicit shell binary inside the workspace (default: login $SHELL)")
	cmd.Flags().StringVarP(&commandStr, "command", "c", "", "Execute a single command string in the workspace login shell")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key for machine.exec.v1")
	return cmd
}

func inferProjectGuestWorkdir() string {
	wd, err := os.Getwd()
	if err != nil || wd == "" || config.IsForbiddenProjectRoot(wd) {
		return ""
	}
	if disc, err := config.DiscoverProjectManifest(wd); err == nil && disc != nil {
		var manifest *config.ProjectManifest
		if disc.Kind == config.ProjectSourceTOML {
			if loaded, loadErr := config.LoadProjectManifest(disc.Path); loadErr == nil {
				manifest = &loaded
			}
		}
		_, effective := resolveGuestProjectDirs(manifest, disc.Root)
		return effective
	}
	if root, err := findSafeGitRoot(wd); err == nil && root != "" {
		return "/workspace/" + resolveProjectMachineName(root, nil)
	}
	return ""
}
