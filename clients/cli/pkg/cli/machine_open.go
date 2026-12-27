package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/internal/tui/repositorypicker"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

// openActionRunner executes the local editor, terminal, or clipboard command for
// `forge machine open`; tests replace it to avoid launching real desktop apps.
var openActionRunner = func(ctx context.Context, command runner.Command) error {
	_, err := (runner.ExecRunner{}).Run(ctx, command)
	return err
}

func newMachineOpen(options *globalOptions, daemon daemonPaths, picker RepositoryPicker) *cobra.Command {
	editor := ""
	action := ""
	all := false
	plain := false
	command := &cobra.Command{
		Use: "open <name> [repository]", Short: "Open or copy a machine repository through swd", Args: cobra.RangeArgs(1, 2),
		ValidArgsFunction: func(cmd *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
			ctx, cancel := completionContext(cmd)
			defer cancel()
			access, err := daemon.open(cmd)
			if err != nil {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			localHost := localHostName(options.config)
			switch len(args) {
			case 0:
				view, err := access.machines(ctx)
				if err != nil {
					return nil, cobra.ShellCompDirectiveError
				}
				localRows, _ := view.localRows()
				values := make([]string, 0, len(localRows))
				for _, row := range localRows {
					var sum *machineSummaryRow
					if s, ok := view.summaryFor(row); ok {
						sum = &s
					}
					values = append(values, row.Fleet.Name+"\t"+machineCompletionDesc(row, sum))
				}
				return values, cobra.ShellCompDirectiveNoFileComp
			case 1:
				targets, err := daemonOpenTargets(ctx, access, localHost, args[0], false)
				if err != nil {
					return nil, cobra.ShellCompDirectiveNoFileComp
				}
				values := make([]string, 0, len(targets))
				for _, target := range targets {
					values = append(values, target.Repository+"\t"+target.Category)
				}
				return values, cobra.ShellCompDirectiveNoFileComp
			default:
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := ""
			if len(args) == 2 {
				repoArg = args[1]
			}
			if all && repoArg != "" {
				return clierror.New("SW_MACHINE_OPEN_TARGET_INVALID", "repository and --all cannot be used together")
			}
			selectedEditor := editor
			if selectedEditor == "" {
				selectedEditor = options.config.Editor
			}
			if selectedEditor == "" {
				selectedEditor = "code"
			}
			selectedAction := action
			if selectedAction == "" {
				selectedAction = options.config.OpenAction
			}
			if selectedAction == "" {
				selectedAction = "editor"
			}
			selectedAction, err := canonicalOpenAction(selectedAction)
			if err != nil {
				return err
			}
			selectedEditor, err = canonicalOpenEditor(selectedEditor)
			if err != nil {
				return err
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			localHost := localHostName(options.config)
			if !all && repoArg == "" {
				targets, err := daemonOpenTargets(cmd.Context(), access, localHost, args[0], true)
				if err != nil {
					return err
				}
				if plain {
					repoArg, all, err = selectOpenTarget(cmd, targets)
					if err != nil {
						return err
					}
				} else {
					if !repositorypicker.IsTerminal(cmd.InOrStdin(), cmd.ErrOrStderr()) {
						return clierror.New("SW_MACHINE_OPEN_TTY_REQUIRED", "interactive repository selection requires a terminal; pass a repository, --all, or --plain")
					}
					if picker == nil {
						return clierror.New("SW_MACHINE_OPEN_PICKER_UNAVAILABLE", "repository picker is unavailable")
					}
					selection, pickErr := picker(cmd.Context(), repositorypicker.RunOptions{
						Options: repositorypicker.Options{
							Machine: args[0], Targets: targets, Editors: openEditorNames(), Editor: selectedEditor, Action: selectedAction,
							NoColor: options.noColor || os.Getenv("NO_COLOR") != "",
							LoadMetadata: func(_ context.Context, values []repositorypicker.Repository) ([]repositorypicker.Repository, error) {
								return values, nil
							},
						}, Input: cmd.InOrStdin(), Output: cmd.ErrOrStderr(),
					})
					if pickErr != nil {
						if errors.Is(pickErr, repositorypicker.ErrCancelled) {
							return clierror.New("SW_MACHINE_OPEN_CANCELLED", "repository selection cancelled").WithQuiet().WithExitCode(exitCancelled)
						}
						return clierror.New("SW_MACHINE_OPEN_PICKER_FAILED", "repository picker failed").WithCause(pickErr)
					}
					repoArg, all, selectedEditor, selectedAction = selection.Repository, selection.All, selection.Editor, selection.Action
				}
			}
			result, err := openDaemonMachine(cmd.Context(), access, localHost, cliOpenOptions{
				Machine: args[0], Repository: repoArg, Editor: selectedEditor, Action: selectedAction, All: all,
			})
			if err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, result)
			}
			message := fmt.Sprintf("Completed %s for %s (%s)\n", result.Action, result.Path, result.Machine)
			if result.Action == "editor" {
				message = fmt.Sprintf("Opened %s in %s (%s)\n", result.Path, result.Editor, result.Machine)
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), message)
			return err
		},
	}
	command.Flags().StringVar(&editor, "editor", "", "Editor: "+strings.Join(openEditorNames(), "|"))
	command.Flags().StringVar(&action, "action", "", "Action: "+strings.Join(openActionNames(), "|"))
	command.Flags().BoolVar(&all, "all", false, "Open the entire stack instead of one repository")
	command.Flags().BoolVar(&plain, "plain", false, "Use the accessible line-oriented repository selector")
	return command
}

func daemonOpenTargets(ctx context.Context, access daemonAccess, localHost, target string, allowWake bool) ([]repositorypicker.Repository, error) {
	row, err := ensureDaemonMachine(ctx, access, localHost, "", target, allowWake)
	if err != nil {
		return nil, err
	}
	manifest, err := loadEmbeddedRepoManifest()
	if err != nil {
		return nil, err
	}
	res, err := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:   row.Machine,
		Argv:      []string{"sh", "-c", guestDetailProbeScript},
		LocalHost: localHost,
	})
	if err != nil || res.Status != 0 {
		return nil, clierror.New("SW_MACHINE_SCAN_FAILED", fmt.Sprintf("cannot list repositories in %s", row.Fleet.Name)).WithCause(err)
	}
	var detail guestinfo.Detail
	if err := json.Unmarshal([]byte(res.Stdout), &detail); err != nil {
		return nil, clierror.New("SW_MACHINE_SCAN_FAILED", fmt.Sprintf("cannot decode repositories in %s", row.Fleet.Name)).WithCause(err)
	}
	byPath := make(map[string]guestinfo.RepositoryStatus, len(detail.Repositories))
	for _, repo := range detail.Repositories {
		if repo.Present {
			byPath[repo.Path] = repo
		}
	}
	remote := "dev@" + machineSSHHost(row.Fleet.Provider, row.Fleet.Name)
	targets := make([]repositorypicker.Repository, 0, len(byPath))
	if entries := manifest.Entries(); len(entries) > 0 {
		for _, entry := range entries {
			status, ok := byPath[entry.Path]
			if !ok {
				continue
			}
			targets = append(targets, repositorypicker.Repository{
				Repository: entry.Path,
				Path:       path.Join("/home/dev/stack", entry.Path),
				Category:   openRepoCategory(entry.Path),
				Branch:     status.Branch,
				Dirty:      status.Changed > 0,
				Remote:     remote,
			})
		}
	} else {
		for repoPath, status := range byPath {
			targets = append(targets, repositorypicker.Repository{
				Repository: repoPath,
				Path:       path.Join("/home/dev/stack", repoPath),
				Category:   openRepoCategory(repoPath),
				Branch:     status.Branch,
				Dirty:      status.Changed > 0,
				Remote:     remote,
			})
		}
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Repository < targets[j].Repository })
	return targets, nil
}

func openRepoCategory(repoPath string) string {
	switch {
	case strings.HasPrefix(repoPath, "frontends/"):
		return "frontend"
	case strings.HasPrefix(repoPath, "infrastructure/"):
		return "infrastructure"
	case strings.Contains(repoPath, "/libraries/"):
		return "library"
	case strings.Contains(repoPath, "/services/"):
		return "service"
	default:
		return "backend"
	}
}

func openDaemonMachine(ctx context.Context, access daemonAccess, localHost string, opts cliOpenOptions) (cliOpenResult, error) {
	if opts.All == (opts.Repository != "") {
		return cliOpenResult{}, clierror.New("SW_MACHINE_OPEN_TARGET_INVALID", "choose exactly one repository or --all")
	}
	row, err := ensureDaemonMachine(ctx, access, localHost, "", opts.Machine, true)
	if err != nil {
		return cliOpenResult{}, err
	}
	targetPath := "/home/dev/stack"
	repoName := ""
	if !opts.All {
		manifest, manErr := loadEmbeddedRepoManifest()
		if manErr != nil {
			return cliOpenResult{}, manErr
		}
		entry, resErr := resolveRepoEntry(manifest, opts.Repository)
		if resErr != nil {
			return cliOpenResult{}, clierror.New("SW_MACHINE_OPEN_REPOSITORY_INVALID", fmt.Sprintf("repository %q is not a unique Somewhere repository or alias", opts.Repository)).WithCause(resErr)
		}
		repoName = entry.Path
		targetPath = path.Join(targetPath, entry.Path)
	}
	checkRes, checkErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:   row.Machine,
		Argv:      []string{"test", "-d", targetPath},
		LocalHost: localHost,
	})
	if checkErr != nil || checkRes.Status != 0 {
		return cliOpenResult{}, clierror.New("SW_MACHINE_OPEN_PATH_MISSING", fmt.Sprintf("open target does not exist in %s: %s", row.Fleet.Name, targetPath)).WithCause(checkErr)
	}
	remote := "dev@" + machineSSHHost(row.Fleet.Provider, row.Fleet.Name)
	editor := ""
	if opts.Action == "editor" {
		editor = opts.Editor
	}
	result := cliOpenResult{
		Machine:    row.Fleet.Name,
		Repository: repoName,
		Path:       targetPath,
		Remote:     remote,
		Editor:     editor,
		Action:     opts.Action,
		Status:     "completed",
	}
	cmdSpec, err := buildRemoteOpenCommand(opts.Action, editor, remote, targetPath)
	if err != nil {
		return cliOpenResult{}, err
	}
	result.Command = runner.Display(cmdSpec)
	if err := openActionRunner(ctx, cmdSpec); err != nil {
		return cliOpenResult{}, clierror.New("SW_OPEN_ACTION_FAILED", fmt.Sprintf("cannot perform %s action", opts.Action)).WithCause(err)
	}
	return result, nil
}

func buildRemoteOpenCommand(action, editor, remote, target string) (runner.Command, error) {
	switch action {
	case "editor":
		switch editor {
		case "code", "cursor":
			return runner.Command{Name: editor, Args: []string{"--remote", "ssh-remote+" + remote, target}}, nil
		case "zed":
			return runner.Command{Name: "zed", Args: []string{"ssh://" + remote + target}}, nil
		default:
			return runner.Command{}, clierror.New("SW_OPEN_EDITOR_UNSUPPORTED", fmt.Sprintf("%s cannot open a machine over SSH from Somewhere; use code, cursor, or zed, or connect with the IDE's own remote development client to %s", editor, remote)).
				WithHint("sw machine ssh-config prints the SSH configuration the IDE needs")
		}
	case "terminal":
		sshArgs := []string{"ssh", "-t", remote, fmt.Sprintf("cd '%s' && exec \"${SHELL:-/bin/sh}\" -l", strings.ReplaceAll(target, "'", `'\''`))}
		if runtime.GOOS == "darwin" {
			script := fmt.Sprintf(`tell application "Terminal" to do script "%s"`, strings.ReplaceAll(strings.Join(sshArgs, " "), `"`, `\"`))
			return runner.Command{Name: "osascript", Args: []string{"-e", script}}, nil
		}
		termBin := os.Getenv("TERMINAL")
		if termBin == "" && (os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DISPLAY") != "") {
			if _, err := exec.LookPath("x-terminal-emulator"); err == nil {
				termBin = "x-terminal-emulator"
			}
		}
		if termBin == "" {
			return runner.Command{}, clierror.New("SW_OPEN_ACTION_UNSUPPORTED", "no terminal emulator is reachable from this session; run this yourself: "+strings.Join(sshArgs, " "))
		}
		return runner.Command{Name: termBin, Args: append([]string{"-e"}, sshArgs...)}, nil
	case "copy":
		uri := "ssh://" + remote + target
		if runtime.GOOS == "darwin" {
			return runner.Command{Name: "pbcopy", Stdin: strings.NewReader(uri), DiscardOutput: true}, nil
		}
		candidates := [][]string{}
		if os.Getenv("WAYLAND_DISPLAY") != "" {
			candidates = append(candidates, []string{"wl-copy"})
		}
		if os.Getenv("DISPLAY") != "" {
			candidates = append(candidates, []string{"xclip", "-selection", "clipboard"}, []string{"xsel", "--clipboard", "--input"})
		}
		for _, candidate := range candidates {
			if _, err := exec.LookPath(candidate[0]); err == nil {
				return runner.Command{Name: candidate[0], Args: candidate[1:], Stdin: strings.NewReader(uri), DiscardOutput: true}, nil
			}
		}
		return runner.Command{}, clierror.New("SW_OPEN_ACTION_UNSUPPORTED", "no clipboard is reachable from this session; the target is: "+uri)
	default:
		return runner.Command{}, clierror.New("SW_OPEN_ACTION_INVALID", "unsupported action")
	}
}

func selectOpenTarget(cmd *cobra.Command, targets []repositorypicker.Repository) (string, bool, error) {
	if len(targets) == 0 {
		return "", false, clierror.New("SW_MACHINE_OPEN_REPOSITORIES_MISSING", "machine contains no manifest repositories")
	}
	if isNonInteractiveCmd(cmd) || isNonTTYStdin(cmd.InOrStdin()) {
		return "", false, clierror.New("SW_MACHINE_OPEN_SELECTION_REQUIRED", "repository selection requires an interactive terminal; pass a repository or --all")
	}
	reader := bufio.NewReader(cmd.InOrStdin())
	filter := ""
	for {
		matches := make([]repositorypicker.Repository, 0, len(targets))
		for _, target := range targets {
			if filter == "" || strings.Contains(strings.ToLower(target.Repository), strings.ToLower(filter)) {
				matches = append(matches, target)
			}
		}
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "0) Entire stack")
		limit := len(matches)
		if limit > 20 {
			limit = 20
		}
		for index := 0; index < limit; index++ {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%d) %s\n", index+1, matches[index].Repository)
		}
		if len(matches) > limit {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "… %d more; enter a filter to narrow the list\n", len(matches)-limit)
		}
		_, _ = fmt.Fprint(cmd.ErrOrStderr(), "Select a number or enter a repository filter (q to cancel): ")
		line, err := reader.ReadString('\n')
		if err != nil && strings.TrimSpace(line) == "" {
			return "", false, clierror.New("SW_MACHINE_OPEN_SELECTION_REQUIRED", "repository selection requires an interactive terminal; pass a repository or --all")
		}
		choice := strings.TrimSpace(line)
		if strings.EqualFold(choice, "q") {
			return "", false, clierror.New("SW_MACHINE_OPEN_CANCELLED", "repository selection cancelled").WithQuiet().WithExitCode(exitCancelled)
		}
		if choice == "0" {
			return "", true, nil
		}
		if number, parseErr := strconv.Atoi(choice); parseErr == nil {
			if number >= 1 && number <= limit {
				return matches[number-1].Repository, false, nil
			}
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "Selection is outside the displayed range.")
			continue
		}
		filter = choice
	}
}
