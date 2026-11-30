package landqueue

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/fairly-certain/somewhere/tools/internal/lane"
	"github.com/fairly-certain/somewhere/tools/internal/register"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// gitError is a git command that failed, with what it wrote to standard error.
type gitError struct {
	args   []string
	stderr string
	err    error
}

func (e *gitError) Error() string {
	return fmt.Sprintf("git %s: %v: %s", strings.Join(e.args, " "), e.err, e.stderr)
}

func (e *gitError) Unwrap() error { return e.err }

// git runs git in dir and answers its standard output, trimmed. It takes no context: a git
// command the queue starts runs to its end, so that a signal never leaves a half-made rebase
// or merge; the queue checks for a signal between its steps. git runs in a process group of its
// own, so that a Ctrl-C in the terminal reaches the queue alone and not a rebase or a reset.
func git(dir string, args ...string) (string, error) {
	return gitWith(dir, nil, args...)
}

// gitWith is git with more environment variables, such as a temporary index.
func gitWith(dir string, env []string, args ...string) (string, error) {
	out, err := gitExact(dir, env, args...)
	return strings.TrimSpace(out), err
}

// gitPaths runs git with -z output and answers its paths exactly, never trimmed, so a path
// that begins or ends with a space is itself.
func gitPaths(dir string, args ...string) ([]string, error) {
	out, err := gitExact(dir, nil, args...)
	if err != nil {
		return nil, err
	}
	var paths []string
	for p := range strings.SplitSeq(out, "\x00") {
		if p != "" {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

// gitExact is git with its standard output as written, made config-proof as the lane tool's
// is (lane.SafeGitArgs, lane.SafeGitEnviron): no system or global configuration, no hook, no
// replace object and no GIT_* variable of the caller's change what it reports or runs; the
// commits the queue makes take the identity the caller's git would have used (identity).
func gitExact(dir string, env []string, args ...string) (string, error) {
	safe := append(append([]string{"-C", dir}, lane.SafeGitArgs()...), identity()...)
	environ := append(append(withoutMake(lane.SafeGitEnviron()), env...), "GIT_EDITOR=true", "GIT_SEQUENCE_EDITOR=true")
	return gitRun(environ, append(safe, args...))
}

// identity is the committer the caller's own git configuration names, read once with it, as
// -c user.name and -c user.email for the queue's rebase and commits, since the safe calls read
// no global configuration.
var identity = sync.OnceValue(func() []string {
	ident, err := gitRun(cleanEnv(), []string{"var", "GIT_COMMITTER_IDENT"})
	name, rest, ok := strings.Cut(strings.TrimSpace(ident), " <")
	email, _, ok2 := strings.Cut(rest, ">")
	if err != nil || !ok || !ok2 {
		return []string{"-c", "user.name=sw-land", "-c", "user.email=sw-land@localhost"}
	}
	return []string{"-c", "user.name=" + name, "-c", "user.email=" + email}
})

// withoutMake drops make's variables, which would reach a check's make.
func withoutMake(environ []string) []string {
	var out []string
	for _, kv := range environ {
		switch name, _, _ := strings.Cut(kv, "="); name {
		case "MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES":
		default:
			out = append(out, kv)
		}
	}
	return out
}

// gitRun runs git with the environment and arguments as given, in a process group of its own.
func gitRun(environ, args []string) (string, error) {
	//nolint:forbidigo // debt(process): runs git for the land queue
	cmd := exec.CommandContext(context.Background(), "git", args...) // #nosec G204 -- git with the queue's own arguments.
	cmd.Env = environ
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", &gitError{args: args, stderr: strings.TrimSpace(stderr.String()), err: err}
	}
	return stdout.String(), nil
}

// cleanEnv is the environment without the variables that would point a git command at
// another repository, or pass make's variables from make land to the check's make.
func cleanEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_PREFIX",
			"MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES":
			continue
		}
		out = append(out, kv)
	}
	return out
}

// worktree is one entry of git worktree list --porcelain.
type worktree struct {
	Path   string
	Head   string
	Branch string // the short name, or empty when detached
}

func worktrees(dir string) ([]worktree, error) {
	out, err := git(dir, "worktree", "list", "--porcelain")
	if err != nil {
		return nil, err
	}
	var list []worktree
	for block := range strings.SplitSeq(out, "\n\n") {
		var w worktree
		for line := range strings.SplitSeq(block, "\n") {
			key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
			switch key {
			case "worktree":
				w.Path = value
			case "HEAD":
				w.Head = value
			case "branch":
				w.Branch = strings.TrimPrefix(value, "refs/heads/")
			}
		}
		if w.Path != "" {
			list = append(list, w)
		}
	}
	return list, nil
}

// holding is the worktree that has branch checked out.
func holding(dir, branch string) (worktree, bool, error) {
	list, err := worktrees(dir)
	if err != nil {
		return worktree{}, false, err
	}
	for _, w := range list {
		if w.Branch == branch {
			return w, true, nil
		}
	}
	return worktree{}, false, nil
}

// rebasing says whether a rebase is in progress in the worktree at dir.
func rebasing(dir string) bool {
	for _, name := range []string{"rebase-merge", "rebase-apply"} {
		path, err := git(dir, "rev-parse", "--path-format=absolute", "--git-path", name)
		if err != nil {
			continue
		}
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	return false
}

// laneOf is the lane the queue judges a branch as: its name's, lane/<lane>/<name>, which the
// builder cannot change without the orchestrator, who types the name, seeing it. A branch not
// under lane/, or under lane/orchestrator/, is the orchestrator's and is not lane-checked: why
// says so. A worktree whose lane file names another lane than the branch's is refused: someone
// changed one of the two.
func laneOf(branch, dir string) (laneName, why string, err error) {
	name, under := lane.BranchLane(branch)
	switch {
	case !under:
		why = "the branch is not under lane/<lane>/, so it is the orchestrator's"
	case name == lane.Orchestrator:
		why = "the branch is under lane/orchestrator/"
	case !slices.Contains(lane.Lanes, name):
		return "", "", fmt.Errorf("%s names the lane %q, which is not one of %s", branch, name, strings.Join(lane.Lanes, ", "))
	}
	if dir == "" {
		return name, why, nil
	}
	gitDir, gerr := git(dir, "rev-parse", "--absolute-git-dir")
	if gerr != nil {
		return "", "", gerr
	}
	data, rerr := os.ReadFile(filepath.Join(gitDir, lane.LaneFile)) // #nosec G304 -- the worktree's own git directory.
	if rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
		return "", "", rerr
	}
	if file := strings.TrimSpace(string(data)); under && file != "" && file != name {
		return "", "", fmt.Errorf("the worktree %s records the lane %q, but its branch %s is the %s lane's; the queue judges by the branch name, and refuses a disagreement", dir, file, branch, name)
	}
	if why != "" {
		return "", why, nil
	}
	return name, "", nil
}

// overwritten reads the files git names in a merge it refused because the working tree's
// changes, or untracked files, would be overwritten.
func overwritten(stderr string) []string {
	var files []string
	listing := false
	for line := range strings.SplitSeq(stderr, "\n") {
		switch {
		case strings.Contains(line, "would be overwritten"):
			listing = true
		case listing && strings.HasPrefix(line, "\t"):
			files = append(files, strings.TrimSpace(line))
		default:
			listing = false
		}
	}
	return files
}

// CheckFunc runs the checks of tier in the worktree at dir, writing its output to out. It
// stops the checks when ctx ends.
type CheckFunc func(ctx context.Context, dir string, tier Tier, out io.Writer) error

// MakeCheck runs make <tier> BASE=main when cli/Makefile exists in the worktree,
// otherwise runs make <tier> BASE=main from the repository root.
func MakeCheck() CheckFunc {
	return func(ctx context.Context, dir string, tier Tier, out io.Writer) error {
		if _, err := os.Stat(filepath.Join(dir, "cli", "Makefile")); err == nil {
			return runGroup(ctx, dir, out, "make", "-C", "cli", string(tier), "BASE=main")
		}
		return runGroup(ctx, dir, out, "make", string(tier), "BASE=main")
	}
}

// CommandCheck runs the command argv gives for the tier in the worktree. The command runs in
// a process group of its own, and an ended context ends the whole group, so that no cargo or
// go test runs on after the queue restores the branch.
func CommandCheck(argv func(Tier) []string) CheckFunc {
	return func(ctx context.Context, dir string, tier Tier, out io.Writer) error {
		args := argv(tier)
		return runGroup(ctx, dir, out, args[0], args[1:]...)
	}
}

// gate is the shell that holds a command until the queue has recorded its process group: it
// reads one line from descriptor 3 and only then runs the command. A queue killed between the
// start and that record closes the pipe without the line, and the shell exits without running
// the command, so no check runs in a group that land-in-progress.json does not name.
const gate = `read -r _ <&3 || exit 125; exec 3<&-; exec "$@"`

// runGroup runs a command in dir in a process group of its own. When ctx ends the group gets
// SIGTERM, and whatever is left of it SIGKILL once the command has gone. The command starts
// only after the group is recorded through the context's hook.
func runGroup(ctx context.Context, dir string, out io.Writer, name string, args ...string) error {
	return runGroupIO(ctx, dir, out, out, name, args...)
}

// runGroupIO is runGroup with standard output and standard error apart.
func runGroupIO(ctx context.Context, dir string, stdout, stderr io.Writer, name string, args ...string) error {
	hold, release, err := os.Pipe()
	if err != nil {
		return err
	}
	defer func() { _ = release.Close() }()
	//nolint:forbidigo // debt(process): land check in its own process group, duplicating runner
	cmd := exec.CommandContext(ctx, "sh", append([]string{"-c", gate, "forge-land-check", name}, args...)...) // #nosec G204 -- the check command the queue was given.
	cmd.Dir = dir
	cmd.Env = cleanEnv()
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.ExtraFiles = []*os.File{hold}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	err = cmd.Start()
	_ = hold.Close()
	if err != nil {
		return err
	}
	if started, ok := ctx.Value(groupKey{}).(func(int)); ok {
		started(cmd.Process.Pid)
	}
	if _, err := release.Write([]byte("go\n")); err != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		return errors.Join(err, cmd.Wait())
	}
	_ = release.Close()
	err = cmd.Wait()
	if ctx.Err() != nil {
		// What the group's SIGTERM left running ends here, before the restore.
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	return err
}

// groupKey carries, in a context, the function runGroup calls with each process group it
// starts, so that a land can record the group in land-in-progress.json.
type groupKey struct{}

func withGroupHook(ctx context.Context, started func(pgid int)) context.Context {
	return context.WithValue(ctx, groupKey{}, started)
}

// killGroup ends the process group pgid, which a killed land's check left running: SIGTERM,
// then SIGKILL to what is left, waiting up to a few seconds for it to go.
func killGroup(pgid int) bool {
	if pgid <= 1 || syscall.Kill(-pgid, 0) != nil {
		return false
	}
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if time.Until(deadline) < 3*time.Second {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		}
		if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
			break
		}
	}
	return true
}

// GenerateFunc regenerates the register indexes in the worktree at dir.
type GenerateFunc func(ctx context.Context, dir string, out io.Writer) error

// GenerateRegisters regenerates the worktree's register indexes with the PRIMARY checkout's
// forge-register, built from its committed tree (cli/scripts/lib/check-tool.sh), over the
// worktree's registers: no program of the branch's runs. A primary checkout without the
// command does nothing.
func GenerateRegisters(ctx context.Context, dir string, out io.Writer) error {
	common, err := git(dir, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return err
	}
	tool, err := CheckTool(ctx, common, "sw-register", out)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return runGroup(ctx, dir, out, tool, "generate", "--root", filepath.Join(dir, register.DefaultRoot))
}

// CheckTool builds the check tool from main's committed tree (refs/heads/main) with
// tools/scripts/lib/check-tool.sh, as the pre-commit hook and land do, and answers the binary;
// fs.ErrNotExist when the primary checkout has no such command.
func CheckTool(ctx context.Context, common, tool string, out io.Writer) (string, error) {
	primary := filepath.Dir(common)
	if _, err := gitExact(primary, nil, "cat-file", "-e", "refs/heads/main:tools/cmd/"+tool+"/main.go"); err != nil {
		return "", fmt.Errorf("the primary checkout %s has no committed tools/cmd/%s: %w", primary, tool, errors.Join(fs.ErrNotExist, err))
	}
	script := filepath.Join(primary, "tools", "scripts", "lib", "check-tool.sh")
	var stdout bytes.Buffer
	if err := runGroupIO(ctx, primary, &stdout, out, "bash", script, common, tool); err != nil {
		return "", fmt.Errorf("build %s from the primary checkout's committed tree: %w", tool, err)
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	return lines[len(lines)-1], nil
}
