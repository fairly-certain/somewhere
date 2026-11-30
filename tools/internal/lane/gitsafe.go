package lane

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// Git that no configuration can blind (docs/contributing/README.md, "Requests and grants").
// The lane tool, the pre-commit hook's check and the merge queue run every git command with
// SafeGitArgs before its own arguments and in SafeGitEnv: no system or global configuration,
// no replace objects, no GIT_* variable of the caller's, and fixed values for every setting
// that changes what git reports or runs a program: submodules always shown, no fsmonitor, no
// attributes file of the user's, no hooks (the queue's rebase runs no builder's program), no
// external diff, no editor, no signing, no automatic squash, stash, rerere or maintenance. The
// repository's own configuration is still read, so UnsafeConfig refuses the keys in it that
// would change those answers.

// SafeGitArgs are the arguments every git call begins with.
func SafeGitArgs() []string {
	settings := []string{
		"diff.ignoreSubmodules=none", "status.submoduleSummary=false", "submodule.recurse=false",
		"core.fsmonitor=false", "core.untrackedCache=false", "core.splitIndex=false",
		"core.attributesFile=/dev/null", "core.hooksPath=/dev/null", "core.sshCommand=ssh",
		"core.editor=true", "sequence.editor=true", "commit.gpgSign=false", "tag.gpgSign=false",
		"log.showSignature=false", "diff.renames=false", "diff.noprefix=false",
		"rebase.autoSquash=false", "rebase.autoStash=false", "rebase.updateRefs=false",
		"rebase.instructionFormat=", "rerere.enabled=false", "gc.auto=0", "maintenance.auto=false",
		"protocol.allow=never", "core.quotePath=false",
	}
	args := []string{"--no-replace-objects"}
	for _, s := range settings {
		args = append(args, "-c", s)
	}
	return args
}

// SafeGitEnv is the environment of every git call: the caller's without any GIT_* variable,
// and no system or global configuration, no replace objects, no prompt.
func SafeGitEnv() (set map[string]string, unset []string) {
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "GIT_") {
			unset = append(unset, name)
		}
	}
	return map[string]string{
		"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.DevNull, "GIT_NO_REPLACE_OBJECTS": "1",
		"GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0",
	}, unset
}

// SafeGitEnviron is SafeGitEnv as a whole environment, for an exec.Cmd.
func SafeGitEnviron() []string {
	set, _ := SafeGitEnv()
	var out []string
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); !strings.HasPrefix(name, "GIT_") {
			out = append(out, kv)
		}
	}
	for k, v := range set {
		out = append(out, k+"="+v)
	}
	return out
}

// safeCommand is git with args, made config-proof.
func safeCommand(dir string, args []string) runner.Command {
	set, unset := SafeGitEnv()
	return runner.Command{Name: "git", Args: append(SafeGitArgs(), args...), Dir: dir, Env: set, UnsetEnv: unset}
}

// relativeHooksPath is the relative core.hooksPath value accepted alongside PrimaryHooks
// (for make hooks or Commit 4's relative core.hooksPath setting).
const relativeHooksPath = "tools/scripts/git-hooks"

// PrimaryHooks is the primary checkout's hooks folder, the one core.hooksPath may name, from the
// common git directory: make hooks writes it.
func PrimaryHooks(common string) string {
	return filepath.Join(filepath.Dir(common), "tools", "scripts", "git-hooks")
}

func allowedHooksPath(value, hooks string) bool {
	if strings.TrimSpace(value) == "" {
		return false
	}
	clean := filepath.Clean(value)
	return clean == filepath.Clean(hooks) || filepath.ToSlash(clean) == relativeHooksPath
}

// unsafeKey matches a configuration key that lets a builder run a program inside the queue or
// change what git reports, compared lower-cased as git reports keys.
var unsafeKey = regexp.MustCompile(`^(core\.(hookspath|fsmonitor|attributesfile|sshcommand|editor|pager|askpass|gitproxy|worktree|excludesfile)|sequence\.editor|diff\..*|merge\..*\.driver|filter\..*|include\.path|includeif\..*|alias\..*|rebase\..*|rerere\..*|url\..*\.insteadof|url\..*\.pushinsteadof|protocol\..*|credential\..*|gpg\..*|status\..*|submodule\..*|uploadpack\..*|receive\..*|extensions\.worktreeconfig)$`)

// UnsafeConfig lists, from the repository's local configuration and, where the repository has
// per-worktree configuration, the worktree's, each key that would let a builder run code inside
// the queue or change what git reports, with its origin and how to remove it. core.hooksPath
// set to hooks (the primary checkout's hooks folder) or relative tools/scripts/git-hooks is the
// one exempt key: make hooks writes it.
func UnsafeConfig(ctx context.Context, dir, hooks string, run runner.Runner) ([]string, error) {
	var out []string
	for _, scope := range []string{"--local", "--worktree"} {
		cmd := safeCommand(dir, []string{"config", "--null", "--show-origin", "--list", scope})
		res, err := run.Run(ctx, cmd)
		if err != nil {
			if scope == "--worktree" {
				continue // no per-worktree configuration enabled
			}
			return nil, fmt.Errorf("git config --list %s: %w", scope, err)
		}
		fields := strings.Split(string(res.Stdout), "\x00")
		for i := 0; i+1 < len(fields); i += 2 {
			origin, entry := fields[i], fields[i+1]
			key, value, _ := strings.Cut(entry, "\n")
			key = strings.ToLower(key)
			if !unsafeKey.MatchString(key) {
				continue
			}
			if key == "core.hookspath" && allowedHooksPath(value, hooks) {
				continue
			}
			file := strings.TrimPrefix(origin, "file:")
			out = append(out, fmt.Sprintf("%s = %q, in %s: remove it with git config --file %s --unset-all %s", key, value, origin, file, key))
		}
	}
	return out, nil
}
