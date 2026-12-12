package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

const maxRepoSyncFiles = 500

// syncRepoRunner executes the host-to-guest repository sync; tests may replace it.
var syncRepoRunner = syncRepoWithTransport

// newMachineSyncRepo copies a host checkout's branch, including commits that
// were never pushed and uncommitted files, into a machine repository through forged.
func newMachineSyncRepo(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var from string
	command := &cobra.Command{
		Use:   "sync-repo <name> <repository> --from <host checkout>",
		Short: "Copy a host checkout's branch and uncommitted files into a machine repository through swd",
		Long: `Makes the machine's repository match a checkout on this computer through swd, such as a worktree whose branch was never
pushed: the branch's new commits travel in a self-contained Git pack and are checked out (fast-forward only), then uncommitted
and untracked files are copied and deleted files removed. Ignored files, such as node_modules and .env, are never
copied. Run it again after more edits; it replaces what the last sync copied. It refuses when the machine's copy
has changes made inside the machine, or commits the host branch lacks, and names them.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(args[1]) == "" || strings.TrimSpace(from) == "" {
				return clierror.New("SW_REPO_SYNC_INVALID", "name the repository and the host checkout (--from)")
			}
			absFrom, err := filepath.Abs(from)
			if err != nil {
				return err
			}
			manifest, err := loadEmbeddedRepoManifest()
			if err != nil {
				return err
			}
			entry, err := resolveRepoEntry(manifest, args[1])
			if err != nil {
				return err
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			localHost := localHostName(options.config)
			row, err := ensureDaemonMachine(cmd.Context(), access, localHost, "", args[0], true)
			if err != nil {
				return err
			}
			guestExec := func(ctx context.Context, command runner.Command) (runner.Result, error) {
				stdin := ""
				if command.Stdin != nil {
					raw, _ := io.ReadAll(command.Stdin)
					stdin = string(raw)
				}
				execRes, execErr := runDaemonExec(ctx, access, daemonExecRequest{
					Machine:   row.Machine,
					Argv:      append([]string{command.Name}, command.Args...),
					Stdin:     stdin,
					LocalHost: localHost,
				})
				res := runner.Result{Stdout: []byte(execRes.Stdout), Stderr: []byte(execRes.Stderr), ExitCode: execRes.Status}
				if execErr != nil {
					return res, execErr
				}
				if execRes.Truncated {
					return res, errors.New("guest command output was truncated")
				}
				if execRes.Status != 0 {
					return res, fmt.Errorf("guest command exited %d: %s", execRes.Status, strings.TrimSpace(execRes.Stderr))
				}
				return res, nil
			}
			guestPush := func(ctx context.Context, local, remote string, mode os.FileMode) error {
				return pushFileViaDaemonExec(ctx, access, localHost, row.Machine, local, remote, mode)
			}
			login, err := guestExec(cmd.Context(), runner.Command{Name: "printenv", Args: []string{"HOME"}})
			home := strings.TrimSuffix(string(login.Stdout), "\n")
			if err != nil || !path.IsAbs(home) || path.Clean(home) != home || strings.ContainsAny(home, "\r\n") {
				return clierror.New("SW_REPO_SYNC_FAILED", "cannot resolve the guest home directory").WithCause(err)
			}
			guestDir := path.Join(home, "stack", entry.Path)
			cache := path.Join(home, ".cache/somewhere")
			result, err := syncRepoRunner(cmd.Context(), runner.ExecRunner{}, absFrom, guestDir, cache, guestExec, guestPush)
			if err != nil {
				return err
			}
			result.Machine, result.Repository = row.Fleet.Name, entry.Path
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, result)
			}
			commits := "the commit was already there"
			if result.Bundled {
				commits = "new commits bundled"
			}
			short := result.Commit
			if len(short) > 10 {
				short = short[:10]
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s %s: %s at %s (%s); %d files copied, %d deleted\n",
				result.Machine, result.Repository, result.Branch, short, commits, result.Copied, result.Deleted)
			return err
		},
	}
	command.Flags().StringVar(&from, "from", "", "Host checkout to copy from")
	_ = command.MarkFlagRequired("from")
	return command
}

func syncRepoWithTransport(
	ctx context.Context,
	host runner.Runner,
	from, guestDir, cache string,
	guest func(context.Context, runner.Command) (runner.Result, error),
	push func(ctx context.Context, local, remote string, mode os.FileMode) error,
) (cliRepoSyncResult, error) {
	return (cliRepoSyncer{
		host: host, from: from, guestDir: guestDir, cache: cache, guest: guest, push: push,
	}).sync(ctx)
}

type cliRepoSyncer struct {
	host     runner.Runner
	guest    func(context.Context, runner.Command) (runner.Result, error)
	push     func(ctx context.Context, local, remote string, mode os.FileMode) error
	from     string
	guestDir string
	cache    string
}

func (r cliRepoSyncer) hostGit(ctx context.Context, args ...string) (string, error) {
	result, err := r.host.Run(ctx, runner.Command{Name: "git", Args: append([]string{"-C", r.from}, args...)})
	return strings.TrimSpace(string(result.Stdout)), err
}

func (r cliRepoSyncer) guestGit(ctx context.Context, args ...string) (string, error) {
	result, err := r.guest(ctx, r.gitCommand(args...))
	return strings.TrimSpace(string(result.Stdout)), err
}

// Older Git versions ignore GIT_NO_LAZY_FETCH. Deny transports too so
// probing for a missing object can never depend on the guest's origin.
func (r cliRepoSyncer) gitCommand(args ...string) runner.Command {
	return runner.Command{Name: "env", Args: append([]string{
		"GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=", "git", "-C", r.guestDir,
	}, args...)}
}

func (r cliRepoSyncer) sync(ctx context.Context) (cliRepoSyncResult, error) {
	var result cliRepoSyncResult
	branch, err := r.hostGit(ctx, "symbolic-ref", "--short", "HEAD")
	if err != nil || branch == "" {
		return result, clierror.New("SW_REPO_SYNC_INVALID", r.from+" is not on a branch; check one out first").WithCause(err)
	}
	head, err := r.hostGit(ctx, "rev-parse", "HEAD")
	if err != nil {
		return result, clierror.New("SW_REPO_SYNC_INVALID", "cannot read HEAD in "+r.from).WithCause(err)
	}
	result.Branch, result.Commit = branch, head

	gitDir, err := r.guestGit(ctx, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return result, clierror.New("SW_REPO_SYNC_FAILED", "cannot read the guest repository "+r.guestDir).WithCause(err)
	}
	manifest := path.Join(gitDir, "forge-sync")
	if err := r.clearPreviousSync(ctx, manifest); err != nil {
		return result, err
	}
	if guestBranch, err := r.guestGit(ctx, "rev-parse", "--verify", "-q", "refs/heads/"+branch); err == nil && guestBranch != "" && guestBranch != head {
		if _, err := r.hostGit(ctx, "merge-base", "--is-ancestor", guestBranch, head); err != nil {
			return result, clierror.New("SW_REPO_SYNC_DIVERGED", fmt.Sprintf("the guest branch %s is at %s, which the host branch does not contain", branch, shortRepoCommit(guestBranch))).
				WithHint("Push or bundle the guest commits back to the host first, or rename one of the branches.")
		}
	}

	if _, err := r.guestGit(ctx, "cat-file", "-e", head+"^{commit}"); err != nil {
		if err := r.sendCommits(ctx, head); err != nil {
			return result, err
		}
		result.Bundled = true
	}
	if err := r.fillMissingBlobs(ctx, head); err != nil {
		return result, err
	}
	if _, err := r.guestGit(ctx, "checkout", "-q", "-B", branch, head); err != nil {
		return result, clierror.New("SW_REPO_SYNC_FAILED", "cannot check out "+branch+" in the guest").WithCause(err)
	}
	if result.Copied, result.Deleted, err = r.copyWorkingTree(ctx, manifest); err != nil {
		return result, err
	}
	if guestHead, err := r.guestGit(ctx, "rev-parse", "HEAD"); err != nil || guestHead != head {
		return result, clierror.New("SW_REPO_SYNC_FAILED", fmt.Sprintf("the guest is at %s after the sync, not %s", shortRepoCommit(guestHead), shortRepoCommit(head))).WithCause(err)
	}
	return result, nil
}

func (r cliRepoSyncer) sendCommits(ctx context.Context, head string) error {
	tips, err := r.guestGit(ctx, "for-each-ref", "--format=%(objectname)", "refs/heads", "refs/remotes")
	if err != nil {
		return clierror.New("SW_REPO_SYNC_FAILED", "cannot list the guest's branches").WithCause(err)
	}
	revisions := []string{head}
	seen := map[string]bool{}
	for _, tip := range strings.Fields(tips) {
		if seen[tip] {
			continue
		}
		seen[tip] = true
		if _, err := r.hostGit(ctx, "cat-file", "-e", tip+"^{commit}"); err == nil {
			revisions = append(revisions, "^"+tip)
		}
	}
	return r.sendPack(ctx, revisions, "--revs")
}

// A blobless guest can already have the target commit or its ancestors
// without having every blob in the checkout. Ask only about this tree.
func (r cliRepoSyncer) fillMissingBlobs(ctx context.Context, head string) error {
	const missing = `export GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL=
objects=$(git -C "$1" rev-list --objects --no-object-names --no-walk --missing=print "$2") || exit 1
printf '%s\n' "$objects" | sed -n 's/^?//p'`
	result, err := r.guest(ctx, runner.Command{Name: "sh", Args: []string{"-c", missing, "sync", r.guestDir, head}})
	if err != nil {
		return clierror.New("SW_REPO_SYNC_FAILED", "cannot inspect the guest checkout objects").WithCause(err)
	}
	ids := strings.Fields(string(result.Stdout))
	if len(ids) == 0 {
		return nil
	}
	// Never let a guest request an arbitrary object from the host.
	tree, err := r.hostGit(ctx, "ls-tree", "-r", "--format=%(objectname)", head)
	if err != nil {
		return clierror.New("SW_REPO_SYNC_FAILED", "cannot list host checkout objects").WithCause(err)
	}
	allowed := make(map[string]bool)
	for id := range strings.SplitSeq(tree, "\n") {
		allowed[id] = true
	}
	for _, id := range ids {
		if !allowed[id] {
			return clierror.New("SW_REPO_SYNC_FAILED", "guest requested an object outside the host checkout")
		}
	}
	return r.sendPack(ctx, ids)
}

// A normal (non-thin) pack keeps every delta base inside the transfer.
// index-pack installs objects without moving refs before checkout succeeds.
func (r cliRepoSyncer) sendPack(ctx context.Context, objects []string, options ...string) error {
	local, err := os.CreateTemp("", "sw-sync-*.pack")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(local.Name()) }()
	_, packErr := r.host.Run(ctx, runner.Command{
		Name: "git", Args: append([]string{"-C", r.from, "pack-objects", "--stdout"}, options...),
		Stdin: strings.NewReader(strings.Join(objects, "\n") + "\n"), Stdout: local,
	})
	if err := errors.Join(packErr, local.Close()); err != nil {
		return clierror.New("SW_REPO_SYNC_FAILED", "cannot pack the host objects").WithCause(err)
	}
	remote := path.Join(r.cache, filepath.Base(local.Name()))
	if err := r.push(ctx, local.Name(), remote, 0o600); err != nil {
		_, _ = r.guest(ctx, runner.Command{Name: "rm", Args: []string{"-f", "--", remote}})
		return clierror.New("SW_REPO_SYNC_FAILED", "cannot copy the pack into the guest").WithCause(err)
	}
	// Unlink the staging file once open, even if indexing fails or gets interrupted.
	const unpack = `set -e
exec < "$2"
rm -f -- "$2"
GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL= git -C "$1" index-pack --stdin`
	if _, err := r.guest(ctx, runner.Command{Name: "sh", Args: []string{"-c", unpack, "sync", r.guestDir, remote}}); err != nil {
		return clierror.New("SW_REPO_SYNC_FAILED", "the guest could not index the pack").WithCause(err)
	}
	return nil
}

func (r cliRepoSyncer) clearPreviousSync(ctx context.Context, manifest string) error {
	status, err := r.guest(ctx, r.gitCommand("status", "--porcelain=v1", "-z", "--untracked-files=all"))
	if err != nil {
		return clierror.New("SW_REPO_SYNC_FAILED", "cannot read the guest repository "+r.guestDir).WithCause(err)
	}
	dirty := repoStatusEntries(status.Stdout)
	if len(dirty) == 0 {
		return nil
	}
	recorded := map[string]string{}
	if data, err := r.guest(ctx, runner.Command{Name: "cat", Args: []string{"--", manifest}}); err == nil {
		for line := range strings.SplitSeq(string(data.Stdout), "\n") {
			if hash, file, ok := strings.Cut(line, " "); ok {
				recorded[file] = hash
			}
		}
	}
	var present []string
	for _, entry := range dirty {
		if !entry.deleted {
			present = append(present, entry.path)
		}
	}
	hashes := map[string]string{}
	if len(present) > 0 {
		output, err := r.guestGit(ctx, append([]string{"hash-object", "--"}, present...)...)
		if err != nil {
			return clierror.New("SW_REPO_SYNC_FAILED", "cannot hash the guest's changed files").WithCause(err)
		}
		for index, hash := range strings.Fields(output) {
			if index < len(present) {
				hashes[present[index]] = hash
			}
		}
	}
	var foreign, untracked []string
	for _, entry := range dirty {
		want, ok := recorded[entry.path]
		switch {
		case ok && entry.deleted && want == "-":
		case ok && !entry.deleted && want == hashes[entry.path]:
			if entry.untracked {
				untracked = append(untracked, entry.path)
			}
		default:
			foreign = append(foreign, entry.status+" "+entry.path)
		}
	}
	if len(foreign) > 0 {
		return clierror.New("SW_REPO_SYNC_GUEST_DIRTY", "the guest repository has changes made in the machine that a sync would overwrite:\n"+repoFirstLines(strings.Join(foreign, "\n"), 20)).
			WithHint("Commit, stash or discard them in the machine, then sync again.")
	}
	if _, err := r.guestGit(ctx, "reset", "-q", "--hard"); err != nil {
		return clierror.New("SW_REPO_SYNC_FAILED", "cannot undo the previous sync's changes").WithCause(err)
	}
	if len(untracked) > 0 {
		if _, err := r.guestGit(ctx, append([]string{"clean", "-q", "-f", "--"}, untracked...)...); err != nil {
			return clierror.New("SW_REPO_SYNC_FAILED", "cannot remove the previous sync's new files").WithCause(err)
		}
	}
	return nil
}

type repoStatusEntry struct {
	status    string
	path      string
	deleted   bool
	untracked bool
}

func repoStatusEntries(status []byte) []repoStatusEntry {
	var entries []repoStatusEntry
	fields := bytes.Split(status, []byte{0})
	for index := 0; index < len(fields); index++ {
		field := string(fields[index])
		if len(field) < 4 {
			continue
		}
		code := field[:2]
		entries = append(entries, repoStatusEntry{status: code, path: field[3:], deleted: strings.Contains(code, "D"), untracked: code == "??"})
		if code[0] == 'R' || code[0] == 'C' {
			index++
		}
	}
	return entries
}

func (r cliRepoSyncer) copyWorkingTree(ctx context.Context, manifest string) (copied, deleted int, err error) {
	result, err := r.host.Run(ctx, runner.Command{Name: "git", Args: []string{"-C", r.from, "status", "--porcelain=v1", "-z", "--untracked-files=all"}})
	if err != nil {
		return 0, 0, clierror.New("SW_REPO_SYNC_FAILED", "cannot read the host checkout's changes").WithCause(err)
	}
	paths := repoChangedPaths(result.Stdout)
	if len(paths) > maxRepoSyncFiles {
		return 0, 0, clierror.New("SW_REPO_SYNC_TOO_MANY", fmt.Sprintf("the host checkout has %d uncommitted files; sync copies at most %d", len(paths), maxRepoSyncFiles)).
			WithHint("Ignore build output in .gitignore, or commit the changes so they travel in the bundle.")
	}
	var records []string
	for _, relative := range paths {
		local := filepath.Join(r.from, filepath.FromSlash(relative))
		remote := path.Join(r.guestDir, relative)
		info, statErr := os.Lstat(local)
		switch {
		case os.IsNotExist(statErr):
			if _, err := r.guest(ctx, runner.Command{Name: "rm", Args: []string{"-f", "--", remote}}); err != nil {
				return copied, deleted, clierror.New("SW_REPO_SYNC_FAILED", "cannot delete "+relative+" in the guest").WithCause(err)
			}
			records = append(records, "- "+relative)
			deleted++
		case statErr != nil:
			return copied, deleted, statErr
		case !info.Mode().IsRegular():
			return copied, deleted, clierror.New("SW_REPO_SYNC_FAILED", relative+" is not a regular file; commit it so it travels in the bundle")
		default:
			if _, err := r.guest(ctx, runner.Command{Name: "mkdir", Args: []string{"-p", "--", path.Dir(remote)}}); err != nil {
				return copied, deleted, clierror.New("SW_REPO_SYNC_FAILED", "cannot create "+path.Dir(relative)+" in the guest").WithCause(err)
			}
			if err := r.push(ctx, local, remote, info.Mode().Perm()); err != nil {
				return copied, deleted, clierror.New("SW_REPO_SYNC_FAILED", "cannot copy "+relative).WithCause(err)
			}
			hash, err := r.hostGit(ctx, "hash-object", "--", relative)
			if err != nil {
				return copied, deleted, clierror.New("SW_REPO_SYNC_FAILED", "cannot hash "+relative).WithCause(err)
			}
			records = append(records, hash+" "+relative)
			copied++
		}
	}
	return copied, deleted, r.writeManifest(ctx, manifest, records)
}

func (r cliRepoSyncer) writeManifest(ctx context.Context, manifest string, records []string) error {
	local, err := os.CreateTemp("", "sw-sync-manifest-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(local.Name()) }()
	_, writeErr := local.WriteString(strings.Join(records, "\n") + "\n")
	if err := errors.Join(writeErr, local.Close()); err != nil {
		return err
	}
	if err := r.push(ctx, local.Name(), manifest, 0o600); err != nil {
		return clierror.New("SW_REPO_SYNC_FAILED", "cannot record the sync in the guest").WithCause(err)
	}
	return nil
}

func repoChangedPaths(status []byte) []string {
	var paths []string
	entries := bytes.Split(status, []byte{0})
	for index := 0; index < len(entries); index++ {
		entry := string(entries[index])
		if len(entry) < 4 {
			continue
		}
		paths = append(paths, entry[3:])
		if entry[0] == 'R' || entry[0] == 'C' {
			if index+1 < len(entries) && len(entries[index+1]) > 0 {
				paths = append(paths, string(entries[index+1]))
			}
			index++
		}
	}
	return paths
}

func repoFirstLines(text string, limit int) string {
	lines := strings.Split(text, "\n")
	if len(lines) <= limit {
		return text
	}
	return strings.Join(lines[:limit], "\n") + "\n... and " + strconv.Itoa(len(lines)-limit) + " more"
}

func shortRepoCommit(commit string) string {
	if len(commit) > 10 {
		return commit[:10]
	}
	return commit
}
