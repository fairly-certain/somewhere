package baseinputs

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/gitmirror"
	"github.com/fairly-certain/somewhere/runtime/internal/repository"
)

type gitFailure struct {
	operation string
	status    int
}

func (e *gitFailure) Error() string {
	return fmt.Sprintf("Git %s failed with status %d", e.operation, e.status)
}

type boundedOutput struct{ bytes.Buffer }

func (b *boundedOutput) Write(data []byte) (int, error) {
	if b.Len()+len(data) > 16<<20 {
		return 0, errors.New("git inspection output exceeds its limit")
	}
	return b.Buffer.Write(data)
}

// git never fetches a partial clone's missing objects: inspection and
// verification stay offline. Only installation, through gitFetching, may.
func git(ctx context.Context, directory string, args ...string) (string, error) {
	return gitInput(ctx, directory, "", args...)
}

// gitInput is git with input on standard input.
func gitInput(ctx context.Context, directory, input string, args ...string) (string, error) {
	var output boundedOutput
	err := runGit(ctx, directory, input, false, &output, args...)
	return strings.TrimSpace(output.String()), err
}

// gitFetching is git that may fetch a partial clone's promised objects from
// its promisor remote, as a checkout of a blobless clone must.
func gitFetching(ctx context.Context, directory string, args ...string) (string, error) {
	var output boundedOutput
	err := runGit(ctx, directory, "", true, &output, args...)
	return strings.TrimSpace(output.String()), err
}

// lineCount counts output lines without keeping them, for listings larger
// than the bounded output allows.
type lineCount int

func (c *lineCount) Write(data []byte) (int, error) {
	*c += lineCount(bytes.Count(data, []byte{'\n'}))
	return len(data), nil
}

func runGit(ctx context.Context, directory, input string, lazy bool, output io.Writer, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	unset := []string{}
	for _, value := range os.Environ() {
		name, _, _ := strings.Cut(value, "=")
		if strings.HasPrefix(name, "GIT_") {
			unset = append(unset, name)
		}
	}
	env := map[string]string{"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_SYSTEM": "/dev/null", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0"}
	if !lazy {
		env["GIT_NO_LAZY_FETCH"] = "1"
	}
	arguments := []string{"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.sshCommand=ssh -o BatchMode=yes", "-c", "protocol.ext.allow=never", "-c", "protocol.file.allow=always", "-c", "fetch.fsckObjects=true", "-c", "transfer.fsckObjects=true"}
	arguments = append(arguments, args...)
	result, err := (runner.ExecRunner{}).Run(ctx, runner.Command{Name: "git", Args: arguments, Dir: directory, UnsetEnv: unset, Env: env, Stdin: strings.NewReader(input), Stdout: output, Stderr: io.Discard})
	if err != nil {
		return errors.Join(&gitFailure{operation: args[0], status: result.ExitCode}, ctx.Err())
	}
	return nil
}

func checkCompleteSource(ctx context.Context, directory string) error {
	shallow, err := git(ctx, directory, "rev-parse", "--is-shallow-repository")
	if err != nil {
		return err
	}
	if shallow != "false" {
		return errors.New("source repository needs complete history before capture")
	}
	partial, err := git(ctx, directory, "config", "--local", "--get-regexp", `^(extensions\.partial[Cc]lone|remote\..*\.promisor)$`)
	var failure *gitFailure
	if err != nil && (!errors.As(err, &failure) || failure.status != 1) {
		return err
	}
	if partial != "" {
		return errors.New("partial source repositories need their complete objects before capture")
	}
	return nil
}

func sourceDirectory(root string, entry repository.Entry) (string, error) {
	base, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	name, err := filepath.EvalSymlinks(filepath.Join(base, entry.Path))
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(name, base+string(filepath.Separator)) {
		return "", errors.New("repository source escapes the selected root")
	}
	return name, nil
}

// Parallel is how many repositories discovery, bundling and verification
// handle at once, as provisioning clones six at a time.
const Parallel = 6

// bounded runs work(0..count-1), Parallel at a time, and returns the first error
// in index order once every started call has returned.
func bounded(ctx context.Context, count int, work func(int) error) error {
	errs := make([]error, count)
	slots := make(chan struct{}, Parallel)
	var group sync.WaitGroup
	for i := range count {
		if err := ctx.Err(); err != nil {
			errs[i] = err
			break
		}
		slots <- struct{}{}
		group.Go(func() {
			defer func() { <-slots }()
			errs[i] = work(i)
		})
	}
	group.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// An empty source root selects the host's GitLab mirrors, never an implicit
// local checkout. The mirrors are refreshed first, so the frozen defaults are
// GitLab's at that refresh.
func resolveInputs(ctx context.Context, root string, mirrors *gitmirror.Store, base string, entries []repository.Entry) ([]Revision, error) {
	if root != "" {
		return resolve(ctx, root, base, entries)
	}
	if mirrors == nil || mirrors.Base != base {
		return nil, errors.New("GitLab capture needs the host mirrors of its GitLab source")
	}
	refreshed, err := mirrors.Refresh(ctx, entries)
	if err != nil {
		return nil, err
	}
	// A long clone over the gateway can drop; try the failed ones once more.
	var again []repository.Entry
	for i, outcome := range refreshed.Repositories {
		if outcome.State != gitmirror.Current {
			again = append(again, entries[i])
		}
	}
	if len(again) > 0 {
		retried, err := mirrors.Refresh(ctx, again)
		if err != nil {
			return nil, err
		}
		for _, outcome := range retried.Repositories {
			refreshed.Repositories[slices.IndexFunc(entries, func(e repository.Entry) bool { return e.Path == outcome.Path })] = outcome
		}
	}
	revisions := make([]Revision, 0, len(entries))
	for i, outcome := range refreshed.Repositories {
		if outcome.State != gitmirror.Current {
			return nil, fmt.Errorf("discover %s: mirror is %s: %s", entries[i].Path, outcome.State, outcome.Error)
		}
		if !branchPattern.MatchString(outcome.DefaultBranch) || !commitPattern.MatchString(outcome.Head) {
			return nil, fmt.Errorf("repository %s advertised an invalid default revision", entries[i].Path)
		}
		revisions = append(revisions, Revision{Path: entries[i].Path, Branch: outcome.DefaultBranch, Commit: outcome.Head})
	}
	return revisions, nil
}

func resolve(ctx context.Context, sourceRoot, base string, entries []repository.Entry) ([]Revision, error) {
	revisions := make([]Revision, 0, len(entries))
	for _, entry := range entries {
		directory, err := sourceDirectory(sourceRoot, entry)
		if err != nil {
			return nil, err
		}
		if err := checkCompleteSource(ctx, directory); err != nil {
			return nil, err
		}
		origin, err := git(ctx, directory, "config", "--local", "--get-all", "remote.origin.url")
		if err != nil || origin != base+"/"+entry.GitLabPath+".git" {
			return nil, fmt.Errorf("repository %s has an unexpected origin", entry.Path)
		}
		bare, err := git(ctx, directory, "rev-parse", "--is-bare-repository")
		if err != nil {
			return nil, err
		}
		ref := "refs/remotes/origin/HEAD"
		prefix := "refs/remotes/origin/"
		if bare == "true" {
			ref = "HEAD"
			prefix = "refs/heads/"
		}
		selected, err := git(ctx, directory, "symbolic-ref", ref)
		if err != nil || !strings.HasPrefix(selected, prefix) {
			return nil, fmt.Errorf("repository %s needs an explicit tracked default branch", entry.Path)
		}
		commit, err := git(ctx, directory, "rev-parse", "--verify", selected+"^{commit}")
		if err != nil {
			return nil, err
		}
		revisions = append(revisions, Revision{Path: entry.Path, Branch: strings.TrimPrefix(selected, prefix), Commit: commit})
	}
	return revisions, nil
}

func initBare(ctx context.Context, directory, commit string) error {
	format := "sha1"
	if len(commit) == 64 {
		format = "sha256"
	}
	_, err := git(ctx, "", "init", "--bare", "--template=", "--object-format="+format, directory)
	return err
}

// Both installation and inspection use this configuration policy. Builders
// cannot inherit local execution settings or change their captured origin.
// A repository delivered from the host mirror is a blobless partial clone of
// it, and the mirror is its only promisor remote. GitLab is not a promisor:
// Git tries the extensions.partialClone remote last, so a promisor origin
// would send every missing blob to GitLab first.
func repositoryConfiguration(origin, mirror string, revision Revision) map[string]string {
	settings := map[string]string{
		"core.repositoryformatversion": "0", "core.filemode": "true", "core.bare": "false", "core.logallrefupdates": "true", "core.autocrlf": "false",
		"remote.origin.url": origin, "remote.origin.fetch": "+refs/heads/*:refs/remotes/origin/*",
		"branch." + revision.Branch + ".remote": "origin", "branch." + revision.Branch + ".merge": "refs/heads/" + revision.Branch,
	}
	if len(revision.Commit) == 64 {
		settings["core.repositoryformatversion"] = "1"
		settings["extensions.objectformat"] = "sha256"
	}
	if mirror != "" {
		settings["core.repositoryformatversion"] = "1"
		settings["extensions.partialclone"] = "mirror"
		settings["remote.mirror.url"] = mirror
		settings["remote.mirror.promisor"] = "true"
		settings["remote.mirror.partialclonefilter"] = "blob:none"
	}
	return settings
}

// checkMirrorDelivery is capture's part of mirror delivery. Nothing is
// exported, but the pinned commit must be in the host mirror, its tree must
// hold no submodule or LFS pointer, and the mirror service must serve the
// repository at the URL the builder fetches from.
func checkMirrorDelivery(ctx context.Context, mirror, served string, revision Revision) error {
	temporary, err := os.MkdirTemp("", "forge-base-input-git-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	directory := filepath.Join(temporary, "repository")
	if err := initBare(ctx, directory, revision.Commit); err != nil {
		return err
	}
	if err := borrow(ctx, directory, mirror, revision.Commit); err != nil {
		return err
	}
	if err := checkTree(ctx, directory, revision); err != nil {
		return err
	}
	// Run from the empty repository, so no caller's URL rewrite applies.
	probe, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := git(probe, directory, "ls-remote", "--", served, "refs/heads/"+revision.Branch); err != nil {
		return fmt.Errorf("the host mirror service does not answer for %s; start it with forge host mirror serve, or capture with --input-delivery bundles: %w", served, err)
	}
	return nil
}

// checkPartialObjects is the object check of a blobless clone, in place of
// fsck --unreachable: in a partial clone fsck stops walking a commit's history
// at its first promised blob and reports the rest as unreachable. Every present
// object must pass fsck, every commit and tree of the pinned history must be
// present, and every present object must be reachable from a reference, except
// a pending verification tag.
func checkPartialObjects(ctx context.Context, directory string, revision Revision, pending string) error {
	if output, err := git(ctx, directory, "fsck", "--full", "--strict", "--no-reflogs", "--no-dangling"); err != nil || output != "" {
		return errors.Join(errors.New("installed repository has corrupt or missing objects"), err)
	}
	if _, err := git(ctx, directory, "rev-list", "--quiet", "--objects", "--filter=blob:none", "--missing=error", revision.Commit); err != nil {
		return errors.Join(errors.New("installed repository lost commits or trees of its captured history"), err)
	}
	var present, reachable lineCount
	if err := runGit(ctx, directory, "", false, &present, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)"); err != nil {
		return err
	}
	if err := runGit(ctx, directory, "", false, &reachable, "rev-list", "--objects", "--no-object-names", "--missing=allow-promisor", "--all"); err != nil {
		return err
	}
	extra := present - reachable
	if extra == 0 {
		return nil
	}
	if extra == 1 && pending != "" {
		if _, err := git(ctx, directory, "cat-file", "-e", pending); err == nil {
			return nil
		}
	}
	return fmt.Errorf("installed repository contains %d objects outside its captured history", extra)
}

func checkTree(ctx context.Context, directory string, revision Revision) error {
	tree, err := git(ctx, directory, "ls-tree", "-r", revision.Commit)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(tree, "\n") {
		if strings.HasPrefix(line, "160000 ") {
			return errors.New("application inputs contain a submodule without captured contents")
		}
	}
	// Bundles carry Git blobs, not external LFS objects. Refuse such inputs until
	// the producer can capture and independently check their complete object set.
	pointers, grepErr := git(ctx, directory, "grep", "-I", "-l", "-e", "^version https://git-lfs.github.com/spec/v1$", revision.Commit, "--")
	var failure *gitFailure
	if grepErr != nil && (!errors.As(grepErr, &failure) || failure.status != 1) {
		return grepErr
	}
	if pointers != "" {
		return errors.New("application inputs contain external Git LFS data")
	}
	return nil
}

// createBundle writes revision as a bundle of refs/heads/<branch>. From a local
// source root it fetches the commit; from the mirrors it borrows the mirror's
// objects, so nothing crosses the network. A prerequisite makes the bundle a
// thin range for a repository that already holds that commit.
func createBundle(ctx context.Context, sourceRoot string, mirrors *gitmirror.Store, base string, entry repository.Entry, revision Revision, prerequisite, target string) error {
	temporary, err := os.MkdirTemp("", "forge-base-input-git-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	directory := filepath.Join(temporary, "repository")
	if err := initBare(ctx, directory, revision.Commit); err != nil {
		return err
	}
	ref := "refs/heads/" + revision.Branch
	if _, err := git(ctx, directory, "check-ref-format", ref); err != nil {
		return err
	}
	if sourceRoot != "" {
		source, err := sourceDirectory(sourceRoot, entry)
		if err != nil {
			return err
		}
		if err := checkCompleteSource(ctx, source); err != nil {
			return err
		}
		origin, err := git(ctx, source, "config", "--local", "--get-all", "remote.origin.url")
		if err != nil || origin != base+"/"+entry.GitLabPath+".git" {
			return errors.New("pinned repository source changed origin")
		}
		if _, err := git(ctx, directory, "fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--", source, revision.Commit+":"+ref); err != nil {
			return err
		}
	} else {
		if mirrors == nil || mirrors.Base != base {
			return errors.New("GitLab capture needs the host mirrors of its GitLab source")
		}
		if err := borrow(ctx, directory, mirrors.Path(entry), revision.Commit); err != nil {
			return err
		}
		if _, err := git(ctx, directory, "update-ref", ref, revision.Commit); err != nil {
			return err
		}
	}
	if err := checkTree(ctx, directory, revision); err != nil {
		return err
	}
	if prerequisite == "" {
		_, err = git(ctx, directory, "bundle", "create", target, ref)
		return err
	}
	if !commitPattern.MatchString(prerequisite) {
		return errors.New("invalid bundle prerequisite")
	}
	if _, err := git(ctx, directory, "merge-base", "--is-ancestor", prerequisite, revision.Commit); err != nil {
		return fmt.Errorf("installed commit is not an ancestor of the pinned revision: %w", err)
	}
	_, err = git(ctx, directory, "bundle", "create", target, ref, "^"+prerequisite)
	return err
}

// borrow points directory at the mirror's objects and checks that commit is
// among them. A pinned commit the mirror no longer holds is never replaced.
func borrow(ctx context.Context, directory, mirror, commit string) error {
	if _, err := git(ctx, mirror, "rev-parse", "--is-bare-repository"); err != nil {
		return fmt.Errorf("the host mirror is absent; run forge host mirror refresh: %w", err)
	}
	objects := filepath.Join(mirror, "objects")
	if err := atomicfile.Write(filepath.Join(directory, "objects", "info", "alternates"), []byte(objects+"\n"), 0o600, 0o700); err != nil {
		return err
	}
	if _, err := git(ctx, directory, "cat-file", "-e", commit+"^{commit}"); err != nil {
		return fmt.Errorf("the host mirror no longer holds the pinned commit: %w", err)
	}
	return nil
}

func verifyBundle(ctx context.Context, name string, revision Revision) error {
	temporary, err := os.MkdirTemp("", "forge-base-input-check-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	directory := filepath.Join(temporary, "repository")
	if err := initBare(ctx, directory, revision.Commit); err != nil {
		return err
	}
	ref := "refs/heads/" + revision.Branch
	if _, err := git(ctx, directory, "check-ref-format", ref); err != nil {
		return err
	}
	heads, err := git(ctx, directory, "bundle", "list-heads", name)
	if err != nil || heads != revision.Commit+" "+ref {
		return errors.New("bundle does not advertise exactly its pinned revision")
	}
	if _, err := git(ctx, directory, "bundle", "verify", name); err != nil {
		return fmt.Errorf("bundle requires missing history or external objects: %w", err)
	}
	if _, err := git(ctx, directory, "fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--", name, ref+":"+ref); err != nil {
		return err
	}
	unreachable, err := git(ctx, directory, "fsck", "--full", "--strict", "--no-reflogs", "--unreachable")
	if err != nil {
		return err
	}
	if unreachable != "" {
		return errors.New("bundle includes objects outside its pinned history")
	}
	return checkTree(ctx, directory, revision)
}

// verifyRange is verifyBundle for a thin range bundle, which needs its
// prerequisite's history: the check borrows the mirror's objects for it. The
// bundle must name exactly its pinned head and the one prerequisite, apply on
// top of it with every object checked, and add no object that is neither in the
// range nor already in the mirror (a thin pack's delta bases).
func verifyRange(ctx context.Context, mirror, name string, revision Revision, prerequisite string) error {
	temporary, err := os.MkdirTemp("", "forge-base-input-check-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	directory := filepath.Join(temporary, "repository")
	if err := initBare(ctx, directory, revision.Commit); err != nil {
		return err
	}
	if err := borrow(ctx, directory, mirror, prerequisite); err != nil {
		return err
	}
	ref := "refs/heads/" + revision.Branch
	if _, err := git(ctx, directory, "check-ref-format", ref); err != nil {
		return err
	}
	heads, err := git(ctx, directory, "bundle", "list-heads", name)
	if err != nil || heads != revision.Commit+" "+ref {
		return errors.New("bundle does not advertise exactly its pinned revision")
	}
	required, err := bundlePrerequisites(name)
	if err != nil || len(required) != 1 || required[0] != prerequisite {
		return errors.New("bundle does not require exactly its installed commit")
	}
	if _, err := git(ctx, directory, "bundle", "verify", name); err != nil {
		return fmt.Errorf("bundle requires missing history or external objects: %w", err)
	}
	// A bundle always arrives as one kept pack, so its objects can be listed.
	if _, err := git(ctx, directory, "fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--", name, ref+":"+ref); err != nil {
		return err
	}
	inRange := map[string]bool{}
	listing, err := git(ctx, directory, "rev-list", "--objects", "--no-object-names", revision.Commit, "^"+prerequisite)
	if err != nil {
		return err
	}
	for _, object := range strings.Fields(listing) {
		inRange[object] = true
	}
	packs, err := filepath.Glob(filepath.Join(directory, "objects", "pack", "*.idx"))
	if err != nil {
		return err
	}
	var outside []string
	for _, pack := range packs {
		index, err := git(ctx, directory, "verify-pack", "-v", pack)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(index, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && commitPattern.MatchString(fields[0]) && !inRange[fields[0]] {
				outside = append(outside, fields[0])
			}
		}
	}
	if len(outside) > 0 {
		present, err := gitInput(ctx, mirror, strings.Join(outside, "\n")+"\n", "cat-file", "--batch-check=%(objectname)")
		if err != nil {
			return err
		}
		for _, line := range strings.Split(present, "\n") {
			if strings.HasSuffix(line, " missing") {
				return errors.New("bundle includes objects outside its pinned history")
			}
		}
	}
	return checkTree(ctx, directory, revision)
}

// bundlePrerequisites reads the prerequisite commits from a bundle's header.
func bundlePrerequisites(name string) ([]string, error) {
	file, err := os.Open(name) // #nosec G304 -- a bundle path the caller owns.
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	reader := bufio.NewReader(io.LimitReader(file, 1<<20))
	var required []string
	for first := true; ; first = false {
		line, err := reader.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("bundle header is incomplete: %w", err)
		}
		line = strings.TrimSuffix(line, "\n")
		if first {
			if !strings.HasPrefix(line, "# v2 git bundle") && !strings.HasPrefix(line, "# v3 git bundle") {
				return nil, errors.New("not a Git bundle")
			}
			continue
		}
		if line == "" {
			return required, nil
		}
		if commit, ok := strings.CutPrefix(line, "-"); ok {
			commit, _, _ = strings.Cut(commit, " ")
			required = append(required, commit)
		}
	}
}
