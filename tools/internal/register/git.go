package register

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// repo is the Git checkout that holds a register root.
type repo struct {
	ctx context.Context
	// top is the checkout's root and rel the register root relative to it, with slashes.
	top, rel string
}

func openRepo(ctx context.Context, root string) (repo, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return repo{}, err
	}
	r := repo{ctx: ctx}
	if r.top, err = r.gitIn(abs, "rev-parse", "--show-toplevel"); err != nil {
		return repo{}, err
	}
	// Both paths through EvalSymlinks, so a temporary folder under a link resolves alike.
	top, err := filepath.EvalSymlinks(r.top)
	if err != nil {
		return repo{}, err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return repo{}, err
	}
	rel, err := filepath.Rel(top, resolved)
	if err != nil {
		return repo{}, err
	}
	r.top, r.rel = top, filepath.ToSlash(rel)
	return r, nil
}

// path is a register path, such as findings/F1.md, relative to the checkout.
func (r repo) path(name string) string {
	if r.rel == "." {
		return name
	}
	return r.rel + "/" + name
}

func (r repo) git(args ...string) (string, error) { return r.gitIn(r.top, args...) }

func (r repo) gitIn(dir string, args ...string) (string, error) {
	res, err := runner.ExecRunner{}.Run(r.ctx, runner.Command{
		Name: "git",
		Args: args,
		Dir:  dir,
	})
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(res.Stderr)))
	}
	return strings.TrimSpace(string(res.Stdout)), nil
}

// lines splits git's output into its non-empty lines.
func lines(out string) []string {
	var list []string
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			list = append(list, line)
		}
	}
	return list
}

const emptyTreeSHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

// mergeBase is the merge base of HEAD with ref, or by default with origin/main, or main
// without it, as make smoke measures a change.
func (r repo) mergeBase(ref string) (string, error) {
	// Initial pushes compare every tracked path against the empty tree.
	if ref == emptyTreeSHA {
		return ref, nil
	}
	if ref == "" {
		ref = "main"
		if _, err := r.git("rev-parse", "--verify", "--quiet", "origin/main"); err == nil {
			ref = "origin/main"
		}
	}
	return r.git("merge-base", "HEAD", ref)
}

// blobs reads files at a commit, each spec "commit:path", byte for byte, in one git call.
func (r repo) blobs(specs []string) ([][]byte, error) {
	res, err := runner.ExecRunner{}.Run(r.ctx, runner.Command{
		Name:  "git",
		Args:  []string{"cat-file", "--batch"},
		Dir:   r.top,
		Stdin: strings.NewReader(strings.Join(specs, "\n") + "\n"),
	})
	if err != nil {
		return nil, fmt.Errorf("git cat-file --batch: %w: %s", err, strings.TrimSpace(string(res.Stderr)))
	}
	out := res.Stdout
	var list [][]byte
	for _, spec := range specs {
		nl := bytes.IndexByte(out, '\n')
		if nl < 0 {
			return nil, fmt.Errorf("git cat-file --batch: short answer for %s", spec)
		}
		var sha, kind string
		var size int
		if _, err := fmt.Sscanf(string(out[:nl]), "%s %s %d", &sha, &kind, &size); err != nil || kind != "blob" || nl+1+size > len(out) {
			return nil, fmt.Errorf("%s: not a file (%s)", spec, out[:nl])
		}
		list = append(list, out[nl+1:nl+1+size])
		out = out[nl+1+size:]
		if len(out) > 0 && out[0] == '\n' {
			out = out[1:]
		}
	}
	return list, nil
}

// folderAt reads the files of a folder at a commit, by name.
func (r repo) folderAt(commit, dir string) (map[string][]byte, error) {
	names, err := r.git("ls-tree", "--name-only", commit+":"+dir)
	if err != nil {
		return nil, err
	}
	list := lines(names)
	var specs []string
	for _, name := range list {
		specs = append(specs, commit+":"+dir+"/"+name)
	}
	data, err := r.blobs(specs)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for i, name := range list {
		files[name] = data[i]
	}
	return files, nil
}

// shared is the clone's forge folder in its common Git directory, which every worktree of
// the clone shares.
func (r repo) shared() (string, error) {
	common, err := r.git("rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return "", err
	}
	return filepath.Join(common, "somewhere"), nil
}

// exists says whether a path exists in a commit.
func (r repo) exists(commit, path string) bool {
	_, err := r.git("cat-file", "-e", commit+":"+path)
	return err == nil
}
