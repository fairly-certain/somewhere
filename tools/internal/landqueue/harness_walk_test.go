package landqueue

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// realMetadata answers cargo metadata with the repository's own, its paths moved to the
// command's folder, and the toolchain with fixed versions.
type realMetadata struct {
	from string // the repository's root, as the metadata names it
	data []byte
}

func (m realMetadata) Run(_ context.Context, c runner.Command) (runner.Result, error) {
	line := strings.Join(append([]string{c.Name}, c.Args...), " ")
	switch {
	case strings.HasPrefix(line, "cargo metadata"):
		return runner.Result{Stdout: bytes.ReplaceAll(m.data, []byte(m.from+"/"), []byte(c.Dir+"/"))}, nil
	case line == "rustc -vV", line == "cargo -V", strings.HasSuffix(line, " --version"):
		return runner.Result{Stdout: []byte(c.Name + " 1\n")}, nil
	}
	return runner.Result{}, fmt.Errorf("realMetadata: no answer for %q", line)
}

func (realMetadata) Replace(runner.Command) error { return nil }

// The exhaustive proof of the binary key over the real workspace: for every workspace crate, a
// new source file moves the binary key exactly when the crate is in the normal closure of the
// four binaries' packages, and a new test file never does; either moves the tests key exactly
// when the crate's top-level folder holds a crate of the tests' closure. The closures are
// walked here again from cargo metadata's resolve with every feature, apart from
// binaryClosure and harnessClosure: a normal or build edge from forged, sw-provider-docker
// or sw-broker reaches the binaries, and a development edge only the tests.
func TestEveryWorkspaceCrateMovesTheBinaryKeyExactlyWhenTheBinariesBuildFromIt(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("cargo"); err != nil {
		t.Skip("cargo is not on PATH")
	}
	top, err := exec.CommandContext(t.Context(), "git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skipf("not in a checkout: %v", err)
	}
	repo := strings.TrimSpace(string(top))
	metadata := func(args ...string) []byte {
		t.Helper()
		var stdout, stderr bytes.Buffer
		cmd := exec.CommandContext(t.Context(), "cargo", append([]string{"metadata", "--format-version", "1", "--locked", "--offline"}, args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = repo, &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Skipf("cargo metadata --offline: %v: %s", err, stderr.String())
		}
		return stdout.Bytes()
	}
	noDeps := metadata("--no-deps")
	var resolve struct {
		Packages []struct {
			ID           string `json:"id"`
			Name         string `json:"name"`
			ManifestPath string `json:"manifest_path"`
		} `json:"packages"`
		WorkspaceMembers []string `json:"workspace_members"`
		WorkspaceRoot    string   `json:"workspace_root"`
		Resolve          struct {
			Nodes []struct {
				ID   string `json:"id"`
				Deps []struct {
					Pkg      string `json:"pkg"`
					DepKinds []struct {
						Kind *string `json:"kind"`
					} `json:"dep_kinds"`
				} `json:"deps"`
			} `json:"nodes"`
		} `json:"resolve"`
	}
	if err := json.Unmarshal(metadata("--all-features"), &resolve); err != nil {
		t.Fatal(err)
	}
	dirOf, idOf := map[string]string{}, map[string]string{}
	for _, p := range resolve.Packages {
		if slices.Contains(resolve.WorkspaceMembers, p.ID) {
			rel, err := filepath.Rel(resolve.WorkspaceRoot, filepath.Dir(p.ManifestPath))
			if err != nil {
				t.Fatal(err)
			}
			dirOf[p.ID], idOf[p.Name] = filepath.ToSlash(rel), p.ID
		}
	}
	type edge struct {
		to  string
		dev bool // a development edge only
	}
	edges := map[string][]edge{}
	for _, n := range resolve.Resolve.Nodes {
		for _, d := range n.Deps {
			dev := true
			for _, k := range d.DepKinds {
				if k.Kind == nil || *k.Kind != "dev" {
					dev = false
				}
			}
			edges[n.ID] = append(edges[n.ID], edge{d.Pkg, dev})
		}
	}
	walk := func(dev bool) map[string]bool {
		seen := map[string]bool{}
		var queue []string
		for _, root := range []string{"swd", "sw-provider-docker", "sw-broker"} {
			if idOf[root] == "" {
				t.Fatalf("%s is not a workspace member", root)
			}
			seen[idOf[root]] = true
			queue = append(queue, idOf[root])
		}
		for i := 0; i < len(queue); i++ {
			for _, e := range edges[queue[i]] {
				if _, member := dirOf[e.to]; member && !seen[e.to] && (dev || !e.dev) {
					seen[e.to] = true
					queue = append(queue, e.to)
				}
			}
		}
		return seen
	}
	binaries, tests := walk(false), walk(true)
	groups := map[string]bool{}
	for id := range tests {
		top, _, _ := strings.Cut(dirOf[id], "/")
		groups[top] = true
	}

	// A clone that shares the repository's objects; the bumps are trees written through an
	// index of its own, never a checkout.
	clone := filepath.Join(t.TempDir(), "clone")
	git := func(env []string, dir string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir, cmd.Env = dir, append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	head := git(nil, repo, "rev-parse", "HEAD")
	git(nil, repo, "clone", "-q", "--shared", "--no-checkout", repo, clone)
	index := []string{"GIT_INDEX_FILE=" + filepath.Join(t.TempDir(), "index")}
	git(index, clone, "read-tree", head)
	blob := git(nil, clone, "hash-object", "-w", "--stdin", "--path", "bump.rs")
	tc := toolchain{run: realMetadata{from: repo, data: noDeps}}
	keyOfTree := func(tree string) HarnessKeys {
		t.Helper()
		k, _, _, err := harnessKey(t.Context(), tc, clone, tree)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	bump := func(path string) HarnessKeys {
		t.Helper()
		git(index, clone, "update-index", "--add", "--cacheinfo", "100644,"+blob+","+path)
		tree := git(index, clone, "write-tree")
		git(index, clone, "update-index", "--force-remove", path)
		return keyOfTree(tree)
	}
	base := keyOfTree(git(index, clone, "write-tree"))
	if again := keyOfTree(head); base.Binary != again.Binary || base.Tests != again.Tests {
		t.Fatal("the clone's index does not hold HEAD's tree")
	}
	var inBinary int
	for id, dir := range dirOf {
		name := id
		top, _, _ := strings.Cut(dir, "/")
		for _, c := range []struct {
			folder        string
			binary, tests bool
		}{
			{"src", binaries[id], groups[top]},
			{testsFolder, false, groups[top]},
		} {
			got := bump(dir + "/" + c.folder + "/forge_key_bump.rs")
			if (got.Binary != base.Binary) != c.binary || (got.Tests != base.Tests) != c.tests {
				t.Errorf("%s (%s): a new file in %s moved the binary key %t and the tests key %t; want %t and %t",
					name, dir, c.folder, got.Binary != base.Binary, got.Tests != base.Tests, c.binary, c.tests)
			}
		}
		if binaries[id] {
			inBinary++
		}
	}
	if inBinary == 0 || inBinary == len(dirOf) || len(tests) <= inBinary {
		t.Fatalf("%d of %d crates in the binaries' closure and %d in the tests': the walk proves nothing", inBinary, len(dirOf), len(tests))
	}
	t.Logf("%d workspace crates: %d in the binaries' closure, %d in the tests'", len(dirOf), inBinary, len(tests))
}
