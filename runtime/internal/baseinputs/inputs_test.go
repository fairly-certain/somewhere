package baseinputs

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/repository"
)

const fixtureBase = "ssh://git@git.example.test:2222"

const testManifestData = `backends/api acme/api api
backends/worker acme/worker worker
frontends/web acme/web web
infrastructure/deploy acme/deploy deploy
`

func init() {
	repositoryManifestBytes = func() ([]byte, error) { return []byte(testManifestData), nil }
}

func testCatalog(t *testing.T) repository.Manifest {
	t.Helper()
	catalog, err := repository.ParseManifest([]byte(testManifestData))
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

func TestCaptureRequiresAnApplicationRepositoryCatalog(t *testing.T) {
	original := repositoryManifestBytes
	repositoryManifestBytes = func() ([]byte, error) { return nil, nil }
	t.Cleanup(func() { repositoryManifestBytes = original })

	directory := filepath.Join(t.TempDir(), "inputs")
	_, err := Capture(t.Context(), t.TempDir(), directory, fixtureBase)
	if err == nil || !strings.Contains(err.Error(), "no application repository catalog") {
		t.Fatalf("capture without a catalog returned %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, manifestName)); !os.IsNotExist(err) {
		t.Fatalf("capture published a manifest without application inputs: %v", err)
	}
}

func fixtureGit(t *testing.T, directory string, args ...string) string {
	t.Helper()
	output, err := git(t.Context(), directory, args...)
	if err != nil {
		t.Fatal(args[0], err)
	}
	return output
}

func inputSources(t *testing.T) (string, string, string) {
	t.Helper()
	root := t.TempDir()
	seed := filepath.Join(t.TempDir(), "seed")
	fixtureGit(t, "", "init", "--template=", "--initial-branch=master", seed)
	fixtureGit(t, seed, "config", "user.name", "Fixture")
	fixtureGit(t, seed, "config", "user.email", "fixture@example.test")
	if err := os.WriteFile(filepath.Join(seed, "README"), []byte("controlled default input\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seed, ".gitignore"), []byte("private-ignored\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, seed, "add", ".")
	fixtureGit(t, seed, "commit", "-qm", "controlled input")
	commit := fixtureGit(t, seed, "rev-parse", "HEAD")
	catalog := testCatalog(t)
	for _, entry := range catalog.Entries() {
		destination := filepath.Join(root, entry.Path)
		fixtureGit(t, "", "clone", "--bare", "--shared", "--no-hardlinks", seed, destination)
		fixtureGit(t, destination, "remote", "set-url", "origin", fixtureBase+"/"+entry.GitLabPath+".git")
	}
	return root, seed, commit
}

func TestCapturePreservesDirtySourcesAndExportsOnlyFrozenCommittedInputs(t *testing.T) {
	t.Parallel()
	sources, seed, commit := inputSources(t)
	catalog := testCatalog(t)
	first := catalog.Entries()[0]
	directory := filepath.Join(sources, first.Path)
	// Replace one bare source with a dirty working checkout on another branch.
	if err := os.RemoveAll(directory); err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, "", "clone", "--no-hardlinks", seed, directory)
	fixtureGit(t, directory, "remote", "set-url", "origin", fixtureBase+"/"+first.GitLabPath+".git")
	fixtureGit(t, directory, "config", "user.name", "Fixture")
	fixtureGit(t, directory, "config", "user.email", "fixture@example.test")
	fixtureGit(t, directory, "checkout", "-qb", "private-local")
	if err := os.WriteFile(filepath.Join(directory, "private-branch"), []byte("private branch fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, directory, "add", "private-branch")
	fixtureGit(t, directory, "commit", "-qm", "private local change")
	private := fixtureGit(t, directory, "rev-parse", "HEAD")
	for name, value := range map[string]string{"README": "dirty work\n", "private-ignored": "ignored content\n", "private-untracked": "untracked content\n"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fixtureGit(t, directory, "config", "credential.helper", "never-export-this-local-config")
	before := fixtureGit(t, directory, "status", "--porcelain=v1", "--untracked-files=all")
	foreign := filepath.Join(t.TempDir(), "unowned-empty")
	if err := os.Mkdir(foreign, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Capture(t.Context(), sources, foreign, fixtureBase); err == nil {
		t.Fatal("capture adopted an unrelated existing directory")
	}
	names, err := os.ReadDir(foreign)
	if err != nil || len(names) != 0 {
		t.Fatal("rejected directory was changed", err)
	}
	output := filepath.Join(t.TempDir(), "captured")
	checked, err := Capture(t.Context(), sources, output, fixtureBase)
	if err != nil {
		t.Fatal(err)
	}
	if len(checked.Plan.Repositories) != catalog.Len() || checked.Plan.Repositories[0].Commit != commit || checked.Plan.Repositories[0].Branch != "master" {
		t.Fatal("capture selected a working branch", checked.Plan.Repositories[0])
	}
	if fixtureGit(t, directory, "rev-parse", "HEAD") != private || fixtureGit(t, directory, "status", "--porcelain=v1", "--untracked-files=all") != before {
		t.Fatal("capture modified source checkout")
	}
	if fixtureGit(t, directory, "config", "credential.helper") != "never-export-this-local-config" {
		t.Fatal("source configuration changed")
	}
	target := filepath.Join(t.TempDir(), "consumer")
	fixtureGit(t, "", "clone", "--template=", filepath.Join(output, bundleName(0)), target)
	if fixtureGit(t, target, "rev-parse", "HEAD") != commit {
		t.Fatal("consumer did not get the pinned default")
	}
	for _, name := range []string{"private-branch", "private-ignored", "private-untracked"} {
		if _, err := os.Lstat(filepath.Join(target, name)); !os.IsNotExist(err) {
			t.Fatal("private checkout data entered bundle", name)
		}
	}
	if _, err := git(t.Context(), target, "cat-file", "-e", private); err == nil {
		t.Fatal("bundle included another branch's private commit")
	}
	independent, err := Verify(t.Context(), output, checked.ManifestSHA256)
	if err != nil || !reflect.DeepEqual(independent, checked) {
		t.Fatal("independent verification changed inputs", err)
	}
	if err := os.Rename(sources, sources+"-unavailable"); err != nil {
		t.Fatal(err)
	}
	replayed, err := Capture(t.Context(), sources, output, fixtureBase)
	if err != nil || !reflect.DeepEqual(replayed, checked) {
		t.Fatal("completed retry required live sources or changed pins", err)
	}
	if _, err := Verify(t.Context(), output, strings.Repeat("0", 64)); err == nil {
		t.Fatal("unapproved input manifest accepted")
	}
	if err := os.WriteFile(filepath.Join(output, "private-extra"), []byte("undeclared fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(t.Context(), output, checked.ManifestSHA256); err == nil {
		t.Fatal("undeclared input copied into verified set")
	}
	if err := os.Remove(filepath.Join(output, "private-extra")); err != nil {
		t.Fatal(err)
	}
	provision, err := os.ReadFile(filepath.Join(output, provisionName))
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(provision, []byte("# Provision an Ubuntu guest"), []byte("# CORRUPTED an Ubuntu guest"), 1)
	if bytes.Equal(provision, changed) {
		t.Fatal("fixture did not alter a valid archive body")
	}
	rewriteInput(t, filepath.Join(output, provisionName), changed)
	if _, err := Verify(t.Context(), output, checked.ManifestSHA256); err == nil {
		t.Fatal("changed valid provisioning bytes accepted")
	}
	rewriteInput(t, filepath.Join(output, provisionName), provision)
	if err := os.Chmod(filepath.Join(output, bundleName(0)), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(filepath.Join(output, bundleName(0)), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.WriteAt([]byte("corrupted"), 40)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(output, bundleName(0)), 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(t.Context(), output, checked.ManifestSHA256); err == nil {
		t.Fatal("changed bundle bytes accepted")
	}
}

func TestCaptureRetryRetainsPinsAndRecoversPendingPublication(t *testing.T) {
	t.Parallel()
	sources, seed, commit := inputSources(t)
	catalog := testCatalog(t)
	entries := catalog.Entries()
	broken := filepath.Join(sources, entries[1].Path)
	blob := fixtureGit(t, seed, "rev-parse", "HEAD:README")
	treeText := "100644 blob " + blob + "\tfuture-file\n"
	// Create the tree only in an independent repository. The source commit is
	// readable, but its absent tree makes export fail after durable plan capture.
	independent := filepath.Join(t.TempDir(), "independent")
	fixtureGit(t, "", "init", "--bare", "--template=", independent)
	tree := fixtureGitInput(t, independent, treeText, "mktree", "--missing")
	if err := os.WriteFile(filepath.Join(broken, "fixture-commit"), []byte("tree "+tree+"\nauthor Fixture <fixture@example.test> 1700000000 +0000\ncommitter Fixture <fixture@example.test> 1700000000 +0000\n\nfixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := fixtureGit(t, broken, "hash-object", "-t", "commit", "-w", filepath.Join(broken, "fixture-commit"))
	fixtureGit(t, broken, "update-ref", "refs/heads/master", bad)
	output := filepath.Join(t.TempDir(), "captured")
	if _, err := Capture(t.Context(), sources, output, fixtureBase); err == nil {
		t.Fatal("incomplete history captured")
	}
	root, err := privateDirectory(output)
	if err != nil {
		t.Fatal(err)
	}
	planBefore, err := readSmall(root, planName)
	if err != nil {
		t.Fatal(err)
	}
	firstBefore, err := hashFile(t.Context(), root, bundleName(0))
	if err != nil {
		t.Fatal("first committed bundle not retained", err)
	}
	_ = root.Close()
	if _, err := os.Lstat(filepath.Join(output, manifestName)); !os.IsNotExist(err) {
		t.Fatal("failed capture published a manifest")
	}
	if recovered := fixtureGitInput(t, broken, treeText, "mktree"); recovered != tree {
		t.Fatal("fixture tree differs")
	}
	first := filepath.Join(sources, entries[0].Path)
	fixtureGit(t, seed, "commit", "--allow-empty", "-qm", "newer default")
	newer := fixtureGit(t, seed, "rev-parse", "HEAD")
	fixtureGit(t, first, "update-ref", "refs/heads/master", newer)
	fixtureGit(t, broken, "update-ref", "refs/heads/master", newer)
	// The pinned original commit still exists. A new default must not retarget it.
	pending := filepath.Join(output, provisionName+".pending")
	if err := os.Link(filepath.Join(output, provisionName), pending); err != nil {
		t.Fatal(err)
	}
	checked, err := Capture(t.Context(), sources, output, fixtureBase)
	if err != nil || checked.Plan.Repositories[0].Commit != commit || checked.Plan.Repositories[1].Commit != bad {
		t.Fatal("retry selected current source refs", err)
	}
	root, err = privateDirectory(output)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	planAfter, err := readSmall(root, planName)
	if err != nil || string(planAfter) != string(planBefore) {
		t.Fatal("retry rewrote frozen plan", err)
	}
	firstAfter, err := hashFile(t.Context(), root, bundleName(0))
	if err != nil || firstAfter != firstBefore {
		t.Fatal("retry replaced already captured bytes", err)
	}
}

func fixtureGitInput(t *testing.T, directory, input string, args ...string) string {
	t.Helper()
	command := runner.Command{Name: "git", Args: append([]string{"-C", directory}, args...), Stdin: strings.NewReader(input), Env: map[string]string{"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}}
	result, err := (runner.ExecRunner{}).Run(t.Context(), command)
	if err != nil {
		t.Fatal("fixture Git plumbing", err)
	}
	return strings.TrimSpace(string(result.Stdout))
}

func TestCaptureRejectsUncapturedGitDependencies(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"submodule", "lfs", "partial", "shallow"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			sources, seed, commit := inputSources(t)
			if kind == "partial" || kind == "shallow" {
				catalog := testCatalog(t)
				first := filepath.Join(sources, catalog.Entries()[0].Path)
				if kind == "partial" {
					fixtureGit(t, first, "config", "remote.origin.promisor", "true")
				} else if err := os.WriteFile(filepath.Join(first, "shallow"), []byte(commit+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err := Capture(t.Context(), sources, filepath.Join(t.TempDir(), "capture"), fixtureBase); err == nil {
					t.Fatal("source requiring external history accepted", kind)
				}
				return
			}
			if kind == "lfs" {
				if err := os.WriteFile(filepath.Join(seed, "large-pointer"), []byte("version https://git-lfs.github.com/spec/v1\noid sha256:"+strings.Repeat("a", 64)+"\nsize 1000000\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				fixtureGit(t, seed, "add", "large-pointer")
			} else {
				fixtureGit(t, seed, "update-index", "--add", "--cacheinfo", "160000,"+commit+",external-module")
			}
			fixtureGit(t, seed, "commit", "-qm", "unsupported external data")
			selected := fixtureGit(t, seed, "rev-parse", "HEAD")
			catalog := testCatalog(t)
			first := filepath.Join(sources, catalog.Entries()[0].Path)
			// The shared fixture repository supplies the new objects without copying
			// any worktree or local source config into the bundle.
			fixtureGit(t, first, "update-ref", "refs/heads/master", selected)
			output := filepath.Join(t.TempDir(), "capture")
			if _, err := Capture(t.Context(), sources, output, fixtureBase); err == nil {
				t.Fatal("uncaptured Git dependency accepted", kind)
			}
			if _, err := os.Lstat(filepath.Join(output, manifestName)); !os.IsNotExist(err) {
				t.Fatal("unsupported source published input manifest")
			}
		})
	}
}

func rewriteInput(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.Chmod(name, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(name, 0o400); err != nil {
		t.Fatal(err)
	}
}
