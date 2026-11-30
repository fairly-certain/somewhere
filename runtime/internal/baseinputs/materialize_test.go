//go:build linux

package baseinputs

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestMaterializeInstallsApprovedCommitsWithoutSourceAccessOrHostConfiguration(t *testing.T) {
	sources, _, commit := inputSources(t)
	inputs := filepath.Join(t.TempDir(), "inputs")
	checked, err := Capture(t.Context(), sources, inputs, fixtureBase)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(sources); err != nil {
		t.Fatal(err)
	}
	// A builder must not run checkout filters, hooks or templates from the host.
	foreign := filepath.Join(t.TempDir(), "foreign.gitconfig")
	if err := os.WriteFile(foreign, []byte("[core]\n\thooksPath = /not-a-build-input\n[init]\n\ttemplateDir = /not-a-build-input\n[url \"ext::not-a-build-input\"]\n\tinsteadOf = ssh://\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", foreign)
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.worktree")
	t.Setenv("GIT_CONFIG_VALUE_0", "/not-a-build-input")
	// Remove the caller's input path after verification, at the first checkout
	// command. Installation must consume the same checked private copies.
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	wrappers := t.TempDir()
	marker := filepath.Join(wrappers, "input-renamed")
	wrapper := `#!/bin/sh
for arg do
  case "$arg" in
    *'.forge-base-build-'*)
      if [ ! -e "$SOMEWHERE_TEST_MARKER" ]; then
        mv -- "$SOMEWHERE_TEST_INPUTS" "$SOMEWHERE_TEST_INPUTS.moved" || exit 1
        touch "$SOMEWHERE_TEST_MARKER" || exit 1
      fi
      ;;
  esac
done
exec "$SOMEWHERE_TEST_REAL_GIT" "$@"
`
	if err := os.WriteFile(filepath.Join(wrappers, "git"), []byte(wrapper), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOMEWHERE_TEST_REAL_GIT", realGit)
	t.Setenv("SOMEWHERE_TEST_INPUTS", inputs)
	t.Setenv("SOMEWHERE_TEST_MARKER", marker)
	t.Setenv("PATH", wrappers+string(os.PathListSeparator)+os.Getenv("PATH"))
	target := filepath.Join(t.TempDir(), "stack")
	if err := os.Chmod(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	actual, err := Materialize(t.Context(), inputs, checked.ManifestSHA256, target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("input rename did not exercise snapshot consumption", err)
	}
	if err := os.Rename(inputs+".moved", inputs); err != nil {
		t.Fatal(err)
	}
	if actual.ManifestSHA256 != checked.ManifestSHA256 || actual.Target != target || !reflect.DeepEqual(actual.Repositories, checked.Plan.Repositories) {
		t.Fatal("installed inputs lost their approved binding", actual)
	}
	entries, err := validatePlan(checked.Plan)
	if err != nil {
		t.Fatal(err)
	}
	for i, revision := range actual.Repositories {
		directory := filepath.Join(target, revision.Path)
		if fixtureGit(t, directory, "rev-parse", "HEAD") != commit || fixtureGit(t, directory, "symbolic-ref", "HEAD") != "refs/heads/master" || fixtureGit(t, directory, "rev-parse", "@{upstream}") != commit {
			t.Fatal("checkout does not track the selected default commit", revision.Path)
		}
		if fixtureGit(t, directory, "config", "--local", "--get", "remote.origin.url") != fixtureBase+"/"+entries[i].GitLabPath+".git" {
			t.Fatal("checkout lost its canonical origin", revision.Path)
		}
		if fixtureGit(t, directory, "status", "--porcelain=v1", "--untracked-files=all", "--ignored") != "" {
			t.Fatal("materialisation introduced local files", revision.Path)
		}
		if fixtureGit(t, directory, "fsck", "--full", "--strict") != "" {
			t.Fatal("checkout history is incomplete", revision.Path)
		}
		if value, _ := git(t.Context(), directory, "config", "--local", "--get-regexp", `^(credential\.|core\.hooksPath|init\.templateDir|url\.)`); value != "" {
			t.Fatal("host authentication or execution configuration entered checkout", revision.Path)
		}
	}
	data, err := os.ReadFile(filepath.Join(target, materializedMetadata, "materialized.json"))
	if err != nil {
		t.Fatal(err)
	}
	var receipt Materialized
	if err := json.Unmarshal(data, &receipt); err != nil || !reflect.DeepEqual(receipt, actual) {
		t.Fatal("stored receipt differs from acknowledged installation", err)
	}
	if data, err := os.ReadFile(filepath.Join(actual.ProvisionDirectory, "guest", "repos.txt")); err != nil || string(data) != checked.Plan.RepositoryManifest {
		t.Fatal("provisioning catalog differs from approved inputs", err)
	}
	if info, err := os.Stat(filepath.Join(actual.ProvisionDirectory, "guest", "provision.sh")); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatal("provisioning entry point is missing or not executable", err)
	}
	before := fixtureGit(t, filepath.Join(target, actual.Repositories[0].Path), "rev-parse", "HEAD")
	if _, err := Materialize(t.Context(), inputs, checked.ManifestSHA256, target); err == nil || !strings.Contains(err.Error(), "absent destination") {
		t.Fatal("existing destination was adopted", err)
	}
	if fixtureGit(t, filepath.Join(target, actual.Repositories[0].Path), "rev-parse", "HEAD") != before {
		t.Fatal("refused replay changed destination")
	}
	rewriteInput(t, filepath.Join(inputs, bundleName(0)), []byte("changed bytes"))
	rejected := filepath.Join(filepath.Dir(target), "rejected")
	if _, err := Materialize(t.Context(), inputs, checked.ManifestSHA256, rejected); err == nil {
		t.Fatal("materialisation accepted changed input bytes")
	}
	if _, err := os.Lstat(rejected); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed verification published a destination", err)
	}
	names, err := os.ReadDir(filepath.Dir(target))
	if err != nil || len(names) != 1 || names[0].Name() != "stack" {
		t.Fatal("materialisation left unexpected staging data", err)
	}
}

func TestMaterializationPublicationPreservesTargetCreatedAfterAdmission(t *testing.T) {
	directory := t.TempDir()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for _, name := range []string{"stage", "stack"} {
		if err := root.Mkdir(name, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := publishMaterialized(root, "stage", "stack"); err == nil {
		t.Fatal("publication replaced an empty destination created after admission")
	}
	for _, name := range []string{"stage", "stack"} {
		if _, err := root.Lstat(name); err != nil {
			t.Fatal("refused publication changed existing directories", err)
		}
	}
}
