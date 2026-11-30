//go:build linux

package baseinputs

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestVerifyMaterializedPreservesPinsAndRejectsDriftWithoutRepair(t *testing.T) {
	sources, seed, oldCommit := inputSources(t)
	if err := os.WriteFile(filepath.Join(seed, "README"), []byte("new approved input\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, seed, "add", "README")
	fixtureGit(t, seed, "commit", "-qm", "second approved revision")
	commit := fixtureGit(t, seed, "rev-parse", "HEAD")
	catalog := testCatalog(t)
	fixtureGit(t, filepath.Join(sources, catalog.Entries()[0].Path), "update-ref", "refs/heads/master", commit)
	inputs := filepath.Join(t.TempDir(), "inputs")
	checked, err := Capture(t.Context(), sources, inputs, fixtureBase)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "stack")
	if err := os.Chmod(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	installed, err := Materialize(t.Context(), inputs, checked.ManifestSHA256, target)
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(target, installed.Repositories[0].Path)
	for _, name := range []string{"private-ignored", "build-output"} {
		if err := os.WriteFile(filepath.Join(repo, name), []byte("local build output"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	verify := func() error {
		actual, err := VerifyMaterialized(t.Context(), inputs, checked.ManifestSHA256, target)
		if err == nil && !reflect.DeepEqual(actual, installed) {
			t.Fatal("verification changed installed input binding", actual)
		}
		return err
	}
	refuse := func(reason string) {
		t.Helper()
		if err := verify(); err == nil || !strings.Contains(err.Error(), reason) {
			t.Fatal("wrong drift refusal", reason, err)
		}
	}
	if err := verify(); err != nil {
		t.Fatal("build outputs prevented pin verification", err)
	}
	readme := filepath.Join(repo, "README")
	original, err := os.ReadFile(readme)
	if err != nil {
		t.Fatal(err)
	}
	for _, hidden := range []bool{false, true} {
		if err := os.WriteFile(readme, []byte("unapproved tracked change"), 0o600); err != nil {
			t.Fatal(err)
		}
		if hidden {
			fixtureGit(t, repo, "update-index", "--assume-unchanged", "README")
		}
		if hidden {
			refuse("index hides tracked working files")
		} else {
			refuse("has tracked changes")
		}
		if data, err := os.ReadFile(readme); err != nil || string(data) != "unapproved tracked change" {
			t.Fatal("verification repaired developer files", err)
		}
		fixtureGit(t, repo, "update-index", "--no-assume-unchanged", "README")
		if err := os.WriteFile(readme, original, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fixtureGit(t, repo, "checkout", "-b", "unapproved-branch")
	refuse("moved from its pinned branch")
	if fixtureGit(t, repo, "branch", "--show-current") != "unapproved-branch" {
		t.Fatal("verification changed branch")
	}
	fixtureGit(t, repo, "checkout", "master")
	fixtureGit(t, repo, "branch", "-D", "unapproved-branch")
	fixtureGit(t, repo, "branch", "extra-ref", oldCommit)
	refuse("moved from its pinned branch")
	fixtureGit(t, repo, "branch", "-D", "extra-ref")
	// Make every installed object loose so removing only the historical parent
	// does not damage HEAD, its tree, its working files or its configured refs.
	packs, err := filepath.Glob(filepath.Join(repo, ".git", "objects", "pack", "*.pack"))
	if err != nil || len(packs) != 1 {
		t.Fatal("history fixture needs the one captured bundle pack", packs, err)
	}
	pack, err := os.Open(packs[0])
	if err != nil {
		t.Fatal(err)
	}
	unpacked := t.TempDir()
	command := exec.CommandContext(t.Context(), "git", "unpack-objects", "-r")
	command.Dir, command.Stdin = repo, pack
	command.Env = append(os.Environ(), "GIT_OBJECT_DIRECTORY="+unpacked, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	output, unpackErr := command.CombinedOutput()
	_ = pack.Close()
	if unpackErr != nil {
		t.Fatal("unpack history fixture", unpackErr, string(output))
	}
	objects := filepath.Join(repo, ".git", "objects")
	if err := os.Rename(objects, filepath.Join(t.TempDir(), "original-objects")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(unpacked, objects); err != nil {
		t.Fatal(err)
	}
	oldObject := filepath.Join(repo, ".git", "objects", oldCommit[:2], oldCommit[2:])
	object, err := os.ReadFile(oldObject)
	if err != nil {
		t.Fatal("history-loss fixture needs the installed loose parent object", err)
	}
	if err := os.Remove(oldObject); err != nil {
		t.Fatal(err)
	}
	refuse("lost complete captured history")
	if err := os.WriteFile(oldObject, object, 0o444); err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, repo, "config", "filter.unapproved.clean", "unapproved-command")
	refuse("configuration differs")
	fixtureGit(t, repo, "config", "--remove-section", "filter.unapproved")
	provision := filepath.Join(installed.ProvisionDirectory, "guest", "provision.sh")
	if err := os.Chmod(provision, 0o700); err != nil {
		t.Fatal(err)
	}
	refuse("provisioning files differ")
	if err := os.Chmod(provision, 0o755); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(installed.ProvisionDirectory, "guest", "unapproved.sh")
	if err := os.WriteFile(extra, []byte("unapproved contents"), 0o600); err != nil {
		t.Fatal(err)
	}
	refuse("undeclared entries")
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	commondir := filepath.Join(repo, ".git", "commondir")
	if err := os.WriteFile(commondir, []byte("/outside-approved-repository"), 0o600); err != nil {
		t.Fatal(err)
	}
	refuse("external or incomplete Git state")
	if err := os.Remove(commondir); err != nil {
		t.Fatal(err)
	}
	receipt := filepath.Join(target, materializedMetadata, "materialized.json")
	originalReceipt, err := os.ReadFile(receipt)
	if err != nil {
		t.Fatal(err)
	}
	changed := installed
	changed.Repositories = append([]Revision(nil), installed.Repositories...)
	changed.Repositories[0].Branch = "unapproved-branch"
	data, err := json.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	rewriteInput(t, receipt, data)
	refuse("receipt differs")
	rewriteInput(t, receipt, originalReceipt)
	if err := verify(); err != nil {
		t.Fatal("restored approved inputs rejected", err)
	}
}
