//go:build linux

package baseinputs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

func TestRepositoryProbesIsolateWritesAndRetainStrictInputPolicy(t *testing.T) {
	sources, _, _ := inputSources(t)
	inputs := filepath.Join(t.TempDir(), "inputs")
	checked, err := Capture(t.Context(), sources, inputs, fixtureBase)
	if err != nil {
		t.Fatal(err)
	}
	var targets [2]string
	for i := range targets {
		parent := t.TempDir()
		if err := os.Chmod(parent, 0o700); err != nil {
			t.Fatal(err)
		}
		targets[i] = filepath.Join(parent, "stack")
		if _, err := Materialize(t.Context(), inputs, checked.ManifestSHA256, targets[i]); err != nil {
			t.Fatal(err)
		}
	}
	c := baseverify.Challenge{Schema: 1, PlanID: strings.Repeat("1", 32), GenerationID: strings.Repeat("2", 32), SealingSHA256: strings.Repeat("3", 64), Clones: []baseverify.ProbeClone{
		{MachineID: strings.Repeat("4", 32), RootID: strings.Repeat("5", 32), RootGUID: "100", Nonce: strings.Repeat("6", 32)},
		{MachineID: strings.Repeat("7", 32), RootID: strings.Repeat("8", 32), RootGUID: "101", Nonce: strings.Repeat("9", 32)},
	}}
	execRun := (runner.ExecRunner{}).Run
	probe := func(index int, write bool, run func(context.Context, runner.Command) (runner.Result, error)) (string, error) {
		return probeMaterialized(t.Context(), inputs, checked.ManifestSHA256, targets[index], c, c.Clones[index].MachineID, write, run)
	}
	// A persistence read must never manufacture an absent write.
	if _, err := probe(1, false, execRun); err == nil || !strings.Contains(err.Error(), "lost its verification reference") {
		t.Fatal("missing write accepted", err)
	}
	repo := filepath.Join(targets[0], checked.Plan.Repositories[0].Path)
	branch := fixtureGit(t, repo, "symbolic-ref", "HEAD")
	head := fixtureGit(t, repo, "rev-parse", "HEAD")
	ref := "refs/forge-runtime/base-verification/" + c.PlanID
	// Real mktag succeeds, but its acknowledgement is lost before update-ref.
	interrupted := false
	if _, err := probe(0, true, func(ctx context.Context, cmd runner.Command) (runner.Result, error) {
		result, err := execRun(ctx, cmd)
		if err == nil && !interrupted && cmd.Args[len(cmd.Args)-1] == "mktag" {
			interrupted = true
			return result, errors.New("lost tag acknowledgement")
		}
		return result, err
	}); err == nil || !interrupted {
		t.Fatal("interruption did not reach actual object write", err)
	}
	if got := fixtureGit(t, repo, "for-each-ref", "--format=%(refname)", ref); got != "" {
		t.Fatal("interrupted write moved reference", got)
	}
	first, err := probe(0, true, execRun)
	if err != nil {
		t.Fatal("exact own dangling tag was not recovered", err)
	}
	if got, err := probe(0, true, execRun); err != nil || got != first {
		t.Fatal("write replay changed proof", got, err)
	}
	if _, err := VerifyMaterialized(t.Context(), inputs, checked.ManifestSHA256, targets[0]); err == nil {
		t.Fatal("ordinary inspection accepted runtime probe refs")
	}
	if _, err := VerifyMaterialized(t.Context(), inputs, checked.ManifestSHA256, targets[1]); err != nil {
		t.Fatal("first clone changed its sibling", err)
	}
	second, err := probe(1, true, execRun)
	if err != nil || first == second {
		t.Fatal("clones lack distinct actual writes", err)
	}
	if got, err := probe(0, false, execRun); err != nil || got != first {
		t.Fatal("second clone changed first marker", got, err)
	}
	if fixtureGit(t, repo, "symbolic-ref", "HEAD") != branch || fixtureGit(t, repo, "rev-parse", "HEAD") != head || fixtureGit(t, repo, "status", "--porcelain=v1", "--untracked-files=no") != "" {
		t.Fatal("probe changed checkout")
	}
	// A peer's complete tag is present on the shared-input sibling, but is never
	// adopted as this root's retry. No ref or file may be repaired on refusal.
	if _, err := probeMaterialized(t.Context(), inputs, checked.ManifestSHA256, targets[0], c, c.Clones[1].MachineID, true, execRun); err == nil || !strings.Contains(err.Error(), "another clone") {
		t.Fatal("peer tag adopted", err)
	}
	readme := filepath.Join(repo, "README")
	original, err := os.ReadFile(readme)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(readme, []byte("private tracked change"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := probe(0, false, execRun); err == nil {
		t.Fatal("probe masked tracked drift")
	}
	if raw, err := os.ReadFile(readme); err != nil || string(raw) != "private tracked change" {
		t.Fatal("probe repaired tracked drift", err)
	}
	if err := os.WriteFile(readme, original, 0o600); err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, repo, "update-ref", "refs/heads/unapproved", head)
	if _, err := probe(0, true, execRun); err == nil {
		t.Fatal("probe admitted unrelated ref")
	}
	fixtureGit(t, repo, "update-ref", "-d", "refs/heads/unapproved")
	// Pending retry must not turn a foreign dangling object into an allowed write.
	foreignObject, err := execRun(t.Context(), runner.Command{Name: "/usr/bin/git", Args: []string{"hash-object", "-w", "--stdin"}, Dir: repo, Stdin: strings.NewReader("unapproved dangling object")})
	if err != nil {
		t.Fatal(err)
	}
	foreignOID := strings.TrimSpace(string(foreignObject.Stdout))
	if _, err := probe(0, true, execRun); err == nil || !strings.Contains(err.Error(), "extra objects") {
		t.Fatal("probe admitted unrelated dangling object", err)
	}
	objectPath := filepath.Join(repo, ".git", "objects", foreignOID[:2], foreignOID[2:])
	if _, err := os.Stat(objectPath); err != nil {
		t.Fatal("probe removed unrelated object", err)
	}
	if err := os.Remove(objectPath); err != nil {
		t.Fatal(err)
	}
	// Losing the exact ref after a successful write is a persistence failure.
	tag := fixtureGit(t, repo, "rev-parse", ref)
	fixtureGit(t, repo, "update-ref", "-d", ref)
	if _, err := probe(0, false, execRun); err == nil || !strings.Contains(err.Error(), "lost its verification reference") {
		t.Fatal("persistence repaired a lost ref", err)
	}
	if got := fixtureGit(t, repo, "for-each-ref", "--format=%(refname)", ref); got != "" {
		t.Fatal("lost ref recreated", got)
	}
	fixtureGit(t, repo, "update-ref", ref, tag)
	if got, err := probe(0, false, execRun); err != nil || got != first {
		t.Fatal("restored original write rejected", got, err)
	}
}
