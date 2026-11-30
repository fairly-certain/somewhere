package baseinputs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

func newRepositoryProbe(c baseverify.Challenge, machine string, revision Revision, write bool) (repositoryProbe, error) {
	own, err := c.Clone(machine)
	if err != nil {
		return repositoryProbe{}, err
	}
	message, err := canonicalPlan(struct {
		Schema       int                   `json:"schema"`
		PlanID       string                `json:"plan_id"`
		GenerationID string                `json:"generation_id"`
		Clone        baseverify.ProbeClone `json:"clone"`
		Repository   string                `json:"repository"`
	}{1, c.PlanID, c.GenerationID, own, revision.Path})
	if err != nil {
		return repositoryProbe{}, err
	}
	content := []byte("object " + revision.Commit + "\ntype commit\ntag forge-verification-" + c.PlanID + "\ntagger Forge Runtime <forge-runtime@localhost> 0 +0000\n\n" + string(message))
	return repositoryProbe{ref: "refs/forge-runtime/base-verification/" + c.PlanID, content: content, allowPending: write}, nil
}

// probeMaterialized checks the full original input set before each controlled
// write or persistence read. It never changes checkout HEAD or tracked files.
func probeMaterialized(ctx context.Context, directory, approved, target string, c baseverify.Challenge, machine string, write bool, run func(context.Context, runner.Command) (runner.Result, error)) (string, error) {
	if c.Validate() != nil {
		return "", baseverify.ErrInspection
	}
	proofs := map[string]string{}
	_, err := approvedInputs(ctx, directory, approved, func(checked Checked, snapshot *os.Root, _ string) error {
		root, err := privateDirectory(target)
		if err != nil {
			return err
		}
		defer func() { _ = root.Close() }()
		raw, err := readSmall(root, materializedMetadata+"/materialized.json")
		if err != nil {
			return err
		}
		var materialized Materialized
		expected := Materialized{ManifestSHA256: checked.ManifestSHA256, Target: target, ProvisionDirectory: filepath.Join(target, materializedMetadata, "provision"), Repositories: checked.Plan.Repositories}
		if decode(raw, &materialized) != nil || !reflect.DeepEqual(materialized, expected) {
			return errors.New("probe workspace differs from original installed inputs")
		}
		if err := verifyInstalledProvision(ctx, snapshot, root); err != nil {
			return err
		}
		entries, err := validatePlan(checked.Plan)
		if err != nil {
			return err
		}
		for i, revision := range checked.Plan.Repositories {
			if err := checkRepositoryDirectory(root, revision.Path); err != nil {
				return err
			}
			probe, err := newRepositoryProbe(c, machine, revision, write)
			if err != nil {
				return err
			}
			repo := filepath.Join(target, revision.Path)
			origin, mirror := checked.Plan.remotes(entries[i])
			probe.oid, err = probeGit(ctx, repo, bytes.NewReader(probe.content), run, "hash-object", "-t", "tag", "--stdin")
			if err != nil || len(probe.oid) != len(revision.Commit) || strings.Trim(probe.oid, "0123456789abcdef") != "" {
				return baseverify.ErrInspection
			}
			if err := verifyInstalledRepositoryState(ctx, repo, origin, mirror, revision, &probe); err != nil {
				return fmt.Errorf("check probe repository %s: %w", revision.Path, err)
			}
			if write {
				exists, err := probe.inspect(ctx, repo)
				if err != nil {
					return err
				}
				if !exists {
					result, err := probeGit(ctx, repo, bytes.NewReader(probe.content), run, "mktag")
					if err != nil || result != probe.oid {
						return errors.Join(baseverify.ErrInspection, err)
					}
					if _, err := probeGit(ctx, repo, nil, run, "update-ref", probe.ref, probe.oid, strings.Repeat("0", len(probe.oid))); err != nil {
						return err
					}
				}
			}
			complete := probe
			complete.allowPending = false
			if err := verifyInstalledRepositoryState(ctx, repo, origin, mirror, revision, &complete); err != nil {
				return err
			}
			proofs[revision.Path] = probe.oid
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	raw, err := canonicalPlan(proofs)
	if err != nil {
		return "", err
	}
	return sum(raw), nil
}

func probeGit(ctx context.Context, directory string, input *bytes.Reader, run func(context.Context, runner.Command) (runner.Result, error), args ...string) (string, error) {
	env := map[string]string{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_SYSTEM": "/dev/null", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0"}
	argv := []string{"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.fsync=committed", "-c", "core.fsyncMethod=fsync", "-c", "protocol.ext.allow=never", "-c", "protocol.file.allow=never"}
	argv = append(argv, args...)
	command := runner.Command{Name: "/usr/bin/git", Args: argv, Dir: directory, Env: env}
	if input != nil {
		command.Stdin = input
	}
	// The runner for fixed guest probes uses exactly this environment and keeps
	// its inherited workspace lease. No global Git configuration is processed.
	keys := []string{}
	for _, entry := range os.Environ() {
		k, _, _ := strings.Cut(entry, "=")
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	command.UnsetEnv = keys
	result, err := run(ctx, command)
	if err != nil {
		return "", errors.Join(baseverify.ErrInspection, ctx.Err())
	}
	return strings.TrimSpace(string(result.Stdout)), nil
}
