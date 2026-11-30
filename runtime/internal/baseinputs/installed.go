package baseinputs

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// VerifyMaterialized checks installed code against the complete approved input
// set. Ignored and untracked build outputs are allowed; tracked changes are not.
// It does not repair repositories, refresh refs or contact their origins.
func VerifyMaterialized(ctx context.Context, directory, approved, target string) (Materialized, error) {
	var result Materialized
	_, err := approvedInputs(ctx, directory, approved, func(checked Checked, snapshot *os.Root, _ string) error {
		root, err := privateDirectory(target)
		if err != nil {
			return err
		}
		defer func() { _ = root.Close() }()
		data, err := readSmall(root, materializedMetadata+"/materialized.json")
		if err != nil {
			return err
		}
		if err := decode(data, &result); err != nil {
			return err
		}
		expected := Materialized{ManifestSHA256: checked.ManifestSHA256, Target: target, ProvisionDirectory: filepath.Join(target, materializedMetadata, "provision"), Repositories: checked.Plan.Repositories}
		if !reflect.DeepEqual(result, expected) {
			return errors.New("installed receipt differs from approved inputs")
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
			origin, mirror := checked.Plan.remotes(entries[i])
			if err := verifyInstalledRepository(ctx, filepath.Join(target, revision.Path), origin, mirror, revision); err != nil {
				return fmt.Errorf("check installed %s: %w", revision.Path, err)
			}
		}
		return nil
	})
	if err != nil {
		return Materialized{}, err
	}
	return result, nil
}

func checkRepositoryDirectory(root *os.Root, name string) error {
	for current := name + "/.git"; current != "."; current = filepath.Dir(current) {
		info, err := root.Lstat(current)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return errors.New("installed repository and its parents must be real directories")
		}
	}
	for _, special := range []string{"commondir", "objects/info/alternates", "info/sparse-checkout", "shallow"} {
		if _, err := root.Lstat(name + "/.git/" + special); !errors.Is(err, os.ErrNotExist) {
			return errors.New("installed repository contains external or incomplete Git state")
		}
	}
	return nil
}

// A mirror, when not empty, makes the repository a blobless clone of it.
func verifyInstalledRepository(ctx context.Context, directory, origin, mirror string, revision Revision) error {
	return verifyInstalledRepositoryState(ctx, directory, origin, mirror, revision, nil)
}

func verifyInstalledRepositoryState(ctx context.Context, directory, origin, mirror string, revision Revision, probe *repositoryProbe) error {
	// Inspect without processing include directives before ordinary Git commands
	// can apply local hooks, filters, alternate worktrees or credential helpers.
	configuration, err := git(ctx, directory, "config", "--local", "--no-includes", "--null", "--list")
	if err != nil {
		return err
	}
	expected := repositoryConfiguration(origin, mirror, revision)
	actual := map[string]string{}
	for _, setting := range strings.Split(strings.TrimSuffix(configuration, "\x00"), "\x00") {
		key, value, ok := strings.Cut(setting, "\n")
		if _, duplicate := actual[key]; !ok || duplicate {
			return errors.New("installed repository has ambiguous Git configuration")
		}
		actual[key] = value
	}
	if !reflect.DeepEqual(actual, expected) {
		var keys []string
		for key := range maps.Keys(actual) {
			if value, ok := expected[key]; !ok || value != actual[key] {
				keys = append(keys, key)
			}
		}
		for key := range maps.Keys(expected) {
			if _, ok := actual[key]; !ok {
				keys = append(keys, key)
			}
		}
		slices.Sort(keys)
		return fmt.Errorf("installed repository configuration differs from its captured origin and branch at %s", strings.Join(keys, ", "))
	}
	refs := []string{revision.Commit + " refs/heads/" + revision.Branch, revision.Commit + " refs/remotes/origin/HEAD", revision.Commit + " refs/remotes/origin/" + revision.Branch}
	// pending is a verification tag written before its reference, the one
	// unreachable object a probe admits.
	pending := ""
	if probe != nil {
		exists, err := probe.inspect(ctx, directory)
		if err != nil {
			return err
		}
		if exists {
			refs = append(refs, probe.oid+" "+probe.ref)
		} else if probe.allowPending {
			pending = probe.oid
		}
	}
	slices.SortFunc(refs, func(a, b string) int {
		_, ar, _ := strings.Cut(a, " ")
		_, br, _ := strings.Cut(b, " ")
		return strings.Compare(ar, br)
	})
	checks := []struct {
		args []string
		want string
	}{
		{[]string{"rev-parse", "--verify", "HEAD"}, revision.Commit},
		{[]string{"symbolic-ref", "HEAD"}, "refs/heads/" + revision.Branch},
		{[]string{"rev-parse", "@{upstream}"}, revision.Commit},
		{[]string{"symbolic-ref", "refs/remotes/origin/HEAD"}, "refs/remotes/origin/" + revision.Branch},
		{[]string{"--no-optional-locks", "status", "--porcelain=v1", "--untracked-files=no"}, ""},
		{[]string{"for-each-ref", "--sort=refname", "--format=%(objectname) %(refname)"}, strings.Join(refs, "\n")},
	}
	for _, check := range checks {
		value, err := git(ctx, directory, check.args...)
		if err != nil || value != check.want {
			return errors.New("installed repository moved from its pinned branch or has tracked changes")
		}
	}
	flags, err := git(ctx, directory, "ls-files", "-v", "-z")
	if err != nil {
		return err
	}
	if flags != "" {
		for _, entry := range strings.Split(strings.TrimSuffix(flags, "\x00"), "\x00") {
			if !strings.HasPrefix(entry, "H ") {
				return errors.New("installed index hides tracked working files")
			}
		}
	}
	if mirror != "" {
		return checkPartialObjects(ctx, directory, revision, pending)
	}
	output, err := git(ctx, directory, "fsck", "--full", "--strict", "--no-reflogs", "--unreachable")
	if err != nil || output != "" && (probe == nil || !probe.allowPending || output != "unreachable tag "+probe.oid) {
		return errors.Join(errors.New("installed repository lost complete captured history or contains extra objects"), err)
	}
	return nil
}

func verifyInstalledProvision(ctx context.Context, snapshot, root *os.Root) error {
	file, err := openFile(snapshot, provisionName, 0o400)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	archive := tar.NewReader(file)
	seen := map[string]bool{}
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := materializedMetadata + "/provision/" + header.Name
		seen[header.Name] = true
		installed, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		info, statErr := installed.Stat()
		data, readErr := io.ReadAll(contextReader{ctx: ctx, reader: io.LimitReader(installed, header.Size+1)})
		closeErr := installed.Close()
		if err := errors.Join(statErr, readErr, closeErr); err != nil {
			return err
		}
		expected, err := io.ReadAll(archive)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || int64(info.Mode().Perm()) != header.Mode || !bytes.Equal(data, expected) {
			return errors.New("installed provisioning files differ from approved bytes or modes")
		}
	}
	installed, err := root.OpenRoot(materializedMetadata + "/provision")
	if err != nil {
		return err
	}
	defer func() { _ = installed.Close() }()
	return fs.WalkDir(installed.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && !seen[name] {
			return errors.New("installed provisioning bundle contains undeclared entries")
		}
		return nil
	})
}
