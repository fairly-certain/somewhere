package baseinputs

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

const materializedMetadata = ".forge-base-inputs"

// Materialized records installed code inputs, not a prepared application base.
type Materialized struct {
	ManifestSHA256     string     `json:"manifest_sha256" yaml:"manifest_sha256"`
	Target             string     `json:"target" yaml:"target"`
	ProvisionDirectory string     `json:"provision_directory" yaml:"provision_directory"`
	Repositories       []Revision `json:"repositories" yaml:"repositories"`
}

// Materialize installs only the approved committed inputs into a new Linux
// guest directory. An existing destination is never adopted or replaced.
func Materialize(ctx context.Context, directory, approved, target string) (Materialized, error) {
	if err := ordinaryUser(); err != nil {
		return Materialized{}, err
	}
	if runtime.GOOS != "linux" {
		return Materialized{}, errors.New("application input materialisation requires Linux")
	}
	parent, err := materializationParent(target)
	if err != nil {
		return Materialized{}, err
	}
	defer func() { _ = parent.Close() }()
	var result Materialized
	_, err = approvedInputs(ctx, directory, approved, func(checked Checked, snapshot *os.Root, snapshotPath string) error {
		name := ".forge-base-build-" + rand.Text()
		if err := parent.Mkdir(name, 0o700); err != nil {
			return err
		}
		defer func() { _ = parent.RemoveAll(name) }()
		stage, err := parent.OpenRoot(name)
		if err != nil {
			return err
		}
		defer func() { _ = stage.Close() }()
		stagePath := filepath.Join(filepath.Dir(target), name)
		if err := unpackProvision(ctx, snapshot, stage); err != nil {
			return err
		}
		entries, err := validatePlan(checked.Plan)
		if err != nil {
			return err
		}
		for i, revision := range checked.Plan.Repositories {
			origin, mirror := checked.Plan.remotes(entries[i])
			bundle := ""
			if mirror == "" {
				bundle = filepath.Join(snapshotPath, bundleName(i))
			}
			if err := installRepository(ctx, filepath.Join(stagePath, revision.Path), bundle, origin, mirror, revision); err != nil {
				return fmt.Errorf("materialise %s: %w", revision.Path, err)
			}
		}
		result = Materialized{ManifestSHA256: checked.ManifestSHA256, Target: target, ProvisionDirectory: filepath.Join(target, materializedMetadata, "provision"), Repositories: checked.Plan.Repositories}
		data, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			return err
		}
		if err := publishFile(stage, materializedMetadata+"/materialized.json", bytes.NewReader(append(data, '\n'))); err != nil {
			return err
		}
		if err := syncMaterialized(ctx, stage); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := publishMaterialized(parent, name, filepath.Base(target)); err != nil {
			return err
		}
		if err := syncRoot(parent); err != nil {
			return fmt.Errorf("materialised destination exists but parent sync failed; inspect before retry: %w", err)
		}
		return nil
	})
	if err != nil {
		return Materialized{}, err
	}
	return result, nil
}

func materializationParent(target string) (*os.Root, error) {
	if !filepath.IsAbs(target) || filepath.Clean(target) != target || target == string(filepath.Separator) {
		return nil, errors.New("materialisation target must be a clean absolute path")
	}
	directory := filepath.Dir(target)
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || int64(stat.Uid) != int64(os.Getuid()) || info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("target parent must be an owned directory without group or other write access")
	}
	parent, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	if _, err := parent.Lstat(filepath.Base(target)); !errors.Is(err, os.ErrNotExist) {
		_ = parent.Close()
		return nil, errors.New("materialisation requires an absent destination; existing data is preserved")
	}
	return parent, nil
}

// The archive was fully checked in this same private snapshot before extraction.
func unpackProvision(ctx context.Context, snapshot, stage *os.Root) error {
	file, err := openFile(snapshot, provisionName, 0o400)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	reader := tar.NewReader(file)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if !fs.ValidPath(header.Name) {
			return errors.New("invalid provisioning destination")
		}
		name := materializedMetadata + "/provision/" + header.Name
		if err := stage.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if header.Mode == 0o755 {
			mode = 0o755
		} else if header.Mode != 0o644 {
			return errors.New("invalid provisioning permissions")
		}
		target, err := stage.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		if err := target.Chmod(mode); err != nil {
			_ = target.Close()
			return err
		}
		_, copyErr := io.Copy(target, contextReader{ctx: ctx, reader: reader})
		if err := errors.Join(copyErr, target.Close()); err != nil {
			return err
		}
	}
}

// installRepository installs the pinned commit from its bundle or, when mirror
// is set, as a blobless partial clone of the mirror: the fetch asks for the
// pinned commit itself, never a branch tip the mirror may have moved, and the
// checkout fetches the blobs of that one tree.
func installRepository(ctx context.Context, directory, bundle, origin, mirror string, revision Revision) error {
	format := "sha1"
	if len(revision.Commit) == 64 {
		format = "sha256"
	}
	if _, err := git(ctx, "", "init", "--template=", "--object-format="+format, directory); err != nil {
		return err
	}
	settings := repositoryConfiguration(origin, mirror, revision)
	for _, key := range slices.Sorted(maps.Keys(settings)) {
		if _, err := git(ctx, directory, "config", "--local", key, settings[key]); err != nil {
			return err
		}
	}
	tracking := "refs/remotes/origin/" + revision.Branch
	fetch := []string{"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--", bundle, "refs/heads/" + revision.Branch + ":" + tracking}
	if mirror != "" {
		fetch = []string{"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--filter=blob:none", "--", "mirror", revision.Commit + ":" + tracking}
	}
	commands := [][]string{
		fetch,
		{"symbolic-ref", "refs/remotes/origin/HEAD", tracking},
		{"checkout", "-b", revision.Branch, "--track", "origin/" + revision.Branch},
	}
	for i, args := range commands {
		if _, err := gitFetching(ctx, directory, args...); err != nil {
			if mirror != "" && i != 1 {
				return fmt.Errorf("fetching %s from the host mirror %s failed; check the host's forge host mirror status and its mirror service, or capture the inputs with --input-delivery bundles: %w", revision.Commit, mirror, err)
			}
			return err
		}
	}
	if actual, err := git(ctx, directory, "rev-parse", "--verify", tracking+"^{commit}"); err != nil || actual != revision.Commit {
		return errors.Join(fmt.Errorf("the fetch did not install the pinned commit %s", revision.Commit), err)
	}
	return nil
}

func syncMaterialized(ctx context.Context, root *os.Root) error {
	var directories []string
	err := fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			directories = append(directories, name)
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil // Git symlinks are data; sync their containing directory.
		}
		file, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		return errors.Join(file.Sync(), file.Close())
	})
	if err != nil {
		return err
	}
	for i := len(directories) - 1; i >= 0; i-- {
		directory, err := root.Open(directories[i])
		if err != nil {
			return err
		}
		if err := errors.Join(directory.Sync(), directory.Close()); err != nil {
			return err
		}
	}
	return nil
}
