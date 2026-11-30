package baseinputs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/gitmirror"
	"github.com/fairly-certain/somewhere/runtime/internal/repository"
)

// RemoteRevision records a live default-branch observation independently of
// installed code. A failed lookup never substitutes a cached tracking ref.
type RemoteRevision struct {
	Revision
	URL        string    `json:"url" yaml:"url"`
	ObservedAt time.Time `json:"observed_at" yaml:"observed_at"`
	Error      string    `json:"error,omitempty" yaml:"error,omitempty"`
}

func ProvisionDigest() (string, error) {
	data, err := provisionArchive()
	if err != nil {
		return "", err
	}
	return sum(data), nil
}

// ObserveDefaults prefers master, then main, for each manifest repository.
// Individual failures remain in the result so a freshness scan can be partial.
func ObserveDefaults(ctx context.Context, base string) ([]RemoteRevision, error) {
	if err := ValidateGitLabSource(base); err != nil {
		return nil, err
	}
	manifest, err := repositoryManifestBytes()
	if err != nil {
		return nil, err
	}
	catalog, err := repository.ParseManifest(manifest)
	if err != nil {
		return nil, err
	}
	directory, err := os.MkdirTemp("", "forge-refresh-discovery-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	if err := initBare(ctx, directory, ""); err != nil {
		return nil, err
	}
	entries := catalog.Entries()
	revisions := make([]RemoteRevision, len(entries))
	_ = bounded(ctx, len(entries), func(i int) error {
		entry := entries[i]
		item := RemoteRevision{Revision: Revision{Path: entry.Path}, URL: strings.TrimRight(base, "/") + "/" + entry.GitLabPath + ".git"}
		defer func() { revisions[i] = item }()
		if ctx.Err() != nil {
			item.Error, item.ObservedAt = "remote check deadline or cancellation", time.Now().UTC()
			return nil
		}
		lookup, cancel := context.WithTimeout(ctx, 20*time.Second)
		advertisement, lookupErr := git(lookup, directory, "ls-remote", "--", item.URL, "refs/heads/master", "refs/heads/main")
		cancel()
		item.ObservedAt = time.Now().UTC()
		if lookupErr == nil {
			for _, branch := range []string{"master", "main"} {
				for _, line := range strings.Split(advertisement, "\n") {
					fields := strings.Fields(line)
					if len(fields) == 2 && fields[1] == "refs/heads/"+branch && commitPattern.MatchString(fields[0]) {
						item.Branch, item.Commit = branch, fields[0]
					}
				}
				if item.Commit != "" {
					break
				}
			}
		}
		if lookupErr != nil || item.Commit == "" {
			item.Error = "remote default branch unavailable"
		}
		return nil
	})
	for i, item := range revisions {
		if item.Path == "" {
			// Never started: the deadline or cancellation came first.
			revisions[i] = RemoteRevision{Revision: Revision{Path: entries[i].Path}, URL: strings.TrimRight(base, "/") + "/" + entries[i].GitLabPath + ".git",
				ObservedAt: time.Now().UTC(), Error: "remote check deadline or cancellation"}
		}
	}
	return revisions, ctx.Err()
}

// ExportRefreshRevision bundles the explicitly frozen manifest entry from its
// host mirror, refreshing that mirror first when it lacks the commit. With the
// commit the builder already has installed, the bundle is the thin range from
// it; otherwise it carries the whole history. Either is verified before use.
func ExportRefreshRevision(ctx context.Context, mirrors gitmirror.Store, directory string, revision Revision, installed string) (string, error) {
	if err := ValidateGitLabSource(mirrors.Base); err != nil {
		return "", err
	}
	manifest, err := repositoryManifestBytes()
	if err != nil {
		return "", err
	}
	catalog, err := repository.ParseManifest(manifest)
	if err != nil {
		return "", err
	}
	for i, entry := range catalog.Entries() {
		if entry.Path != revision.Path {
			continue
		}
		mirror := mirrors.Path(entry)
		if !mirrorHolds(ctx, mirror, revision.Commit) {
			refreshed, err := mirrors.Refresh(ctx, []repository.Entry{entry})
			if err != nil {
				return "", err
			}
			if outcome := refreshed.Repositories[0]; outcome.State != gitmirror.Current {
				return "", fmt.Errorf("mirror of %s is %s: %s", entry.Path, outcome.State, outcome.Error)
			}
		}
		hold, err := mirrors.Hold(ctx)
		if err != nil {
			return "", err
		}
		defer func() { _ = hold.Close() }()
		name := filepath.Join(directory, fmt.Sprintf("repository-%03d.bundle", i))
		if _, err := os.Lstat(name); err == nil {
			required, err := bundlePrerequisites(name)
			if err != nil {
				return "", err
			}
			if len(required) == 0 {
				return name, verifyBundle(ctx, name, revision)
			}
			if len(required) != 1 || required[0] != installed {
				return "", errors.New("retained refresh bundle starts from another installed commit")
			}
			return name, verifyRange(ctx, mirror, name, revision, installed)
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		prerequisite := ""
		if installed != "" && installed != revision.Commit && mirrorHolds(ctx, mirror, installed) {
			if _, err := git(ctx, mirror, "merge-base", "--is-ancestor", installed, revision.Commit); err == nil {
				prerequisite = installed
			}
		}
		pending := name + ".pending"
		if err := createBundle(ctx, "", &mirrors, mirrors.Base, entry, revision, prerequisite, pending); err != nil {
			return "", err
		}
		if prerequisite == "" {
			err = verifyBundle(ctx, pending, revision)
		} else {
			err = verifyRange(ctx, mirror, pending, revision, prerequisite)
		}
		if err != nil {
			return "", err
		}
		if err := publishRefreshBundle(directory, filepath.Base(pending), filepath.Base(name)); err != nil {
			return "", err
		}
		return name, nil
	}
	return "", errors.New("refresh revision is absent from the repository manifest")
}

// publishRefreshBundle syncs the verified bundle, renames it into place inside
// directory and syncs the directory so an interruption cannot leave a partial file.
func publishRefreshBundle(directory, pending, name string) error {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(pending)
	if err != nil {
		return err
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := root.Rename(pending, name); err != nil {
		return err
	}
	return syncRoot(root)
}

func mirrorHolds(ctx context.Context, mirror, commit string) bool {
	if !commitPattern.MatchString(commit) {
		return false
	}
	_, err := git(ctx, mirror, "cat-file", "-e", commit+"^{commit}")
	return err == nil
}
