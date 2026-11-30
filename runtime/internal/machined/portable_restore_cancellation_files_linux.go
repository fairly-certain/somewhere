package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
)

func (r *Registry) openRestoreCancellationRoot() (*os.Root, uint64, error) {
	root, err := os.OpenRoot(r.directory)
	if err != nil {
		return nil, 0, err
	}
	mount, err := cleanupRootMount(root)
	if err != nil {
		_ = root.Close()
		return nil, 0, err
	}
	return root, mount, nil
}

func inspectRestoreCancellationTree(ctx context.Context, root *os.Root, mount uint64, p PortableRestore, cache cleanupContentCache) ([]CleanupFileIdentity, error) {
	uid, gid, err := snapshotFileOwner()
	if err != nil {
		return nil, err
	}
	var files []CleanupFileIdentity
	var visit func(string) error
	visit = func(name string) error {
		kind, maximum := restoreCleanupRule(p, name)
		if kind == "" || len(files) >= 4096 {
			return ErrRestoreCancellation
		}
		entry, err := inspectCleanupFileCached(ctx, root, name, mount, maximum, cache)
		if err != nil {
			return err
		}
		mode := uint32(0o600)
		if kind == "directory" {
			mode = 0o700
		}
		if entry.Kind != kind || entry.Mode != mode || entry.UID != uid || entry.GID != gid {
			return ErrRestoreCancellation
		}
		files = append(files, entry)
		if kind == "directory" {
			names, err := cleanupDirectoryNames(root, name)
			if err != nil {
				return err
			}
			for _, child := range names {
				if err := visit(name + "/" + child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	err = visit(restoreCleanupRoot(p))
	if errors.Is(err, os.ErrNotExist) && len(files) == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	slices.SortFunc(files, func(a, b CleanupFileIdentity) int { return strings.Compare(a.Path, b.Path) })
	return files, nil
}

func restoreCleanupMetadata(p PortableRestore, path string) ([]byte, error) {
	name := strings.TrimPrefix(path, restoreCleanupRoot(p)+"/")
	switch {
	case name == ".owner.json":
		return portableRestoreStageMarker(p)
	case strings.HasSuffix(name, "/backup.json"):
		return json.Marshal(p.Archive.Manifest)
	case strings.HasSuffix(name, "/.archive.sha256"):
		return []byte(p.Archive.ArchiveSHA256), nil
	default:
		return nil, nil
	}
}

func (r *Registry) reviewRestoreCancellationFiles(ctx context.Context, c PortableRestoreCancellation) ([]CleanupFileIdentity, error) {
	p, err := c.restore()
	if err != nil {
		return nil, err
	}
	root, mount, err := r.openRestoreCancellationRoot()
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	files, err := inspectRestoreCancellationTree(ctx, root, mount, p, nil)
	if err != nil {
		return nil, err
	}
	ownerComplete := false
	hasChildren := false
	for _, entry := range files {
		if entry.Path != restoreCleanupRoot(p) && entry.Path != restoreCleanupRoot(p)+"/.owner.json" {
			hasChildren = true
		}
		expected, err := restoreCleanupMetadata(p, entry.Path)
		if err != nil {
			return nil, err
		}
		if expected == nil {
			continue
		}
		file, err := exportFile(root, entry.Path, os.O_RDONLY, false)
		if err != nil {
			return nil, err
		}
		data, readErr := io.ReadAll(io.LimitReader(file, int64(len(expected))+1))
		err = errors.Join(readErr, file.Close())
		if err != nil || !bytes.HasPrefix(expected, data) {
			return nil, errors.Join(ErrRestoreCancellation, err)
		}
		if entry.Path == restoreCleanupRoot(p)+"/.owner.json" {
			ownerComplete = bytes.Equal(expected, data)
		}
	}
	if hasChildren && !ownerComplete {
		return nil, ErrRestoreCancellation
	}
	return files, nil
}

func (r *Registry) removeRestoreCancellationFile(ctx context.Context, c PortableRestoreCancellation, entry CleanupFileIdentity, cache cleanupContentCache) error {
	p, err := c.restore()
	if err != nil {
		return err
	}
	root, mount, err := r.openRestoreCancellationRoot()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	current, err := inspectRestoreCancellationTree(ctx, root, mount, p, cache)
	if err != nil {
		return err
	}
	for _, file := range current {
		i := slices.IndexFunc(c.Files, func(v CleanupFileIdentity) bool { return v.Path == file.Path })
		if i < 0 || slices.Contains(c.Completed, file.Path) || !sameCleanupFile(file, c.Files[i]) {
			return ErrRestoreCancellation
		}
	}
	return removeCleanupFileCached(ctx, root, mount, entry, entry.Bytes, cache)
}

func (r *Registry) restoreCancellationFilesAbsent(ctx context.Context, c PortableRestoreCancellation) error {
	p, err := c.restore()
	if err != nil {
		return err
	}
	root, mount, err := r.openRestoreCancellationRoot()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if _, err := root.Lstat(restoreCleanupRoot(p)); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(ErrRestoreCancellation, err)
	}
	return syncCleanupParent(ctx, root, mount, restoreCleanupRoot(p))
}
