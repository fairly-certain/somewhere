package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

func (r *Registry) openPortableRestoreStage(item PortableRestore, create bool) (*os.Root, error) {
	root, err := os.OpenRoot(r.directory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	if create {
		if err := root.Mkdir("portable-restores", 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if err := syncDirectory(root.Name()); err != nil {
			return nil, err
		}
	}
	parent, err := exportDirectory(root, "portable-restores")
	if err != nil {
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	if create {
		if err := parent.Mkdir(item.ID, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if err := syncDirectory(parent.Name()); err != nil {
			return nil, err
		}
	}
	stage, err := exportDirectory(parent, item.ID)
	if err != nil {
		return nil, err
	}
	marker, err := portableRestoreStageMarker(item)
	if err == nil {
		if create {
			err = boundExportFile(stage, ".owner.json", marker)
		} else {
			f, openErr := exportFile(stage, ".owner.json", os.O_RDONLY, false)
			err = openErr
			if err == nil {
				var raw []byte
				raw, err = io.ReadAll(io.LimitReader(f, int64(len(marker))+1))
				err = errors.Join(err, f.Close())
				// A matching partial marker can be resumed by this recorded owner.
				// Reading the reservation never completes or replaces that marker.
				if !bytes.HasPrefix(marker, raw) {
					err = errors.Join(ErrPortableRestore, err)
				}
			}
		}
	}
	if err != nil {
		_ = stage.Close()
		return nil, err
	}
	return stage, nil
}
func (r *Registry) extractPortableRestore(ctx context.Context, item PortableRestore, stage *os.Root) error {
	source, err := r.portableImport(ctx, item.ImportID, item.ActorUID)
	if err != nil {
		return err
	}
	incoming, err := r.openPortableImport(source, false)
	if err != nil {
		return err
	}
	defer func() { _ = incoming.Close() }()
	archive := filepath.Join(incoming.Name(), "backup.forge")
	checked, err := runtimebackup.Verify(ctx, archive, item.Archive.ArchiveSHA256)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(checked, item.Archive) {
		return ErrPortableRestore
	}
	destination := filepath.Join(stage.Name(), "source")
	if _, err := stage.Lstat("source"); err == nil {
		if err := runtimebackup.VerifyExtracted(ctx, destination, item.Archive); err != nil {
			return err
		}
		return syncDirectory(stage.Name())
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_, err = runtimebackup.Extract(ctx, archive, item.Archive.ArchiveSHA256, destination)
	return err
}
func (r *Registry) admitPortableArtifacts(ctx context.Context, item PortableRestore, stage *os.Root) error {
	if err := runtimebackup.VerifyExtracted(ctx, filepath.Join(stage.Name(), "source"), item.Archive); err != nil {
		return err
	}
	source, err := exportDirectory(stage, "source")
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	for _, a := range item.Archive.Manifest.Artifacts {
		f, err := exportFile(source, "artifacts/"+a.Kind+".tar", os.O_RDONLY, false)
		if err != nil {
			return err
		}
		_, importErr := r.receiveArtifactArchive(ctx, runtimeimage.Kind(a.Kind), a.ManifestSHA256, f, a.Bytes, item.ActorUID)
		if err := errors.Join(importErr, f.Close()); err != nil {
			return err
		}
	}
	return nil
}

// Charge only remaining new allocation. Existing private file and destination
// allocation already reduced host availability. Source archives are accounted by
// their import owner and must not be credited again here.
func (r *Registry) remainingPortableRestoreBytes(ctx context.Context, item PortableRestore) (uint64, error) {
	cancellation, err := r.restoreCancellation(ctx, item.ID)
	if err != nil {
		return 0, err
	}
	if cancellation != nil {
		return 0, nil
	}
	switch item.Stage {
	case "identity-preparing", "identity-reboot", "activating", "stopping", "ready":
		return 0, nil
	}
	if item.RequiredHostBytes < 1 {
		return 0, ErrPortableRestore
	}
	budget := item.RequiredHostBytes
	if item.Machine != nil {
		for _, a := range item.Archive.Manifest.Artifacts {
			budget -= a.Bytes
		}
	}
	if item.Root != nil {
		for _, a := range item.Archive.Manifest.Artifacts {
			budget -= a.Bytes
		}
	}
	if budget < 1 {
		return 0, ErrPortableRestore
	}
	limit := uint64(budget)
	stage, err := r.openPortableRestoreStage(item, false)
	if errors.Is(err, os.ErrNotExist) {
		return limit, nil
	}
	if err != nil {
		return 0, err
	}
	defer func() { _ = stage.Close() }()
	var used uint64
	allowed := map[string]int64{"backup.json": 1 << 20, ".archive.sha256": 64}
	for _, m := range item.Archive.Members {
		allowed[m.Name] = m.Bytes
	}
	err = fs.WalkDir(stage.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if !strings.Contains(name, "/") && strings.HasPrefix(name, ".source.partial.init-") {
				return fs.SkipDir
			}
			if name == "." || name == "source" || name == "source.partial" || name == "source/artifacts" || name == "source/volumes" || name == "source.partial/artifacts" || name == "source.partial/volumes" {
				return nil
			}
			return ErrPortableRestore
		}
		maximum := int64(1 << 20)
		if name != ".owner.json" && name != ".source.lock" {
			parts := strings.SplitN(name, "/", 2)
			if len(parts) != 2 || parts[0] != "source" && parts[0] != "source.partial" {
				return ErrPortableRestore
			}
			var ok bool
			maximum, ok = allowed[parts[1]]
			if !ok {
				return ErrPortableRestore
			}
		}
		f, err := exportFile(stage, name, os.O_RDONLY, false)
		if err != nil {
			return err
		}
		info, statErr := f.Stat()
		allocated, allocationErr := exportAllocated(f)
		err = errors.Join(statErr, allocationErr, f.Close())
		if err != nil {
			return err
		}
		if info.Size() > maximum {
			return ErrPortableRestore
		}
		used += min(allocated, limit-min(used, limit))
		return nil
	})
	if err != nil {
		return 0, err
	}
	if item.Root != nil {
		store, err := r.storageRecord(ctx)
		if err != nil || store == nil {
			return 0, errors.Join(ErrPortableRestore, err)
		}
		origin, err := r.inspectRootLineage(ctx, *item.Machine, *store, *item.Root)
		if err != nil {
			return 0, err
		}
		allocated, err := r.diskHost.PortableRootAllocated(ctx, *store, origin, *item.Root)
		if err != nil {
			return 0, err
		}
		used += min(allocated, limit-min(used, limit))
	}
	for _, v := range item.Volumes {
		if v.Data != nil {
			store, err := r.storageRecord(ctx)
			if err != nil || store == nil {
				return 0, portableRestoreError(err)
			}
			allocated, err := r.diskHost.PortableDataAllocated(ctx, *store, *v.Data)
			if err != nil {
				return 0, err
			}
			used += min(allocated, limit-min(used, limit))
		}
	}

	return limit - used, nil
}

func portableRestoreStageMarker(item PortableRestore) ([]byte, error) {
	return json.Marshal(struct {
		ID      string `json:"ID"`
		Archive string `json:"Archive"`
		Actor   uint32 `json:"Actor"`
	}{item.ID, item.Archive.ArchiveSHA256, item.ActorUID})
}
