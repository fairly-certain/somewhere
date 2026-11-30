package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
	"github.com/fairly-certain/somewhere/runtime/internal/strictfile"
)

func exportFile(root *os.Root, name string, flags int, create bool) (*os.File, error) {
	var mode os.FileMode
	if create {
		flags |= os.O_CREATE
		mode = 0o600
	}
	f, err := strictfile.Open(root, name, flags, mode)
	if err != nil {
		return nil, err
	}
	if err := checkExportFile(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
func exportDirectory(root *os.Root, name string) (*os.Root, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return nil, errors.Join(ErrPortableExport, err)
	}
	child, err := root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	pinned, err := child.Stat(".")
	if err != nil || !os.SameFile(info, pinned) {
		_ = child.Close()
		return nil, ErrPortableExport
	}
	if err := checkStateOwner(child.Name()); err != nil {
		_ = child.Close()
		return nil, err
	}
	return child, nil
}
func boundExportFile(root *os.Root, name string, data []byte) error {
	f, err := exportFile(root, name, os.O_RDWR, true)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() > int64(len(data)) {
		return ErrPortableExport
	}
	prefix := make([]byte, int(info.Size()))
	if len(prefix) > 0 {
		if _, err := f.ReadAt(prefix, 0); err != nil {
			return err
		}
	}
	if !bytes.Equal(prefix, data[:len(prefix)]) {
		return ErrPortableExport
	}
	if n, err := f.WriteAt(data[len(prefix):], int64(len(prefix))); err != nil {
		return err
	} else if n != len(data)-len(prefix) {
		return io.ErrShortWrite
	}
	return f.Sync()
}
func (r *Registry) openExportStage(item PortableExport) (*os.Root, error) {
	root, err := os.OpenRoot(r.directory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	if err := root.Mkdir("exports", 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	parent, err := exportDirectory(root, "exports")
	if err != nil {
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	marker, err := item.stageMarker()
	if err != nil {
		return nil, err
	}
	if _, err := parent.Lstat(item.ID); errors.Is(err, os.ErrNotExist) {
		temporary := "init-" + item.ID
		if err := parent.Mkdir(temporary, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		seed, err := exportDirectory(parent, temporary)
		if err != nil {
			return nil, err
		}
		err = initialiseExportStage(seed, marker)
		if err == nil {
			err = syncDirectory(seed.Name())
		}
		_ = seed.Close()
		if err != nil {
			return nil, err
		}
		if err := publishExportDirectory(parent, temporary, item.ID); err != nil {
			return nil, err
		}
		if err := syncDirectory(parent.Name()); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	stage, err := exportDirectory(parent, item.ID)
	if err != nil {
		return nil, err
	}
	f, err := exportFile(stage, ".owner.json", os.O_RDONLY, false)
	if err != nil {
		_ = stage.Close()
		return nil, err
	}
	prior, readErr := io.ReadAll(io.LimitReader(f, int64(len(marker))+1))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || !bytes.Equal(prior, marker) {
		_ = stage.Close()
		return nil, errors.Join(ErrPortableExport, readErr, closeErr)
	}
	return stage, nil
}
func fileExportMember(ctx context.Context, root *os.Root, member runtimebackup.Member) error {
	f, err := exportFile(root, member.Name, os.O_RDONLY, false)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || info.Size() != member.Bytes {
		return errors.Join(ErrPortableExport, err)
	}
	hash := sha256.New()
	buffer := make([]byte, runtimebackup.ChunkBytes)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := f.Read(buffer)
		if n > 0 {
			_, _ = hash.Write(buffer[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
	}
	if hex.EncodeToString(hash.Sum(nil)) != member.SHA256 {
		return ErrPortableExport
	}
	return nil
}
func (r *Registry) stageExportArtifacts(ctx context.Context, stage *os.Root, item PortableExport) ([]runtimebackup.Member, error) {
	source, err := exportDirectory(stage, "source")
	if err != nil {
		return item.ArtifactCopies, err
	}
	defer func() { _ = source.Close() }()
	copies := append([]runtimebackup.Member(nil), item.ArtifactCopies...)
	for i, artifact := range item.Artifacts {
		bundle, err := r.exportArtifact(ctx, artifact.Description)
		if err != nil {
			return copies, err
		}
		if bundle.ArchiveSize() != artifact.ArchiveBytes {
			return copies, ErrPortableExport
		}
		name := "artifacts/" + string(artifact.Description.Kind) + ".tar"
		if i < len(copies) {
			if err := fileExportMember(ctx, source, copies[i]); err != nil {
				return copies, err
			}
			continue
		}
		f, err := exportFile(source, name, os.O_RDWR, true)
		if err != nil {
			return copies, err
		}
		// Only unacknowledged private bundle staging can be rebuilt. Original
		// artifact objects and any recorded complete copy are never rewritten.
		if err := f.Truncate(0); err != nil {
			_ = f.Close()
			return copies, err
		}
		hash := sha256.New()
		copyErr := r.exportFiles.WriteArtifact(ctx, artifact.Description, io.MultiWriter(f, hash))
		err = errors.Join(copyErr, f.Sync(), f.Close())
		if err != nil {
			return copies, err
		}
		member := runtimebackup.Member{Name: name, Bytes: artifact.ArchiveBytes, SHA256: hex.EncodeToString(hash.Sum(nil))}
		if err := fileExportMember(ctx, source, member); err != nil {
			return copies, err
		}
		copies = append(copies, member)
		item.ArtifactCopies = copies
		item.UpdatedAt = time.Now().UTC()
		if err := r.savePortableExport(ctx, item); err != nil {
			return copies, err
		}
	}
	raw, err := json.Marshal(item.Manifest)
	if err != nil {
		return copies, err
	}
	if err := boundExportFile(source, "backup.json", raw); err != nil {
		return copies, err
	}
	if err := syncDirectory(filepath.Join(source.Name(), "artifacts")); err != nil {
		return copies, err
	}
	return copies, syncDirectory(source.Name())
}
func (r *Registry) copyExportVolume(ctx context.Context, stage *os.Root, store StoragePool, item PortableExport, index int) (RootCopyEvidence, error) {
	f, err := exportFile(stage, "source/volumes/"+item.Storage.Volumes[index].ID+".raw", os.O_RDWR, true)
	if err != nil {
		return RootCopyEvidence{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return RootCopyEvidence{}, err
	}
	if info.Size() != 0 && info.Size() != item.Storage.Volumes[index].Bytes {
		return RootCopyEvidence{}, ErrPortableExport
	}
	if err := f.Truncate(item.Storage.Volumes[index].Bytes); err != nil {
		return RootCopyEvidence{}, err
	}
	copied, err := r.diskHost.CopyExportVolume(ctx, store, item, index, f)
	if err != nil {
		return copied, err
	}
	if err := syncDirectory(filepath.Join(stage.Name(), "source/volumes")); err != nil {
		return copied, err
	}
	return copied, nil
}
func (r *Registry) verifyPortableExport(ctx context.Context, item PortableExport) (PortableExport, error) {
	if item.Archive == nil {
		return item, ErrPortableExport
	}
	archive, err := runtimebackup.Verify(ctx, filepath.Join(r.directory, "exports", item.ID, "backup.forge"), item.Archive.ArchiveSHA256)
	if err != nil || !reflect.DeepEqual(archive, *item.Archive) {
		return item, errors.Join(ErrPortableExport, err)
	}
	return item, nil
}

func cleanupExportFiles(ctx context.Context, stage *os.Root, item PortableExport) error {
	if item.Archive == nil {
		return ErrPortableExport
	}
	for _, member := range item.Archive.Members {
		name := "source/" + member.Name
		if _, err := stage.Lstat(name); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		checked := member
		checked.Name = name
		if err := fileExportMember(ctx, stage, checked); err != nil {
			return err
		}
		if err := stage.Remove(name); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(item.Manifest)
	if err != nil {
		return err
	}
	if _, err := stage.Lstat("source/backup.json"); err == nil {
		f, err := exportFile(stage, "source/backup.json", os.O_RDONLY, false)
		if err != nil {
			return err
		}
		prior, readErr := io.ReadAll(io.LimitReader(f, int64(len(raw))+1))
		closeErr := f.Close()
		if readErr != nil || closeErr != nil || !bytes.Equal(prior, raw) {
			return errors.Join(ErrPortableExport, readErr, closeErr)
		}
		if err := stage.Remove("source/backup.json"); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, name := range []string{"source/artifacts", "source/volumes", "source"} {
		if err := stage.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return syncDirectory(stage.Name())
}

// Physical allocation already reduced statfs availability. Credit only checked
// files belonging to this retained export, so a retry does not reserve the same
// partial data twice. Published exports and cleanup need no further allocation.
func (r *Registry) remainingExportBytes(item PortableExport) (uint64, error) {
	budget := item.RequiredHostBytes
	if budget < 1 {
		return 0, ErrPortableExport
	}
	limit := uint64(budget)
	if item.Stage == "ready" || item.Stage == "cleanup" {
		return 0, nil
	}
	directory := filepath.Join(r.directory, "exports", item.ID)
	if _, err := os.Lstat(directory); errors.Is(err, os.ErrNotExist) {
		return limit, nil
	} else if err != nil {
		return 0, err
	}
	root, err := os.OpenRoot(filepath.Join(r.directory, "exports"))
	if err != nil {
		return 0, err
	}
	defer func() { _ = root.Close() }()
	stage, err := exportDirectory(root, item.ID)
	if err != nil {
		return 0, err
	}
	defer func() { _ = stage.Close() }()
	marker, err := item.stageMarker()
	if err != nil {
		return 0, err
	}
	f, err := exportFile(stage, ".owner.json", os.O_RDONLY, false)
	if err != nil {
		return 0, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, int64(len(marker))+1))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || !bytes.Equal(raw, marker) {
		return 0, errors.Join(ErrPortableExport, readErr, closeErr)
	}
	allowed := map[string]bool{".owner.json": true, "backup.forge": true, "backup.forge.partial": true, ".backup.forge.lock": true, "source/backup.json": true}
	for _, v := range item.Storage.Volumes {
		allowed["source/volumes/"+v.ID+".raw"] = true
	}
	for _, artifact := range item.Artifacts {
		allowed["source/artifacts/"+string(artifact.Description.Kind)+".tar"] = true
	}
	var used uint64
	err = fs.WalkDir(stage.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if name != "." && name != "source" && name != "source/artifacts" && name != "source/volumes" {
				return ErrPortableExport
			}
			return nil
		}
		if !allowed[name] || !entry.Type().IsRegular() {
			return ErrPortableExport
		}
		f, err := exportFile(stage, name, os.O_RDONLY, false)
		if err != nil {
			return err
		}
		allocated, err := exportAllocated(f)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
		if allocated > limit-min(used, limit) {
			return ErrPortableExport
		}
		used += allocated
		return nil
	})
	if err != nil {
		return 0, err
	}
	return limit - used, nil
}

func initialiseExportStage(seed *os.Root, marker []byte) error {
	// Its name is retained in the export intent. Interrupted initial metadata
	// therefore resumes the same directory, without leaving anonymous orphans.
	if err := fs.WalkDir(seed.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name == "." || name == "source" || name == "source/artifacts" || name == "source/volumes" {
				return nil
			}
		} else if name == ".owner.json" && entry.Type().IsRegular() {
			return nil
		}
		return ErrPortableExport
	}); err != nil {
		return err
	}
	if err := boundExportFile(seed, ".owner.json", marker); err != nil {
		return err
	}
	for _, name := range []string{"source", "source/artifacts", "source/volumes"} {
		if err := seed.Mkdir(name, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		directory, err := exportDirectory(seed, name)
		if err != nil {
			return err
		}
		if err := errors.Join(syncDirectory(directory.Name()), directory.Close()); err != nil {
			return err
		}
	}
	return nil
}
