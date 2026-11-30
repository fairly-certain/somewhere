package machined

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

var ErrPortableImport = errors.New("portable archive import refused or incomplete; retain the source and retry the same request")

const portableImportColumns = "id,actor_uid,request_id,stage,record"

// PortableImport certifies retained archive bytes only. Artifact trust, fresh
// disk and guest identities, and a restored boot require their own owners.
type PortableImport struct {
	ID        string                `json:"id" yaml:"id"`
	ActorUID  uint32                `json:"actor_uid" yaml:"actor_uid"`
	RequestID string                `json:"request_id" yaml:"request_id"`
	Stage     string                `json:"stage" yaml:"stage"`
	Archive   runtimebackup.Receipt `json:"archive" yaml:"archive"`
	CreatedAt time.Time             `json:"created_at" yaml:"created_at"`
	UpdatedAt time.Time             `json:"updated_at" yaml:"updated_at"`
}

func validatePortableImport(item PortableImport) error {
	if !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.RequestID) || item.Stage != "receiving" && item.Stage != "ready" || item.Archive.Validate() != nil || item.CreatedAt.IsZero() || item.UpdatedAt.Before(item.CreatedAt) {
		return ErrPortableImport
	}
	return nil
}
func scanPortableImport(row interface{ Scan(...any) error }) (PortableImport, error) {
	var item PortableImport
	var id, request, stage string
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &actor, &request, &stage, &raw); err != nil {
		return item, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&item) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) || validatePortableImport(item) != nil || item.ID != id || item.ActorUID != actor || item.RequestID != request || item.Stage != stage {
		return item, ErrPortableImport
	}
	return item, nil
}
func (r *Registry) PortableImports(ctx context.Context, actor uint32) ([]PortableImport, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+portableImportColumns+" FROM portable_imports WHERE actor_uid=? ORDER BY id", actor)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []PortableImport{}
	for rows.Next() {
		item, err := scanPortableImport(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
func (r *Registry) portableImport(ctx context.Context, id string, actor uint32) (PortableImport, error) {
	if !importIDPattern.MatchString(id) {
		return PortableImport{}, ErrStorageRequest
	}
	return scanPortableImport(r.db.QueryRowContext(ctx, "SELECT "+portableImportColumns+" FROM portable_imports WHERE id=? AND actor_uid=?", id, actor))
}
func (r *Registry) ReservePortableImport(ctx context.Context, request string, archive runtimebackup.Receipt, actor uint32) (PortableImport, error) {
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	if !importIDPattern.MatchString(request) || archive.Validate() != nil {
		return PortableImport{}, ErrStorageRequest
	}
	previous, err := scanPortableImport(r.db.QueryRowContext(ctx, "SELECT "+portableImportColumns+" FROM portable_imports WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil {
		if !reflect.DeepEqual(previous.Archive, archive) {
			return previous, ErrPortableImport
		}
		return previous, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return previous, err
	}
	if err := r.requireArchiveSpace(ctx, archive.ArchiveBytes, "", "", ""); err != nil {
		return previous, err
	}
	id, err := newResourceID()
	if err != nil {
		return previous, err
	}
	now := time.Now().UTC()
	item := PortableImport{ID: id, ActorUID: actor, RequestID: request, Stage: "receiving", Archive: archive, CreatedAt: now, UpdatedAt: now}
	raw, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO portable_imports(id,actor_uid,request_id,stage,record) VALUES(?,?,?,'receiving',?)", id, actor, request, raw)
	return item, err
}
func (r *Registry) openPortableImport(item PortableImport, create bool) (*os.Root, error) {
	root, err := os.OpenRoot(r.directory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	if create {
		if err := root.Mkdir("portable-imports", 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if err := syncDirectory(root.Name()); err != nil {
			return nil, err
		}
	}
	parent, err := exportDirectory(root, "portable-imports")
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
	// The before-effect registry ID owns this namespace. Reject any other files,
	// symlinks or subdirectories before accepting credit or touching the archive.
	entries, err := os.ReadDir(stage.Name())
	if err == nil {
		for _, entry := range entries {
			if !entry.Type().IsRegular() || entry.Name() != "backup.forge" && entry.Name() != "backup.forge.partial" && entry.Name() != ".backup.forge.lock" {
				err = ErrPortableImport
				break
			}
		}
	}
	if err != nil {
		_ = stage.Close()
		return nil, err
	}
	return stage, nil
}
func (r *Registry) ReceivePortableImport(ctx context.Context, id string, input io.Reader, actor uint32) (PortableImport, error) {
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	item, err := r.portableImport(ctx, id, actor)
	if err != nil {
		return item, err
	}
	if item.Stage != "ready" {
		if err := r.requireArchiveSpace(ctx, 0, "", item.ID, ""); err != nil {
			return item, err
		}
	}
	stage, err := r.openPortableImport(item, item.Stage != "ready")
	if err != nil {
		return item, err
	}
	defer func() { _ = stage.Close() }()
	filename := filepath.Join(stage.Name(), "backup.forge")
	if item.Stage == "ready" {
		checked, err := runtimebackup.Verify(ctx, filename, item.Archive.ArchiveSHA256)
		if err != nil || !reflect.DeepEqual(checked, item.Archive) {
			return item, errors.Join(ErrPortableImport, err)
		}
		return item, nil
	}
	if _, err := runtimebackup.Receive(ctx, input, item.Archive, filename); err != nil {
		return item, err
	}
	item.Stage, item.UpdatedAt = "ready", time.Now().UTC()
	raw, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	_, err = r.db.ExecContext(ctx, "UPDATE portable_imports SET stage='ready',record=? WHERE id=? AND stage='receiving'", raw, item.ID)
	return item, err
}

func (r *Registry) remainingImportBytes(item PortableImport) (uint64, error) {
	if item.Archive.ArchiveBytes < 1 {
		return 0, ErrPortableImport
	}
	if item.Stage == "ready" {
		return 0, nil
	}
	limit := uint64(item.Archive.ArchiveBytes)
	stage, err := r.openPortableImport(item, false)
	if errors.Is(err, os.ErrNotExist) {
		return limit, nil
	}
	if err != nil {
		return 0, err
	}
	defer func() { _ = stage.Close() }()
	var used uint64
	for _, name := range []string{"backup.forge", "backup.forge.partial"} {
		f, err := exportFile(stage, name, os.O_RDONLY, false)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		info, statErr := f.Stat()
		allocated, allocationErr := exportAllocated(f)
		err = errors.Join(statErr, allocationErr, f.Close())
		if err != nil {
			return 0, err
		}
		if info.Size() > item.Archive.ArchiveBytes {
			return 0, ErrPortableImport
		}
		used += min(allocated, limit-min(used, limit))
	}
	return limit - used, nil
}
