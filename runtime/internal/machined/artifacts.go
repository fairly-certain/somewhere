package machined

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

type Artifact struct {
	Description runtimeimage.Description `json:"description" yaml:"description"`
	ImportedAt  time.Time                `json:"imported_at" yaml:"imported_at"`
	ActorUID    uint32                   `json:"actor_uid" yaml:"actor_uid"`
	Validation  string                   `json:"validation" yaml:"validation"`
	BootTested  bool                     `json:"boot_tested" yaml:"boot_tested"`
}

type ArtifactImport struct {
	ID          string                   `json:"id" yaml:"id"`
	Description runtimeimage.Description `json:"description" yaml:"description"`
	Stage       string                   `json:"stage" yaml:"stage"`
	ActorUID    uint32                   `json:"actor_uid" yaml:"actor_uid"`
	CreatedAt   time.Time                `json:"created_at" yaml:"created_at"`
	UpdatedAt   time.Time                `json:"updated_at" yaml:"updated_at"`
	ErrorCode   string                   `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

type ArtifactReceipt struct {
	ImportID       string   `json:"import_id" yaml:"import_id"`
	Artifact       Artifact `json:"artifact" yaml:"artifact"`
	AlreadyPresent bool     `json:"already_present" yaml:"already_present"`
}

var importIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)
var artifactDigestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (r *Registry) openArtifactRoot() (*os.Root, error) {
	directory := filepath.Join(r.directory, "artifacts")
	for _, path := range []string{directory, filepath.Join(directory, "incoming"), filepath.Join(directory, "objects"),
		filepath.Join(directory, "objects", "image"), filepath.Join(directory, "objects", "kernel"), filepath.Join(directory, "objects", "vmm")} {
		created := false
		if err := os.Mkdir(path, 0o700); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return nil, err
			}
		} else {
			created = true
		}
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode().Perm() != 0o700 {
			return nil, fmt.Errorf("artifact storage directory must be private and not a symlink")
		}
		if err := checkStateOwner(path); err != nil {
			return nil, err
		}
		if created {
			if err := syncDirectory(filepath.Dir(path)); err != nil {
				return nil, err
			}
		}
	}
	return os.OpenRoot(directory)
}

func artifactObject(description runtimeimage.Description) (string, error) {
	if _, err := description.Kind.ManifestName(); err != nil {
		return "", err
	}
	if !artifactDigestPattern.MatchString(description.ManifestSHA256) {
		return "", fmt.Errorf("invalid artifact identity in registry")
	}
	return "objects/" + string(description.Kind) + "/" + description.ManifestSHA256, nil
}

func freezeArtifact(root *os.Root, directory string, description runtimeimage.Description, mode os.FileMode) error {
	name, err := description.Kind.ManifestName()
	if err != nil {
		return err
	}
	names := []string{name}
	for _, file := range description.Files {
		names = append(names, file.Path)
	}
	for _, name := range names {
		mode, err := description.StoredMode(name)
		if err != nil {
			return err
		}
		file, err := root.Open(directory + "/" + name)
		if err != nil {
			return err
		}
		err = errors.Join(file.Chmod(mode), file.Sync(), file.Close())
		if err != nil {
			return err
		}
	}
	if err := root.Chmod(directory, mode); err != nil {
		return err
	}
	if err := syncArtifactDirectory(root, directory); err != nil {
		return err
	}
	return syncArtifactDirectory(root, filepath.Dir(directory))
}

func syncArtifactDirectory(root *os.Root, directory string) error {
	file, err := root.Open(directory)
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}

func (r *Registry) publishArtifact(ctx context.Context, root *os.Root, id string, description runtimeimage.Description) (ArtifactReceipt, error) {
	if !importIDPattern.MatchString(id) {
		return ArtifactReceipt{}, fmt.Errorf("invalid import identity in registry")
	}
	object, err := artifactObject(description)
	if err != nil {
		return ArtifactReceipt{}, err
	}
	stage := "incoming/" + id
	alreadyPresent := false
	if info, err := root.Lstat(object); err == nil {
		if !info.IsDir() || (info.Mode().Perm() != 0o500 && info.Mode().Perm() != 0o700) {
			return ArtifactReceipt{}, fmt.Errorf("artifact object has unsafe type or permissions")
		}
		bundle, err := runtimeimage.ReadBundle(filepath.Join(root.Name(), object), description.Kind)
		if err != nil {
			return ArtifactReceipt{}, err
		}
		if bundle.Description().ManifestSHA256 != description.ManifestSHA256 {
			return ArtifactReceipt{}, fmt.Errorf("stored artifact identity differs from its registry key")
		}
		if err := bundle.Verify(ctx, filepath.Join(root.Name(), object)); err != nil {
			return ArtifactReceipt{}, err
		}
		if err := removeIncoming(root, id); err != nil {
			return ArtifactReceipt{}, err
		}
		alreadyPresent = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return ArtifactReceipt{}, err
	} else {
		if err := root.Rename(stage, object); err != nil {
			return ArtifactReceipt{}, err
		}
	}
	// Updating a moved directory's parent can require write permission on the
	// directory itself. Seal it after rename, before publishing its receipt.
	if err := freezeArtifact(root, object, description, 0o500); err != nil {
		return ArtifactReceipt{}, err
	}
	if err := syncArtifactDirectory(root, "incoming"); err != nil {
		return ArtifactReceipt{}, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return ArtifactReceipt{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var payload []byte
	var actor uint32
	if err := tx.QueryRowContext(ctx, `SELECT description,actor_uid FROM artifact_imports WHERE id=? AND stage='verified'`, id).Scan(&payload, &actor); err != nil {
		return ArtifactReceipt{}, err
	}
	committedAt := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `INSERT INTO artifacts(kind,digest,description,imported_at,actor_uid) VALUES(?,?,?,?,?) ON CONFLICT(kind,digest) DO NOTHING`, description.Kind, description.ManifestSHA256, payload, committedAt, actor); err != nil {
		return ArtifactReceipt{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE artifact_imports SET stage='complete',updated_at=? WHERE id=?`, committedAt, id); err != nil {
		return ArtifactReceipt{}, err
	}
	if err := tx.Commit(); err != nil {
		return ArtifactReceipt{}, err
	}
	items, err := r.Artifacts(ctx)
	if err != nil {
		return ArtifactReceipt{}, err
	}
	for _, item := range items {
		if item.Description.Kind == description.Kind && item.Description.ManifestSHA256 == description.ManifestSHA256 {
			return ArtifactReceipt{ImportID: id, Artifact: item, AlreadyPresent: alreadyPresent}, nil
		}
	}
	return ArtifactReceipt{}, fmt.Errorf("committed artifact receipt is unavailable")
}

func removeIncoming(root *os.Root, id string) error {
	if !importIDPattern.MatchString(id) {
		return fmt.Errorf("invalid import identity in registry")
	}
	path := "incoming/" + id
	info, err := root.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("artifact staging entry is not a directory")
	}
	if err := root.Chmod(path, 0o700); err != nil {
		return err
	}
	if err := root.RemoveAll(path); err != nil {
		return err
	}
	return syncArtifactDirectory(root, "incoming")
}

func (r *Registry) failArtifactImport(ctx context.Context, id, code string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE artifact_imports SET stage='failed',error_code=?,updated_at=? WHERE id=? AND stage!='complete'`, code, time.Now().UTC().Format(time.RFC3339Nano), id)
	return err
}

func (r *Registry) recoverArtifactImports(ctx context.Context) error {
	root, err := r.openArtifactRoot()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	imports, err := r.ArtifactImports(ctx)
	if err != nil {
		return err
	}
	for _, operation := range imports {
		switch operation.Stage {
		case "complete":
			continue
		case "failed":
			if err := removeIncoming(root, operation.ID); err != nil {
				return err
			}
		case "receiving":
			if err := removeIncoming(root, operation.ID); err != nil {
				return err
			}
			if err := r.failArtifactImport(ctx, operation.ID, "interrupted-upload"); err != nil {
				return err
			}
		case "verified":
			if err := r.recoverVerifiedArtifact(ctx, root, operation); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err := r.failArtifactImport(ctx, operation.ID, "recovery-verification-failed"); err != nil {
					return err
				}
				if err := removeIncoming(root, operation.ID); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("unsupported artifact import stage %q", operation.Stage)
		}
	}
	return nil
}

func (r *Registry) recoverVerifiedArtifact(ctx context.Context, root *os.Root, operation ArtifactImport) error {
	if !importIDPattern.MatchString(operation.ID) {
		return fmt.Errorf("invalid import identity in registry")
	}
	object, err := artifactObject(operation.Description)
	if err != nil {
		return err
	}
	path := "incoming/" + operation.ID
	if _, err := root.Lstat(path); errors.Is(err, os.ErrNotExist) {
		path = object
	} else if err != nil {
		return err
	}
	info, err := root.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || (info.Mode().Perm() != 0o500 && info.Mode().Perm() != 0o700) {
		return fmt.Errorf("verified candidate has unsafe type or permissions")
	}
	bundle, err := runtimeimage.ReadBundle(filepath.Join(root.Name(), path), operation.Description.Kind)
	if err != nil {
		return err
	}
	if bundle.Description().ManifestSHA256 != operation.Description.ManifestSHA256 {
		return fmt.Errorf("verified candidate differs from its approved digest")
	}
	if err := bundle.Verify(ctx, filepath.Join(root.Name(), path)); err != nil {
		return err
	}
	_, err = r.publishArtifact(ctx, root, operation.ID, bundle.Description())
	return err
}

func (r *Registry) Artifacts(ctx context.Context) ([]Artifact, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT description,imported_at,actor_uid FROM artifacts ORDER BY kind,digest`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []Artifact{}
	for rows.Next() {
		var item Artifact
		var payload []byte
		var stamp string
		if err := rows.Scan(&payload, &stamp, &item.ActorUID); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(payload, &item.Description); err != nil {
			return nil, err
		}
		item.ImportedAt, err = time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			return nil, err
		}
		item.Validation = "offline-verified"
		items = append(items, item)
	}
	return items, rows.Err()
}

func (r *Registry) ArtifactImports(ctx context.Context) ([]ArtifactImport, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id,description,stage,actor_uid,created_at,updated_at,error_code FROM artifact_imports ORDER BY created_at,id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []ArtifactImport{}
	for rows.Next() {
		var item ArtifactImport
		var payload []byte
		var created, updated string
		if err := rows.Scan(&item.ID, &payload, &item.Stage, &item.ActorUID, &created, &updated, &item.ErrorCode); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(payload, &item.Description); err != nil {
			return nil, err
		}
		item.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
		if err != nil {
			return nil, err
		}
		item.UpdatedAt, err = time.Parse(time.RFC3339Nano, updated)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// receiveArtifactArchive is also the boundary for the HTTP body's ownership.
func (r *Registry) receiveArtifactArchive(ctx context.Context, kind runtimeimage.Kind, approved string, body io.Reader, length int64, actor uint32) (ArtifactReceipt, error) {
	archive, err := runtimeimage.OpenArchive(kind, approved, body)
	if err != nil {
		return ArtifactReceipt{}, err
	}
	if length != archive.ArchiveSize() {
		return ArtifactReceipt{}, fmt.Errorf("archive length differs from the approved manifest")
	}
	return r.ImportArtifact(ctx, archive, actor)
}
