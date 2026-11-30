package machined

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"reflect"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

// exportStorage owns native host capacity and checked artifact reads. The registry owns
// selection, before-effect intent and copy receipts. No caller supplies a path.
type exportStorage interface {
	WriteArtifact(context.Context, runtimeimage.Description, io.Writer) error
	AvailableBytes(context.Context) (uint64, error)
}
type nativeExportStorage struct{ directory string }

func loadExportBundle(directory string, expected runtimeimage.Description) (runtimeimage.Bundle, string, error) {
	object, err := artifactObject(expected)
	if err != nil {
		return runtimeimage.Bundle{}, "", err
	}
	path := filepath.Join(directory, "artifacts", object)
	bundle, err := runtimeimage.ReadBundle(path, expected.Kind)
	if err != nil || !reflect.DeepEqual(bundle.Description(), expected) {
		return runtimeimage.Bundle{}, "", errors.Join(ErrPortableExport, err)
	}
	return bundle, path, nil
}
func (source nativeExportStorage) WriteArtifact(ctx context.Context, expected runtimeimage.Description, w io.Writer) error {
	bundle, directory, err := loadExportBundle(source.directory, expected)
	if err != nil {
		return err
	}
	return bundle.WriteArchive(ctx, directory, w)
}

func (source nativeExportStorage) AvailableBytes(ctx context.Context) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return storageAvailable(source.directory)
}
