package machined

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

const portableImportCapability = "portable-backup-imports"
const portableStorageCapability = "portable-storage-layouts"

type PortableImportRequest struct {
	RequestID string                `json:"request_id"`
	Archive   runtimebackup.Receipt `json:"archive"`
}

func (c *Client) requirePortableImports(ctx context.Context, schema int) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, portableImportCapability) {
		return errors.New("installed runtime does not support portable archive import; install a compatible management service")
	}
	if schema == 2 && !slices.Contains(status.Capabilities, portableStorageCapability) {
		return errors.New("installed runtime does not support portable attachment layouts; install a compatible management service")
	}
	return nil
}
func (c *Client) PortableImports(ctx context.Context) ([]PortableImport, error) {
	if err := c.requirePortableImports(ctx, 0); err != nil {
		return nil, err
	}
	var items []PortableImport
	if err := c.request(ctx, http.MethodGet, "/v1/portable-imports", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if validatePortableImport(item) != nil {
			return nil, ErrPortableImport
		}
	}
	return items, nil
}

// ImportPortableBackup sends only checked archive bytes and immutable metadata.
// No local pathname reaches the privileged service. A ready result is not a VM.
func (c *Client) ImportPortableBackup(ctx context.Context, filename, sha, request string) (PortableImport, error) {
	if !importIDPattern.MatchString(request) {
		return PortableImport{}, ErrStorageRequest
	}
	archive, err := runtimebackup.Verify(ctx, filename, sha)
	if err != nil {
		return PortableImport{}, err
	}
	if err := c.requirePortableImports(ctx, archive.Manifest.Schema); err != nil {
		return PortableImport{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, rootRestoreTimeout(archive.ArchiveBytes))
	defer cancel()
	var item PortableImport
	if err := c.request(ctx, http.MethodPost, "/v1/portable-imports", PortableImportRequest{RequestID: request, Archive: archive}, &item); err != nil {
		return item, err
	}
	if validatePortableImport(item) != nil || item.RequestID != request || !reflect.DeepEqual(item.Archive, archive) {
		return item, ErrPortableImport
	}
	root, err := os.OpenRoot(filepath.Dir(filename))
	if err != nil {
		return item, err
	}
	defer func() { _ = root.Close() }()
	f, err := exportFile(root, filepath.Base(filename), os.O_RDONLY, false)
	if err != nil {
		return item, err
	}
	defer func() { _ = f.Close() }()
	q, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://forge/v1/portable-imports/"+item.ID+"/archive", f)
	if err != nil {
		return item, err
	}
	q.ContentLength = archive.ArchiveBytes
	q.Header.Set("Content-Type", "application/octet-stream")
	stream := *c.http
	stream.Timeout = 0
	var completed PortableImport
	if err := c.do(q, &stream, &completed); err != nil {
		return item, err
	}
	if validatePortableImport(completed) != nil || completed.ID != item.ID || completed.RequestID != request || completed.ActorUID != item.ActorUID || completed.Stage != "ready" || !reflect.DeepEqual(completed.Archive, archive) {
		return completed, ErrPortableImport
	}
	return completed, nil
}
