package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

const portableExportCapability = "portable-checkpoint-exports"

type PortableExportRequest struct {
	RequestID string `json:"request_id"`
}

func (c *Client) requirePortableExports(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, portableExportCapability) {
		return errors.New("installed runtime does not support portable checkpoint export; install a compatible management service")
	}
	return nil
}
func (c *Client) PersistentStorage(ctx context.Context, id string) (PersistentStorage, error) {
	var item PersistentStorage
	if !importIDPattern.MatchString(id) {
		return item, ErrStorageRequest
	}
	if err := c.requirePortableExports(ctx); err != nil {
		return item, err
	}
	err := c.request(ctx, http.MethodGet, "/v1/machines/"+id+"/persistent-storage", nil, &item)
	if err == nil && (item.MachineID != id || item.Layout != 1 || len(item.Volumes) != 1) {
		err = ErrPersistentStorage
	}
	return item, err
}
func (c *Client) PortableExports(ctx context.Context) ([]PortableExport, error) {
	if err := c.requirePortableExports(ctx); err != nil {
		return nil, err
	}
	var items []PortableExport
	if err := c.request(ctx, http.MethodGet, "/v1/portable-exports", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validatePortableExport(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}
func (c *Client) PortableExport(ctx context.Context, id string) (PortableExport, error) {
	var item PortableExport
	if !importIDPattern.MatchString(id) {
		return item, ErrStorageRequest
	}
	if err := c.requirePortableExports(ctx); err != nil {
		return item, err
	}
	err := c.request(ctx, http.MethodGet, "/v1/portable-exports/"+id, nil, &item)
	if err == nil && (item.ID != id || validatePortableExport(item) != nil) {
		err = ErrPortableExport
	}
	return item, err
}
func (c *Client) ReviewCheckpointExport(ctx context.Context, id string) (PortableExportReview, error) {
	var item PortableExportReview
	if !importIDPattern.MatchString(id) {
		return item, ErrStorageRequest
	}
	if err := c.requirePortableExports(ctx); err != nil {
		return item, err
	}
	err := c.request(ctx, http.MethodGet, "/v1/checkpoints/"+id+"/portable-export-review", nil, &item)
	if err == nil && (item.Source.ID != id || validateCheckpoint(item.Source) != nil || item.RequiredHostBytes <= item.Source.Root.CapacityBytes || item.HostReserveBytes != 64<<30) {
		err = ErrPortableExport
	}
	return item, err
}
func (c *Client) ExportCheckpoint(ctx context.Context, id, request string) (PortableExport, error) {
	var item PortableExport
	if !importIDPattern.MatchString(id) || !importIDPattern.MatchString(request) {
		return item, ErrStorageRequest
	}
	if err := c.requirePortableExports(ctx); err != nil {
		return item, err
	}
	sources, err := c.RootCheckpoints(ctx)
	if err != nil {
		return item, err
	}
	capacity := int64(0)
	for _, source := range sources {
		if source.ID == id {
			capacity = source.Root.CapacityBytes
			break
		}
	}
	if capacity == 0 {
		return item, ErrPortableExport
	}
	ctx, cancel := context.WithTimeout(ctx, rootRestoreTimeout(2*capacity+128<<30))
	defer cancel()
	data, err := json.Marshal(PortableExportRequest{RequestID: request})
	if err != nil {
		return item, err
	}
	q, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://forge/v1/checkpoints/"+id+"/portable-exports", bytes.NewReader(data))
	if err != nil {
		return item, err
	}
	stream := *c.http
	stream.Timeout = 0
	if err := c.do(q, &stream, &item); err != nil {
		return item, err
	}
	if item.Source.ID != id || item.RequestID != request || item.Stage != "ready" || validatePortableExport(item) != nil {
		return item, ErrPortableExport
	}
	return item, nil
}
func (c *Client) DownloadPortableExport(ctx context.Context, id, destination string) (runtimebackup.Receipt, error) {
	item, err := c.PortableExport(ctx, id)
	if err != nil {
		return runtimebackup.Receipt{}, err
	}
	if item.Archive == nil || item.Stage != "ready" && item.Stage != "cleanup" {
		return runtimebackup.Receipt{}, ErrPortableExport
	}
	ctx, cancel := context.WithTimeout(ctx, rootRestoreTimeout(item.Archive.ArchiveBytes))
	defer cancel()
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://forge/v1/portable-exports/"+id+"/archive", nil)
	if err != nil {
		return runtimebackup.Receipt{}, err
	}
	q.Header.Set(protocolHeader, strconv.Itoa(ProtocolVersion))
	stream := *c.http
	stream.Timeout = 0
	response, err := stream.Do(q)
	if err != nil {
		return runtimebackup.Receipt{}, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK || response.ContentLength != item.Archive.ArchiveBytes || response.Header.Get("Content-Type") != "application/octet-stream" || response.Header.Get("Content-Encoding") != "" || response.Header.Get("ETag") != `"`+item.Archive.ArchiveSHA256+`"` || response.Header.Get(protocolHeader) != strconv.Itoa(ProtocolVersion) {
		return runtimebackup.Receipt{}, ErrPortableExport
	}
	return runtimebackup.Receive(ctx, response.Body, *item.Archive, destination)
}
