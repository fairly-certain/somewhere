package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
)

func (c *Client) requireGenerationExports(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, portableGenerationExportCapability) {
		return errors.New("installed runtime does not support complete disk-generation export; install a compatible management service")
	}
	return nil
}
func validateGenerationExportReview(item PortableExportReview, id string) error {
	if item.Source != (RootCheckpoint{}) || item.Disks == nil || item.Disks.ID != id || validateDiskGeneration(*item.Disks) != nil || item.Disks.Stage != "ready" || item.Disks.SuspensionID != "" || item.Disks.SealID != "" || !reflect.DeepEqual(item.Storage, item.Disks.Layout.Storage) || item.HostReserveBytes != 64<<30 || len(item.Artifacts) != 3 {
		return ErrPortableExport
	}
	if err := validateExportArtifacts(item.Disks.Machine, item.Artifacts); err != nil {
		return err
	}
	p := PortableExport{ID: "11111111111111111111111111111111", Disks: item.Disks, Artifacts: item.Artifacts}
	manifest := p.expectedManifest()
	limit, err := manifest.ArchiveLimit()
	if err != nil {
		return err
	}
	var volumeBytes, artifactBytes int64
	for _, v := range manifest.Volumes {
		volumeBytes += v.Bytes
	}
	for _, a := range manifest.Artifacts {
		artifactBytes += a.Bytes
	}
	if item.RequiredHostBytes != volumeBytes+artifactBytes+limit || item.RequiredPoolBytes != volumeBytes+1<<30 {
		return ErrPortableExport
	}
	return nil
}
func (c *Client) ReviewDiskGenerationExport(ctx context.Context, id string) (PortableExportReview, error) {
	var item PortableExportReview
	if !importIDPattern.MatchString(id) {
		return item, ErrStorageRequest
	}
	if err := c.requireGenerationExports(ctx); err != nil {
		return item, err
	}
	if err := c.request(ctx, http.MethodGet, "/v1/disk-generations/"+id+"/portable-export-review", nil, &item); err != nil {
		return item, err
	}
	return item, validateGenerationExportReview(item, id)
}
func (c *Client) ExportDiskGeneration(ctx context.Context, id, request string) (PortableExport, error) {
	var item PortableExport
	if !importIDPattern.MatchString(id) || !importIDPattern.MatchString(request) {
		return item, ErrStorageRequest
	}
	if err := c.requireGenerationExports(ctx); err != nil {
		return item, err
	}
	// Listing is observational. A ready replay must not require native source
	// inspection merely to recover its deadline or independent archive.
	sources, err := c.DiskGenerations(ctx)
	if err != nil {
		return item, err
	}
	var capacity int64
	for _, g := range sources {
		if g.ID == id {
			for _, v := range g.Layout.Storage.Volumes {
				capacity += v.Bytes
			}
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
	q, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://forge/v1/disk-generations/"+id+"/portable-exports", bytes.NewReader(data))
	if err != nil {
		return item, err
	}
	stream := *c.http
	stream.Timeout = 0
	if err := c.do(q, &stream, &item); err != nil {
		return item, err
	}
	if item.Disks == nil || item.Disks.ID != id || item.RequestID != request || item.Stage != "ready" || validatePortableExport(item) != nil {
		return item, ErrPortableExport
	}
	return item, nil
}
