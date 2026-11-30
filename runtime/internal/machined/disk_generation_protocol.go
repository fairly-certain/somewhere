package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const diskGenerationCapability = "complete-disk-generations"

func (c *Client) requireDiskGenerations(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, diskGenerationCapability) {
		return errors.New("install a runtime supporting complete stopped disk generations")
	}
	return nil
}
func (c *Client) CheckpointStorage(ctx context.Context, machine string, q DiskGenerationRequest) (DiskGeneration, error) {
	var p DiskGeneration
	if !importIDPattern.MatchString(machine) || validateDiskGenerationRequest(q) != nil {
		return p, ErrDiskGeneration
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout)
	defer cancel()
	if err := c.requireDiskGenerations(ctx); err != nil {
		return p, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/machines/"+machine+"/disk-generations", q, &p); err != nil {
		return p, err
	}
	if validateDiskGeneration(p) != nil || p.Machine.ID != machine || p.RequestID != q.RequestID || p.Layout.ID != q.LayoutID || p.Stage != "ready" {
		return DiskGeneration{}, ErrDiskGeneration
	}
	return p, nil
}
func (c *Client) DiskGenerations(ctx context.Context) ([]DiskGeneration, error) {
	if err := c.requireDiskGenerations(ctx); err != nil {
		return nil, err
	}
	var items []DiskGeneration
	if err := c.request(ctx, http.MethodGet, "/v1/disk-generations", nil, &items); err != nil {
		return nil, err
	}
	for _, p := range items {
		if err := validateDiskGeneration(p); err != nil {
			return nil, err
		}
	}
	return items, nil
}
