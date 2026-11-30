package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const generationCloneCapability = "complete-generation-clones"

func (c *Client) requireGenerationClones(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, generationCloneCapability) {
		return errors.New("install a runtime supporting complete-generation clones")
	}
	return nil
}
func (c *Client) GenerationClones(ctx context.Context) ([]GenerationClone, error) {
	if err := c.requireGenerationClones(ctx); err != nil {
		return nil, err
	}
	var items []GenerationClone
	if err := c.request(ctx, http.MethodGet, "/v1/generation-clones", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if validateGenerationClone(item) != nil {
			return nil, ErrGenerationClone
		}
	}
	return items, nil
}
func (c *Client) CloneDiskGeneration(ctx context.Context, q GenerationCloneRequest) (GenerationClone, error) {
	var item GenerationClone
	if validateGenerationCloneRequest(q) != nil {
		return item, ErrGenerationClone
	}
	ctx, cancel := context.WithTimeout(ctx, diskPrepareTimeout+4*launchTimeout)
	defer cancel()
	if err := c.requireGenerationClones(ctx); err != nil {
		return item, err
	}
	if err := c.requireStorageDeviceIdentities(ctx); err != nil {
		return item, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/generation-clones", q, &item); err != nil {
		return item, err
	}
	if validateGenerationClone(item) != nil || item.Request != q || item.Stage != "ready" {
		return GenerationClone{}, ErrGenerationClone
	}
	return item, nil
}
