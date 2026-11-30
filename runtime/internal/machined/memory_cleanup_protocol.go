package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const memoryCleanupCapability = "machine-memory-cleanup"

func (c *Client) MemoryCleanups(ctx context.Context) ([]MachineMemoryCleanup, error) {
	status, err := c.Status(ctx)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(status.Capabilities, memoryCleanupCapability) {
		return nil, errors.New("install a runtime supporting saved-memory cleanup")
	}
	var items []MachineMemoryCleanup
	if err := c.request(ctx, http.MethodGet, "/v1/machine-memory-cleanups", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateMemoryCleanup(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}
