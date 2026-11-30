package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const storageCleanupCapability = "machine-storage-cleanup"

type StorageCleanupRequest struct {
	RequestID string `json:"request_id"`
}

func (c *Client) requireStorageCleanups(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, storageCleanupCapability) {
		return errors.New("install a runtime supporting checked machine storage cleanup")
	}
	return nil
}

func (c *Client) StorageCleanups(ctx context.Context) ([]MachineStorageCleanup, error) {
	if err := c.requireStorageCleanups(ctx); err != nil {
		return nil, err
	}
	var items []MachineStorageCleanup
	if err := c.request(ctx, http.MethodGet, "/v1/machine-storage-cleanups", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateStorageCleanup(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) CleanupMachineStorage(ctx context.Context, network, request string) (MachineStorageCleanup, error) {
	var item MachineStorageCleanup
	if !importIDPattern.MatchString(network) || !importIDPattern.MatchString(request) {
		return item, ErrMachineDestruction
	}
	ctx, cancel := context.WithTimeout(ctx, storageCleanupTimeout)
	defer cancel()
	if err := c.requireStorageCleanups(ctx); err != nil {
		return item, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/machine-network-cleanups/"+network+"/storage-cleanup", StorageCleanupRequest{RequestID: request}, &item); err != nil {
		return item, err
	}
	if validateStorageCleanup(item) != nil || item.NetworkCleanupID != network || item.RequestID != request || item.Stage != "ready" || item.ErrorCode != "" {
		return item, ErrMachineDestruction
	}
	return item, nil
}
