package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const accountCleanupCapability = "machine-account-cleanup"

type AccountCleanupRequest struct {
	RequestID string `json:"request_id"`
}

func (c *Client) requireAccountCleanups(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, accountCleanupCapability) {
		return errors.New("install a runtime supporting checked machine account cleanup")
	}
	return nil
}

func (c *Client) AccountCleanups(ctx context.Context) ([]MachineAccountCleanup, error) {
	if err := c.requireAccountCleanups(ctx); err != nil {
		return nil, err
	}
	var items []MachineAccountCleanup
	if err := c.request(ctx, http.MethodGet, "/v1/machine-account-cleanups", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateAccountCleanup(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) CleanupMachineAccount(ctx context.Context, storage, request string) (MachineAccountCleanup, error) {
	var item MachineAccountCleanup
	if !importIDPattern.MatchString(storage) || !importIDPattern.MatchString(request) {
		return item, ErrMachineDestruction
	}
	ctx, cancel := context.WithTimeout(ctx, accountCleanupTimeout)
	defer cancel()
	if err := c.requireAccountCleanups(ctx); err != nil {
		return item, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/machine-storage-cleanups/"+storage+"/account-cleanup", AccountCleanupRequest{RequestID: request}, &item); err != nil {
		return item, err
	}
	if validateAccountCleanup(item) != nil || item.StorageCleanupID != storage || item.RequestID != request || item.Stage != "ready" || item.ErrorCode != "" {
		return item, ErrMachineDestruction
	}
	return item, nil
}
