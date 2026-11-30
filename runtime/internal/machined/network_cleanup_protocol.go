package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const networkCleanupCapability = "machine-network-cleanup"

type NetworkCleanupRequest struct {
	RequestID string `json:"request_id"`
}

func (c *Client) requireNetworkCleanups(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, networkCleanupCapability) {
		return errors.New("install a runtime supporting checked machine network cleanup")
	}
	return nil
}

func (c *Client) NetworkCleanups(ctx context.Context) ([]MachineNetworkCleanup, error) {
	if err := c.requireNetworkCleanups(ctx); err != nil {
		return nil, err
	}
	var items []MachineNetworkCleanup
	if err := c.request(ctx, http.MethodGet, "/v1/machine-network-cleanups", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateNetworkCleanup(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) CleanupMachineNetwork(ctx context.Context, files, request string) (MachineNetworkCleanup, error) {
	var item MachineNetworkCleanup
	if !importIDPattern.MatchString(files) || !importIDPattern.MatchString(request) {
		return item, ErrMachineDestruction
	}
	ctx, cancel := context.WithTimeout(ctx, networkCleanupTimeout)
	defer cancel()
	if err := c.requireNetworkCleanups(ctx); err != nil {
		return item, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/machine-file-cleanups/"+files+"/network-cleanup", NetworkCleanupRequest{RequestID: request}, &item); err != nil {
		return item, err
	}
	if validateNetworkCleanup(item) != nil || item.FileCleanupID != files || item.RequestID != request || item.Stage != "ready" || item.ErrorCode != "" {
		return item, ErrMachineDestruction
	}
	return item, nil
}
