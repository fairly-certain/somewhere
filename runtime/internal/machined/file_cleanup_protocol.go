package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const fileCleanupCapability = "machine-file-cleanup"

type FileCleanupRequest struct {
	RequestID string `json:"request_id"`
}

func (c *Client) requireFileCleanups(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, fileCleanupCapability) {
		return errors.New("install a runtime supporting checked machine file cleanup")
	}
	return nil
}

func (c *Client) FileCleanups(ctx context.Context) ([]MachineFileCleanup, error) {
	if err := c.requireFileCleanups(ctx); err != nil {
		return nil, err
	}
	var items []MachineFileCleanup
	if err := c.request(ctx, http.MethodGet, "/v1/machine-file-cleanups", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateFileCleanup(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) CleanupMachineFiles(ctx context.Context, retirement, request string) (MachineFileCleanup, error) {
	var item MachineFileCleanup
	if !importIDPattern.MatchString(retirement) || !importIDPattern.MatchString(request) {
		return item, ErrMachineDestruction
	}
	ctx, cancel := context.WithTimeout(ctx, fileCleanupTimeout)
	defer cancel()
	if err := c.requireFileCleanups(ctx); err != nil {
		return item, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/machine-process-retirements/"+retirement+"/file-cleanup", FileCleanupRequest{RequestID: request}, &item); err != nil {
		return item, err
	}
	if validateFileCleanup(item) != nil || item.RetirementID != retirement || item.RequestID != request || item.Stage != "ready" || item.ErrorCode != "" {
		return item, ErrMachineDestruction
	}
	return item, nil
}
