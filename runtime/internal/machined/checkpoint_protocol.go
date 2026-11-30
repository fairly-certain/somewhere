package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const rootCheckpointCapability = "root-checkpoints"

type RootCheckpointRequest struct {
	RequestID string `json:"request_id"`
}

func (c *Client) requireRootCheckpoints(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, rootCheckpointCapability) {
		return errors.New("installed runtime does not support root checkpoints; install a compatible management service")
	}
	return nil
}

func (c *Client) RootCheckpoints(ctx context.Context) ([]RootCheckpoint, error) {
	if err := c.requireRootCheckpoints(ctx); err != nil {
		return nil, err
	}
	var items []RootCheckpoint
	if err := c.request(ctx, http.MethodGet, "/v1/root-checkpoints", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateCheckpoint(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) CheckpointRoot(ctx context.Context, id, request string) (RootCheckpoint, error) {
	if !importIDPattern.MatchString(id) {
		return RootCheckpoint{}, ErrMachineNotFound
	}
	if !importIDPattern.MatchString(request) {
		return RootCheckpoint{}, ErrStorageRequest
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout)
	defer cancel()
	if err := c.requireRootCheckpoints(ctx); err != nil {
		return RootCheckpoint{}, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	var item RootCheckpoint
	err := client.request(ctx, http.MethodPost, "/v1/machines/"+id+"/root-checkpoints", RootCheckpointRequest{RequestID: request}, &item)
	if err != nil {
		return item, err
	}
	if err := validateCheckpoint(item); err != nil {
		return RootCheckpoint{}, err
	}
	if item.Machine.ID != id || item.RequestID != request || item.Stage != "ready" {
		return RootCheckpoint{}, errors.New("runtime returned an inconsistent root checkpoint")
	}
	return item, nil
}
