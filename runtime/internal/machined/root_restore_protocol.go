package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const rootRestoreCapability = "stopped-root-restoration"

type RootRestoreRequest struct {
	CheckpointID string `json:"checkpoint_id"`
	RequestID    string `json:"request_id"`
}

func (c *Client) requireRootRestores(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, rootRestoreCapability) {
		return errors.New("installed runtime does not support stopped root restoration; install a compatible management service")
	}
	return nil
}

func (c *Client) RootRestores(ctx context.Context) ([]RootRestore, error) {
	if err := c.requireRootRestores(ctx); err != nil {
		return nil, err
	}
	var items []RootRestore
	if err := c.request(ctx, http.MethodGet, "/v1/root-restores", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateRootRestore(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) ReviewRootRestore(ctx context.Context, machine, checkpoint string) (RootRestoreReview, error) {
	var item RootRestoreReview
	if !importIDPattern.MatchString(machine) || !importIDPattern.MatchString(checkpoint) {
		return item, ErrStorageRequest
	}
	if err := c.requireRootRestores(ctx); err != nil {
		return item, err
	}
	if err := c.request(ctx, http.MethodGet, "/v1/machines/"+machine+"/root-restore-review/"+checkpoint, nil, &item); err != nil {
		return item, err
	}
	if item.Machine.ID != machine || item.Source.ID != checkpoint || !restoreABICompatible(item.Machine, item.Root, item.Source) || !item.PreservationSnapshotRequired {
		return RootRestoreReview{}, ErrRootRestore
	}
	return item, nil
}

func (c *Client) RestoreRoot(ctx context.Context, machine, checkpoint, request string) (RootRestore, error) {
	var item RootRestore
	if !importIDPattern.MatchString(request) {
		return item, ErrStorageRequest
	}
	review, err := c.ReviewRootRestore(ctx, machine, checkpoint)
	if err != nil {
		return item, err
	}
	ctx, cancel := context.WithTimeout(ctx, rootRestoreTimeout(review.Root.CapacityBytes))
	defer cancel()
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/machines/"+machine+"/root-restores", RootRestoreRequest{CheckpointID: checkpoint, RequestID: request}, &item); err != nil {
		return item, err
	}
	if validateRootRestore(item) != nil || item.Machine.ID != machine || item.Source.ID != checkpoint || item.RequestID != request || item.Stage != "ready" {
		return RootRestore{}, ErrRootRestore
	}
	return item, nil
}

func (c *Client) AbandonRootRestore(ctx context.Context, id string) (RootRestore, error) {
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout)
	defer cancel()
	var item RootRestore
	if !importIDPattern.MatchString(id) {
		return item, ErrStorageRequest
	}
	if err := c.requireRootRestores(ctx); err != nil {
		return item, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/root-restores/"+id+"/abandon", struct{}{}, &item); err != nil {
		return item, err
	}
	if validateRootRestore(item) != nil || item.ID != id || item.Stage != "abandoned" {
		return RootRestore{}, ErrRootRestore
	}
	return item, nil
}
