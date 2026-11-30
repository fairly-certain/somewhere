package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const storageLayoutCapability = "storage-layout-publication"
const singleRootLayoutCapability = "complete-single-root-layouts"

func (c *Client) requireStorageLayouts(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, storageLayoutCapability) {
		return errors.New("install a runtime supporting complete storage layout publication")
	}
	return nil
}

func (c *Client) PublishStorageLayout(ctx context.Context, machine string, q StorageLayoutRequest) (StorageLayout, error) {
	var p StorageLayout
	if !importIDPattern.MatchString(machine) || validateStorageLayoutRequest(q) != nil {
		return p, ErrStorageLayout
	}
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	if err := c.requireStorageLayouts(ctx); err != nil {
		return p, err
	}
	if len(q.DataVolumeIDs) == 0 {
		status, err := c.Status(ctx)
		if err != nil {
			return p, err
		}
		if !slices.Contains(status.Capabilities, singleRootLayoutCapability) {
			return p, errors.New("install a runtime supporting complete single-root layouts")
		}
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/machines/"+machine+"/storage-layouts", q, &p); err != nil {
		return p, err
	}
	if validateStorageLayout(p) != nil || !matchesStorageLayoutRequest(p, machine, q) {
		return StorageLayout{}, ErrStorageLayout
	}
	return p, nil
}

func (c *Client) StorageLayouts(ctx context.Context) ([]StorageLayout, error) {
	if err := c.requireStorageLayouts(ctx); err != nil {
		return nil, err
	}
	var items []StorageLayout
	if err := c.request(ctx, http.MethodGet, "/v1/storage-layouts", nil, &items); err != nil {
		return nil, err
	}
	for _, p := range items {
		if err := validateStorageLayout(p); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) StorageHead(ctx context.Context, machine string) (StorageLayoutHead, error) {
	var head StorageLayoutHead
	if !importIDPattern.MatchString(machine) {
		return head, ErrStorageLayout
	}
	if err := c.requireStorageLayouts(ctx); err != nil {
		return head, err
	}
	if err := c.request(ctx, http.MethodGet, "/v1/machines/"+machine+"/storage-head", nil, &head); err != nil {
		return head, err
	}
	if head.MachineID != machine || head.Layout != nil && (validateStorageLayout(*head.Layout) != nil || head.Layout.MachineID != machine) {
		return StorageLayoutHead{}, ErrStorageLayout
	}
	return head, nil
}
