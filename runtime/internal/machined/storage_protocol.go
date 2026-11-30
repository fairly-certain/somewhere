package machined

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
)

const storageCapability = "owned-storage"

func (c *Client) StorageStatus(ctx context.Context) (StorageStatus, error) {
	var result StorageStatus
	err := c.request(ctx, http.MethodGet, "/v1/storage", nil, &result)
	return result, err
}

func (c *Client) StoragePlan(ctx context.Context, spec StorageRequest) (StoragePlan, error) {
	var plan StoragePlan
	err := c.request(ctx, http.MethodPost, "/v1/storage/plan", spec, &plan)
	return plan, err
}

func (c *Client) InitialiseStorage(ctx context.Context, spec StorageRequest) (StoragePool, error) {
	ctx, cancel := context.WithTimeout(ctx, storageSetupTimeout)
	defer cancel()
	var store StoragePool
	status, err := c.Status(ctx)
	if err != nil {
		return store, err
	}
	if !slices.Contains(status.Capabilities, storageCapability) {
		return store, fmt.Errorf("installed runtime does not support owned storage; install a compatible management service")
	}
	streamHTTP := *c.http
	streamHTTP.Timeout = 0
	stream := Client{http: &streamHTTP, trace: c.trace}
	err = stream.request(ctx, http.MethodPost, "/v1/storage/initialise", spec, &store)
	if err == nil && (!store.PoolName.valid() || store.Request != spec || store.Stage != "ready" || !importIDPattern.MatchString(store.ID) || store.GUID == "") {
		return StoragePool{}, errors.New("runtime returned an inconsistent storage receipt")
	}
	return store, err
}
