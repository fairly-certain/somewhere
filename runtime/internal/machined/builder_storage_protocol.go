package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const builderStorageCapability = "builder-storage-preparation"

func (c *Client) requireBuilderStorage(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, builderStorageCapability) || !slices.Contains(status.Capabilities, storageDeviceIdentityCapability) {
		return errors.New("install a runtime supporting fresh builder storage and checked guest disk identities")
	}
	return nil
}

func (c *Client) BuilderStorages(ctx context.Context) ([]BuilderStorage, error) {
	if err := c.requireBuilderStorage(ctx); err != nil {
		return nil, err
	}
	var items []BuilderStorage
	if err := c.request(ctx, http.MethodGet, "/v1/builder-storage", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if validateBuilderStorage(item) != nil {
			return nil, ErrBuilderStorage
		}
	}
	return items, nil
}

func (c *Client) CreateBuilderStorage(ctx context.Context, q BuilderStorageRequest) (BuilderStorage, error) {
	var item BuilderStorage
	if len(q.Data) == 0 {
		q.Data = nil
	}
	if validateBuilderStorageRequest(q) != nil {
		return item, ErrBuilderStorage
	}
	if q.Profile != "" {
		if err := c.requirePublicBuild(ctx); err != nil {
			return item, err
		}
		if err := c.requireReusableImage(ctx); err != nil {
			return item, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, builderStorageTimeout)
	defer cancel()
	if err := c.requireBuilderStorage(ctx); err != nil {
		return item, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/builder-storage", q, &item); err != nil {
		return item, err
	}
	if validateBuilderStorage(item) != nil || !sameBuilderRequest(item.Request, q) || item.Stage != "ready" {
		return BuilderStorage{}, ErrBuilderStorage
	}
	return item, nil
}
