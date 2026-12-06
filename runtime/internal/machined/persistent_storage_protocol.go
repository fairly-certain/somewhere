package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

func (c *Client) PersistentStorage(ctx context.Context, id string) (PersistentStorage, error) {
	var item PersistentStorage
	if !importIDPattern.MatchString(id) {
		return item, ErrStorageRequest
	}
	status, err := c.Status(ctx)
	if err != nil {
		return item, err
	}
	if !slices.Contains(status.Capabilities, storageCapability) {
		return item, errors.New("installed runtime does not support owned storage; install a compatible management service")
	}
	err = c.request(ctx, http.MethodGet, "/v1/machines/"+id+"/persistent-storage", nil, &item)
	if err == nil && (item.MachineID != id || item.Layout != 1 || len(item.Volumes) != 1) {
		err = ErrPersistentStorage
	}
	return item, err
}
