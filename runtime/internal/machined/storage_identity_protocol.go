package machined

import (
	"context"
	"errors"
	"slices"
)

func (c *Client) requireStorageDeviceIdentities(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, storageDeviceIdentityCapability) {
		return errors.New("install a runtime supporting checked guest storage device identities")
	}
	return nil
}
