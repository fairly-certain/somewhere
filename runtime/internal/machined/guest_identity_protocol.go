package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const guestIdentityCapability = "automatic-guest-identity"

func (c *Client) GuestIdentityBoots(ctx context.Context) ([]GuestIdentityBoot, error) {
	status, err := c.Status(ctx)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(status.Capabilities, guestIdentityCapability) {
		return nil, errors.New("install a runtime supporting automatic guest identity activation")
	}
	var items []GuestIdentityBoot
	if err := c.request(ctx, http.MethodGet, "/v1/guest-identity-boots", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateIdentityBoot(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}
