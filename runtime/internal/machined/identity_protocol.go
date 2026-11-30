package machined

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
)

const identityCapability = "host-identities"

func (c *Client) HostIdentities(ctx context.Context) ([]HostIdentity, error) {
	var result []HostIdentity
	err := c.request(ctx, http.MethodGet, "/v1/identities", nil, &result)
	return result, err
}

func (c *Client) PrepareHostIdentity(ctx context.Context, id string) (HostIdentity, error) {
	if !importIDPattern.MatchString(id) {
		return HostIdentity{}, ErrMachineNotFound
	}
	status, err := c.Status(ctx)
	if err != nil {
		return HostIdentity{}, err
	}
	if !slices.Contains(status.Capabilities, identityCapability) {
		return HostIdentity{}, fmt.Errorf("installed runtime does not support host identities; install a compatible management service")
	}
	var identity HostIdentity
	err = c.request(ctx, http.MethodPost, "/v1/machines/"+id+"/identity", nil, &identity)
	if err == nil && (identity.MachineID != id || !validIdentityName(identity) || identity.Stage != "ready" || identity.UID == 0 || identity.GID == 0) {
		return HostIdentity{}, errors.New("runtime returned an inconsistent host identity receipt")
	}
	return identity, err
}
