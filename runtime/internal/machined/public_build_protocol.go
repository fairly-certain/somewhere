package machined

import (
	"context"
	"errors"
	"slices"
)

func (c *Client) publicBuildOperation(ctx context.Context, method, endpoint string, body, result any) error {
	ctx, cancel := context.WithTimeout(ctx, publicBuildTimeout)
	defer cancel()
	if err := c.requirePublicBuild(ctx); err != nil {
		return err
	}
	transport := *c.http
	transport.Timeout = 0
	client := Client{http: &transport, trace: c.trace}
	return client.request(ctx, method, endpoint, body, result)
}

func (c *Client) requirePublicBuild(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, publicBuildCapability) {
		return errors.New("install a runtime supporting fixed public base build work")
	}
	return nil
}
