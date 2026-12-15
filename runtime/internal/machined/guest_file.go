package machined

import (
	"context"
	"net"
	"os"

	"github.com/fairly-certain/somewhere/runtime/internal/guestfiles"
)

// PushFile uses the ordinary guest account and the selected running generation.
// No file contents or caller-selected host paths reach the management service.
func (c *Client) PushFile(ctx context.Context, id, local, target string, mode os.FileMode) error {
	return guestfiles.Push(ctx, func(ctx context.Context) (net.Conn, error) {
		return c.OpenGuestControl(ctx, id)
	}, local, target, mode)
}

// PushCredentialFile admits the destination through its protected stream before
// sending any credential bytes. Credential files always receive private mode.
func (c *Client) PushCredentialFile(ctx context.Context, id, local, target string) error {
	return guestfiles.Push(ctx, func(ctx context.Context) (net.Conn, error) {
		return c.OpenCredentialControl(ctx, id)
	}, local, target, 0o600)
}

// PushDirectory stages and checks a tree before contacting the selected guest.
// The guest receiver publishes a complete replacement under its ordinary user.
func (c *Client) PushDirectory(ctx context.Context, id, local, target string) error {
	return guestfiles.PushDirectory(ctx, func(ctx context.Context) (net.Conn, error) {
		return c.OpenGuestControl(ctx, id)
	}, local, target)
}

// PullFile streams one regular file from the selected running guest generation
// into private host staging, checks exact length and SHA-256, and publishes it
// atomically at local.
func (c *Client) PullFile(ctx context.Context, id, remote, local string) error {
	return guestfiles.Pull(ctx, func(ctx context.Context) (net.Conn, error) {
		return c.OpenGuestControl(ctx, id)
	}, remote, local)
}

// PullDirectory streams one directory tree archive from the selected running
// guest generation, verifies it, and atomically replaces local.
func (c *Client) PullDirectory(ctx context.Context, id, remote, local string) error {
	return guestfiles.PullDirectory(ctx, func(ctx context.Context) (net.Conn, error) {
		return c.OpenGuestControl(ctx, id)
	}, remote, local)
}
