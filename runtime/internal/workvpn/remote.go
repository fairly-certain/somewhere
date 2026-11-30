package workvpn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// Control is the shared typed command contract across private transports.
type Control func(context.Context, Request) (Response, error)

var gatewayTarget = regexp.MustCompile(`^[a-z0-9.-]+\.ts\.net$`)

// RemoteCommand runs one fixed gateway command as root over Tailscale SSH.
func RemoteCommand(ctx context.Context, r runner.Runner, target string, stdin io.Reader, command ...string) ([]byte, error) {
	if !gatewayTarget.MatchString(target) {
		return nil, errors.New("gateway target must be a Tailscale DNS name")
	}
	result, err := r.Run(ctx, runner.Command{Name: "tailscale", Args: append([]string{"ssh", "root@" + target}, command...), Stdin: stdin})
	if err != nil {
		// Gateway commands write only their own diagnostics to stderr; show the last line.
		lines := strings.Split(strings.TrimSpace(string(result.Stderr)), "\n")
		if detail := strings.TrimSpace(lines[len(lines)-1]); detail != "" && len(detail) < 300 {
			return nil, errors.New("gateway command failed: " + detail)
		}
		return nil, fmt.Errorf("gateway command failed through Tailscale SSH; check tailnet connectivity, SSH policy and the gateway service: %w", err)
	}
	return result.Stdout, nil
}

// Errors a caller can act on. Apps receive them as contract error codes.
var (
	ErrGatewayUnreachable  = errors.New("gateway control unreachable through Tailscale SSH; check tailnet connectivity, SSH policy and authentication")
	ErrGatewayIncompatible = errors.New("gateway control requires a compatible Forge version")
)

// Remote calls the same service contract over Tailscale SSH without placing codes in arguments.
func Remote(ctx context.Context, r runner.Runner, target string, request Request) (Response, error) {
	data, err := json.Marshal(request)
	if err != nil {
		return Response{}, err
	}
	defer clear(data)
	stdout, err := RemoteCommand(ctx, r, target, bytes.NewReader(data), "/usr/local/sbin/sw-vpnd", "request")
	if err != nil {
		return Response{}, ErrGatewayUnreachable
	}
	var response Response
	if err := json.Unmarshal(stdout, &response); err != nil {
		return response, fmt.Errorf("%w: invalid control response: %w", ErrGatewayIncompatible, err)
	}
	if response.Status.Protocol != Protocol {
		return response, fmt.Errorf("%w: control protocol %d, this Forge speaks %d", ErrGatewayIncompatible, response.Status.Protocol, Protocol)
	}
	return response, nil
}
