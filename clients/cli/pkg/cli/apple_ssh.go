package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/spf13/cobra"
)

func newAppleSSHProxyCommand(daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use: "ssh-proxy <name.sw-apple>", Short: "Connect SSH to an Apple machine's current IP through swd (for Remote SSH)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
				return unsupportedBackendError(backendApple)
			}
			name := strings.TrimSuffix(args[0], ".sw-apple")
			name = strings.TrimSuffix(name, ".forge-apple")
			if err := validateMachineName(name); err != nil {
				return err
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			return appleSSHProxy(cmd.Context(), access, name, cmd.InOrStdin(), cmd.OutOrStdout())
		},
	}
}

func appleSSHProxy(ctx context.Context, access daemonAccess, name string, input io.Reader, output io.Writer) error {
	qualified := "apple/" + name
	key, err := newIntentKey()
	if err != nil {
		return err
	}
	op, _, authority, err := access.submitRoot(ctx, capability.MachineStartV1, key, false, map[string]any{"machine": qualified})
	if err != nil {
		return refusedAt(err)
	}
	if !terminal(op.State) {
		op, err = followWithApproval(ctx, nil, access.client, op.ID, authority, nil)
		if err != nil {
			return refusedAt(err)
		}
	}
	if op.State != contract.OperationStateSucceeded {
		return operationFailureError(op)
	}

	address := addressFromOperation(ctx, access.client, op)
	if net.ParseIP(address) == nil {
		view, viewErr := access.machines(ctx)
		if viewErr != nil {
			return viewErr
		}
		for _, row := range view.rows {
			if (row.Machine == qualified || (row.Fleet.Provider == "apple" && row.Fleet.Name == name)) && row.Observed == "running" {
				address = cmpOr(row.Address, row.Fleet.Address)
				break
			}
		}
	}
	if net.ParseIP(address) == nil {
		return clierror.New("SW_APPLE_SSH_UNAVAILABLE", fmt.Sprintf("Apple machine %s is not running with an IP address", name))
	}
	return proxyTCP(ctx, net.JoinHostPort(address, "22"), name, input, output)
}

func addressFromOperation(ctx context.Context, client daemonClient, op contract.Operation) string {
	op, _, _ = client.hydrateOutputPointer(ctx, op)
	if op.Result == nil {
		return ""
	}
	machineObj, ok := (*op.Result)["machine"].(map[string]any)
	if !ok {
		return ""
	}
	rowObj, ok := machineObj["row"].(map[string]any)
	if !ok {
		return ""
	}
	addr, _ := rowObj["address"].(string)
	return addr
}

func proxyTCP(ctx context.Context, addr, name string, input io.Reader, output io.Writer) error {
	deadline := time.Now().Add(15 * time.Second)
	var connection net.Conn
	var err error
	for time.Now().Before(deadline) {
		connection, err = (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", addr)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	if err != nil {
		return clierror.New("SW_APPLE_SSH_UNAVAILABLE", fmt.Sprintf("SSH is not listening in Apple machine %s", name)).WithCause(err)
	}
	defer func() { _ = connection.Close() }()
	written := make(chan error, 1)
	go func() {
		_, copyErr := io.Copy(connection, input)
		if tcp, ok := connection.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		written <- copyErr
	}()
	_, readErr := io.Copy(output, connection)
	select {
	case writeErr := <-written:
		return errors.Join(readErr, writeErr)
	default:
		return readErr
	}
}
