package runtimecli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// This diagnostic transport has no host privileges of its own. The runtime
// owns access to each VM's private vsock socket. Normal machine operations will
// obtain their connection through the runtime rather than exposing that path.
func newInternalGuestExec() *cobra.Command { return newGuestExecCommand(false) }

func newRuntimeGuestExec() *cobra.Command { return newGuestExecCommand(true) }

func newGuestExecCommand(public bool) *cobra.Command {
	var socket, username, directory, machineID, runtimeSocket string
	var environment, unsetEnvironment, publicEnvironment []string
	var sensitiveArguments []int
	var probe, terminal, credentialTarget bool
	command := &cobra.Command{
		Use: "guest-exec --machine <id> -- <executable> [args...]", Hidden: !public,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		Args: func(cmd *cobra.Command, args []string) error {
			minimum := 1
			if public {
				minimum++
			}
			if probe {
				return cobra.ExactArgs(minimum-1)(cmd, args)
			}
			return cobra.MinimumNArgs(minimum)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if public {
				machineID, args = args[0], args[1:]
			}
			if machineID == "" && (socket == "" || !probe && username == "") {
				return errors.New("guest transport requires a runtime machine, or --vsock with an explicit --user")
			}
			request := guestcontrol.Request{Method: "exec", User: username, Directory: directory, Argv: args, Environment: map[string]string{}, UnsetEnv: unsetEnvironment, SensitiveArgs: sensitiveArguments, PublicEnv: publicEnvironment}
			for _, entry := range environment {
				key, value, ok := strings.Cut(entry, "=")
				if !ok || key == "" {
					return errors.New("guest environment entries must use KEY=VALUE")
				}
				request.Environment[key] = value
			}
			if probe {
				request.Method = "ping"
			}
			streams := guestcontrol.Streams{Input: cmd.InOrStdin(), Output: cmd.OutOrStdout(), Error: cmd.ErrOrStderr()}
			cleanup, err := guestTerminal(cmd.Context(), &request, &streams, terminal && !probe)
			if err != nil {
				return err
			}
			defer cleanup()
			var connection net.Conn
			if machineID != "" {
				client := machined.NewClient(runtimeSocket)
				defer client.Close()
				if credentialTarget {
					connection, err = client.OpenCredentialControl(cmd.Context(), machineID)
				} else {
					connection, err = client.OpenGuestControl(cmd.Context(), machineID)
				}
			} else {
				connection, err = guestcontrol.Dial(cmd.Context(), socket)
			}
			if err != nil {
				return fmt.Errorf("connect to the guest control socket: %w", err)
			}
			result, err := guestcontrol.Execute(cmd.Context(), connection, request, streams)
			if cmd.Context().Err() != nil {
				return clierror.New("SW_GUEST_CANCELLED", "guest command cancelled").WithQuiet().WithExitCode(130)
			}
			if err != nil {
				return err
			}
			if probe {
				return output.Encode(cmd.OutOrStdout(), output.JSON, result.Ready)
			}
			if result.ExitCode != 0 {
				return clierror.New("SW_GUEST_EXIT", "guest command failed").WithQuiet().WithExitCode(result.ExitCode)
			}
			return nil
		},
	}
	if public {
		command.Flags().BoolVar(&credentialTarget, "credential-target", false, "Check protected credential admission before streaming private input")
		command.Use = "exec ID -- <executable> [args...]"
		command.Short = "Execute a command in a verified running runtime machine without waking it"
	} else {
		command.Flags().StringVar(&socket, "vsock", "", "Private diagnostic Firecracker vsock Unix socket")
		command.Flags().StringVar(&machineID, "machine", "", "Runtime machine ID")
		command.MarkFlagsMutuallyExclusive("vsock", "machine")
	}
	command.Flags().StringVar(&runtimeSocket, "runtime-socket", machined.DefaultSocket, "Local runtime administration socket")
	command.Flags().StringArrayVar(&unsetEnvironment, "unset-env", nil, "Remove a guest environment entry")
	command.Flags().StringArrayVar(&publicEnvironment, "public-env", nil, "Guest environment key whose value is non-secret")
	command.Flags().IntSliceVar(&sensitiveArguments, "sensitive-arg", nil, "Guest argument indices containing private values")
	command.Flags().StringVar(&username, "user", "", "Explicit guest login user")
	command.Flags().StringVar(&directory, "dir", "", "Guest working directory")
	command.Flags().StringArrayVar(&environment, "env", nil, "Selected guest environment entry KEY=VALUE")
	command.Flags().BoolVar(&probe, "ping", false, "Read agent protocol and boot identity without executing a command")
	command.Flags().BoolVar(&terminal, "tty", false, "Allocate a guest terminal and forward terminal size changes")
	return command
}

func guestTerminal(ctx context.Context, request *guestcontrol.Request, streams *guestcontrol.Streams, enabled bool) (func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	var saved *term.State
	fd := -1
	if input, ok := streams.Input.(*os.File); ok {
		fd = int(input.Fd())
	}
	if enabled {
		request.Terminal = &guestcontrol.Window{Rows: 24, Columns: 80}
		if fd >= 0 && term.IsTerminal(fd) {
			size, err := guestWindow(fd)
			if err != nil {
				cancel()
				return nil, err
			}
			request.Terminal = size
			saved, err = term.MakeRaw(fd)
			if err != nil {
				cancel()
				return nil, err
			}
		}
	}
	events := make(chan os.Signal, 1)
	signal.Notify(events, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGWINCH)
	controls := make(chan guestcontrol.Control)
	streams.Controls = controls
	go func() {
		defer close(controls)
		for {
			select {
			case <-ctx.Done():
				return
			case event := <-events:
				var control guestcontrol.Control
				switch event {
				case syscall.SIGHUP:
					control.Signal = "HUP"
				case syscall.SIGQUIT:
					control.Signal = "QUIT"
				case syscall.SIGWINCH:
					if saved == nil {
						continue
					}
					window, err := guestWindow(fd)
					if err != nil {
						continue
					}
					control.Window = window
				}
				select {
				case controls <- control:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return func() {
		cancel()
		signal.Stop(events)
		if saved != nil {
			_ = term.Restore(fd, saved)
		}
	}, nil
}

func guestWindow(fd int) (*guestcontrol.Window, error) {
	columns, rows, err := term.GetSize(fd)
	if err != nil {
		return nil, err
	}
	if rows <= 0 || rows > 65535 || columns <= 0 || columns > 65535 {
		return nil, errors.New("terminal dimensions are outside the guest protocol range")
	}
	return &guestcontrol.Window{Rows: uint16(rows), Columns: uint16(columns)}, nil
}
