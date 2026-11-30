package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend/firecracker"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeSSHKnownHosts(r runner.Runner) *cobra.Command {
	var socket string
	var imported, generations []string
	command := &cobra.Command{Use: "ssh-known-hosts GUEST LOOKUP", Short: "Read a running application's identity-checked SSH public host key", Args: cobra.ExactArgs(2), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		line, err := firecracker.New(firecracker.Options{Socket: socket, ImportedMachineIDs: imported, ImportedBaseGenerations: generations}).SSHKnownHosts(cmd.Context(), r, args[0], args[1])
		if err != nil {
			return err
		}
		_, err = fmt.Fprint(cmd.OutOrStdout(), line)
		return err
	}}
	command.Flags().StringArrayVar(&generations, "imported-generation", nil, "Explicit imported seed generation ID from the host SSH configuration")
	command.Flags().StringArrayVar(&imported, "imported-machine", nil, "Explicit imported runtime machine ID from the host SSH configuration")
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}
