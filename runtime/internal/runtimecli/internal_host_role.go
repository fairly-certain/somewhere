package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/spf13/cobra"
)

func newInternalHostRole() *cobra.Command {
	var apply bool
	command := &cobra.Command{Use: "host-role", Hidden: true, Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		if apply {
			if err := role.InstallHostMarker(); err != nil {
				return err
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "Explicit host role is ready at "+role.MarkerPath)
			return err
		}
		present, err := role.InspectHostMarker()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Host role marker: %s (present: %t; installation preserves an existing valid host marker)\n", role.MarkerPath, present)
		return err
	}}
	command.Flags().BoolVar(&apply, "apply", false, "Publish the fixed explicit host marker as root")
	return command
}
