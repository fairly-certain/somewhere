package runtimecli

import (
	"fmt"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeSuspensions(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "suspensions", Short: "Read retained paired suspension capture progress", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		items, err := client.Suspensions(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, items)
		}
		for _, item := range items {
			line := fmt.Sprintf("%s %s %s", item.ID, item.Machine.ID, item.Stage)
			if item.ErrorCode != "" {
				line += " " + item.ErrorCode
			}
			if item.ErrorDetail != "" {
				line += ": " + item.ErrorDetail
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), line); err != nil {
				return err
			}
		}
		return nil
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}
func newRuntimeSuspend(options *globalOptions) *cobra.Command {
	var socket, request string
	command := &cobra.Command{Use: "suspend ID", Short: "Capture private full RAM and device state paired with a stopped disk checkpoint", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		item, err := client.SuspendMachine(cmd.Context(), args[0], request)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Captured suspension %s for %s. Disk and RAM are retained; restore support is a separate capability.\n", item.ID, item.Machine.Spec.Name)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	command.Flags().StringVar(&request, "request-id", "", "Stable 32-character hexadecimal ID for this paired capture")
	if err := command.MarkFlagRequired("request-id"); err != nil {
		panic(err)
	}
	return command
}

func newRuntimeAbandonSuspension(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "abandon-suspension ID", Short: "Resume only the original source before capture advances to termination", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		item, err := client.AbandonSuspension(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Abandoned suspension %s. Original source is ready; private captures and temporary memory debt remain retained until that boot exits.\n", item.ID)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}
