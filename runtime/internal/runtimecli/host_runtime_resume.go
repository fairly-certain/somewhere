package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeResumes(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "resumes", Short: "Read retained paired restoration operations", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		items, err := client.Resumes(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, items)
		}
		for _, item := range items {
			line := fmt.Sprintf("%s %s %s", item.ID, item.MachineID, item.Stage)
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
func newRuntimeResume(options *globalOptions) *cobra.Command {
	var socket, request string
	command := &cobra.Command{Use: "resume ID", Short: "Restore the held disk and RAM generation into one fresh VMM", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		item, err := client.ResumeMachine(cmd.Context(), args[0], request)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Resumed %s from saved generation %s in launch %s.\n", item.MachineID, item.GenerationID, item.AttemptID)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	command.Flags().StringVar(&request, "request-id", "", "Stable 32-character hexadecimal ID for this restoration")
	if err := command.MarkFlagRequired("request-id"); err != nil {
		panic(err)
	}
	return command
}
