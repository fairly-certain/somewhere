package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeBasePublication(options *globalOptions, inspect bool) *cobra.Command {
	var socket string
	var request machined.BasePublicationRequest
	use, short, args := "publish-application-base CANDIDATE-ID", "Publish a checked reusable application generation against an exact previous publication", cobra.ExactArgs(1)
	if inspect {
		use, short, args = "application-bases", "Read retained application publication history without native effects", cobra.NoArgs
	}
	command := &cobra.Command{Use: use, Short: short, Args: args, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		if inspect {
			items, err := client.BasePublications(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
			for _, item := range items {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s candidate %s previous %s gate %s\n", item.ID, item.Request.CandidateID, item.Request.ExpectedPublicationID, item.Gate.Effective()); err != nil {
					return err
				}
			}
			return nil
		}
		request.CandidateID = args[0]
		item, err := client.PublishApplicationBase(cmd.Context(), request)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Application base %s published from candidate %s, certified by %s.\n", item.ID, item.Request.CandidateID, item.Gate.Effective())
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	if !inspect {
		command.Flags().StringVar(&request.RequestID, "request-id", "", "Stable 32-character request identity")
		command.Flags().StringVar(&request.CampaignID, "campaign-id", "", "Certificate for this exact candidate: a complete campaign or a local gate")
		command.Flags().StringVar(&request.ExpectedPublicationID, "expected-publication-id", "", "Exact previous publication; empty requires an unpublished head")
		_ = command.MarkFlagRequired("request-id")
		_ = command.MarkFlagRequired("campaign-id")
	}
	return command
}

func newRuntimeApplicationBase(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "application-base", Short: "Read the currently published application base without native effects", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		head, err := client.ApplicationBase(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, head)
		}
		if head.Publication == nil {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "No application base has been published.")
		} else {
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s candidate %s\n", head.Publication.ID, head.Publication.Request.CandidateID)
		}
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}
