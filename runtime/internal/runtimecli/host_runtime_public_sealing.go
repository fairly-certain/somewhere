package runtimecli

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimePreparePublicSealing(options *globalOptions) *cobra.Command {
	var socket, directory string
	command := &cobra.Command{Use: "prepare-public-base-seal-inputs DATA-ID", Short: "Freeze sealing inputs from the runtime's retained build and data receipts", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		data, err := client.PublicData(cmd.Context())
		if err != nil {
			return err
		}
		for _, work := range data {
			if work.ID != args[0] {
				continue
			}
			if work.Stage != "ready" || work.Result == nil {
				return errors.New("sealing preparation requires retained completed public data")
			}
			builds, err := client.PublicBuilds(cmd.Context())
			if err != nil {
				return err
			}
			for _, build := range builds {
				if build.ID != work.BuildID {
					continue
				}
				if build.Stage != "ready" || build.Result == nil || build.ActorUID != work.ActorUID {
					return errors.New("sealing preparation requires the original retained completed public build")
				}
				destination, err := filepath.Abs(directory)
				if err != nil {
					return err
				}
				envelope := basework.DataEnvelope{Schema: 1, DataID: work.ID, Review: work.Review, Approval: basework.DataApproval{Inputs: work.Inputs, Build: basework.Envelope{Schema: 1, BuildID: build.ID, Inputs: build.Inputs, Review: build.Review}, Completed: *build.Result}}
				prepared, err := baseinputs.PreparePublicSealingInputs(cmd.Context(), destination, envelope, *work.Result)
				if err != nil {
					return err
				}
				if structured(options.format) {
					return output.Encode(cmd.OutOrStdout(), options.format, prepared)
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Prepared sealing approval %s from retained public data %s. Live inspection, content checks and capture remain required.\n", prepared.SHA256, work.ID)
				return err
			}
			return errors.New("public data's original build is absent from the current actor's retained work")
		}
		return errors.New("public data is absent from the current actor's retained work")
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime socket")
	command.Flags().StringVar(&directory, "directory", "", "Private sealing-input directory")
	_ = command.MarkFlagRequired("directory")
	return command
}
