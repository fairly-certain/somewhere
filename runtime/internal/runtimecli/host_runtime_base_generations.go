package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeBaseGeneration(options *globalOptions, inspect bool) *cobra.Command {
	var socket, requestID, layout string
	use, short, args := "prepare-base-generation CAPTURE-ID", "Register a checked capture as an immutable candidate without publishing a base", cobra.ExactArgs(1)
	if inspect {
		use, short, args = "base-generations", "Read retained base candidates without changing or starting machines", cobra.NoArgs
	}
	command := &cobra.Command{Use: use, Short: short, Args: args, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		if inspect {
			items, err := client.BaseGenerations(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
			for _, item := range items {
				source := "checkpoint " + item.CheckpointID
				if item.DiskGenerationID != "" {
					source = "complete generation " + item.DiskGenerationID
				}
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s candidate %s\n", item.ID, source); err != nil {
					return err
				}
			}
			return nil
		}
		item, err := client.PrepareBaseGeneration(cmd.Context(), machined.BaseGenerationRequest{RequestID: requestID, CaptureID: args[0], StorageLayoutID: layout})
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		source := "checkpoint " + item.CheckpointID
		if item.DiskGenerationID != "" {
			source = "complete generation " + item.DiskGenerationID
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Base candidate %s retains %s. Application verification and publication remain pending.\n", item.ID, source)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	if !inspect {
		command.Flags().StringVar(&layout, "storage-layout-id", "", "Expected complete captured layout")
		command.Flags().StringVar(&requestID, "request-id", "", "Stable 32-character hexadecimal request ID")
		_ = command.MarkFlagRequired("request-id")
	}
	return command
}

func newRuntimeVerificationClone(options *globalOptions) *cobra.Command {
	var socket string
	var request machined.VerificationCloneRequest
	command := &cobra.Command{Use: "create-verification-clone GENERATION-ID", Short: "Create an independent protected verification root from one immutable base candidate", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		request.GenerationID = args[0]
		client := machined.NewClient(socket)
		defer client.Close()
		item, err := client.CreateVerificationClone(cmd.Context(), request)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		if request.StorageLayoutID != "" {
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Verification clone %s (%s) has independent complete storage from candidate %s and remains protected. Application verification is pending.\n", item.Machine.Spec.Name, item.Machine.ID, request.GenerationID)
		} else {
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Verification clone %s (%s) has an independent root from candidate %s. Start it to verify guest behaviour.\n", item.Machine.Spec.Name, item.Machine.ID, request.GenerationID)
		}
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	command.Flags().StringVar(&request.StorageLayoutID, "storage-layout-id", "", "Expected complete candidate source layout")
	command.Flags().StringVar(&request.RequestID, "request-id", "", "Stable 32-character hexadecimal request ID")
	command.Flags().StringVar(&request.Name, "name", "", "Verification machine name")
	command.Flags().Uint32Var(&request.CPUs, "cpus", 0, "Concrete CPU count")
	command.Flags().Uint32Var(&request.MemoryMiB, "memory-mib", 0, "Concrete memory allocation in MiB")
	command.Flags().Uint32Var(&request.DiskGiB, "disk-gib", 0, "Root capacity in GiB, at least the captured source size")
	for _, flag := range []string{"request-id", "name", "cpus", "memory-mib", "disk-gib"} {
		_ = command.MarkFlagRequired(flag)
	}
	return command
}
