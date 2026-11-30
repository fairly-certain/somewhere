package runtimecli

import (
	"fmt"
	"runtime"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimevmm"
	"github.com/spf13/cobra"
)

func reportVMM(cmd *cobra.Command, options *globalOptions, report runtimevmm.Report) error {
	if structured(options.format) {
		return output.Encode(cmd.OutOrStdout(), options.format, report)
	}
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "Catalog-verified Firecracker %s (%s): %s\nLive KVM and application qualification remain outstanding.\n", report.Version, report.Architecture, report.ManifestSHA256)
	return err
}

func newRuntimePrepareVMM(options *globalOptions) *cobra.Command {
	var architecture, archive, directory string
	command := &cobra.Command{
		Use: "prepare-vmm", Short: "Fetch and check the pinned upstream Firecracker/jailer release", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			report, err := runtimevmm.Prepare(cmd.Context(), architecture, archive, directory)
			if err != nil {
				return err
			}
			return reportVMM(cmd, options, report)
		},
	}
	command.Flags().StringVar(&architecture, "arch", runtime.GOARCH, "Linux executable architecture: amd64 or arm64")
	command.Flags().StringVar(&archive, "archive", "", "Reuse an upstream archive after checking its pinned SHA-256")
	command.Flags().StringVar(&directory, "directory", "", "New private output directory (must not already exist)")
	if err := command.MarkFlagRequired("directory"); err != nil {
		panic(err)
	}
	return command
}

func newRuntimeVerifyVMM(options *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use: "verify-vmm DIRECTORY", Short: "Check host executable bytes against Forge's approved catalog", Args: cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			report, err := runtimevmm.Verify(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return reportVMM(cmd, options, report)
		},
	}
}

func newRuntimeVMMStatus(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{
		Use: "vmm-status", Short: "Check the installed native Firecracker/jailer pin without starting a VM", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			status, err := client.VMMStatus(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, status)
			}
			state := "catalog verified; live boot qualification pending"
			if status.ErrorCode != "" {
				state = status.ErrorCode
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Firecracker %s (%s): %s\n", status.Version, status.Architecture, state)
			return err
		},
	}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}
