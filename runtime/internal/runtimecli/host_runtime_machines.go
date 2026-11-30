package runtimecli

import (
	"fmt"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeDefine(options *globalOptions, operation string) *cobra.Command {
	var socket string
	var request machined.DefineMachineRequest
	var data []string
	var reusable bool
	description := "Record a bootstrap machine intent without allocating or starting a VM"
	switch operation {
	case "create":
		description = "Prepare and cold-start a networked machine from explicit retained artifacts"
	case "define-builder":
		description = "Reserve a fresh base builder with immutable purpose and credential protection"
	case "prepare-builder":
		description = "Create a fresh builder, format its owned data disks and verify cold mounts"
	}
	command := &cobra.Command{
		Use: operation + " NAME", Short: description, Args: cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			request.Spec.Name = args[0]
			client := machined.NewClient(socket)
			defer client.Close()
			if operation == "prepare-builder" {
				disks, err := runtimeBuilderDisks(data)
				if err != nil {
					return err
				}
				profile := ""
				if reusable {
					profile = machined.ReusableBuilderProfile
				}
				item, err := client.CreateBuilderStorage(cmd.Context(), machined.BuilderStorageRequest{Profile: profile, RequestID: request.RequestID, Spec: request.Spec, Data: disks})
				if err != nil {
					return err
				}
				if structured(options.format) {
					return output.Encode(cmd.OutOrStdout(), options.format, item)
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Prepared builder %s (%s), %d disks. Disk preparation is complete and the builder is stopped.\n", item.Machine.Spec.Name, item.Machine.ID, len(item.VolumeIDs))
				return err
			}
			if operation == "create" {
				receipt, err := client.CreateMachine(cmd.Context(), request)
				if err != nil {
					return err
				}
				if structured(options.format) {
					return output.Encode(cmd.OutOrStdout(), options.format, receipt)
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Created %s (%s), boot %s. Guest control is ready.\n", receipt.Machine.Spec.Name, receipt.Machine.ID, receipt.Launch.ID)
				return err
			}
			var receipt machined.MachineReceipt
			var err error
			if operation == "define-builder" {
				receipt, err = client.DefineBaseBuilder(cmd.Context(), request)
			} else {
				receipt, err = client.DefineMachine(cmd.Context(), request)
			}
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, receipt)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Defined %s (%s), %d CPUs, %d MiB RAM, %d GiB disk.\nStorage allocation and VM launch remain pending.\n", receipt.Machine.Spec.Name, receipt.Machine.ID, receipt.Machine.Spec.CPUs, receipt.Machine.Spec.MemoryMiB, receipt.Machine.Spec.DiskGiB)
			return err
		},
	}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	command.Flags().StringVar(&request.RequestID, "request-id", "", "Stable 32-character hexadecimal ID for safe retries")
	command.Flags().Uint32Var(&request.Spec.CPUs, "cpus", 0, "Preserved vCPU count")
	command.Flags().Uint32Var(&request.Spec.MemoryMiB, "memory-mib", 0, "Preserved RAM limit in MiB")
	command.Flags().Uint32Var(&request.Spec.DiskGiB, "disk-gib", 0, "Writable root disk capacity in GiB")
	command.Flags().StringVar(&request.Spec.ImageSHA256, "image-sha256", "", "Retained bootstrap image manifest SHA-256")
	command.Flags().StringVar(&request.Spec.KernelSHA256, "kernel-sha256", "", "Retained kernel manifest SHA-256")
	command.Flags().StringVar(&request.Spec.VMMSHA256, "vmm-sha256", "", "Retained Firecracker/jailer manifest SHA-256")
	if operation == "prepare-builder" {
		command.Flags().StringArrayVar(&data, "data", nil, "Fresh data disk KEY=GIB; repeat for database and containers")
		command.Flags().BoolVar(&reusable, "reusable", false, "Exclude unrestricted access from birth for structured reusable-base work")
	}
	for _, flag := range []string{"request-id", "cpus", "memory-mib", "disk-gib", "image-sha256", "kernel-sha256", "vmm-sha256"} {
		if err := command.MarkFlagRequired(flag); err != nil {
			panic(err)
		}
	}
	return command
}

func newRuntimeMachines(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{
		Use: "machines [ID]", Short: "Read runtime machine definitions without waking guests", Args: cobra.MaximumNArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			if len(args) == 1 {
				machine, err := client.Machine(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				if structured(options.format) {
					return output.Encode(cmd.OutOrStdout(), options.format, machine)
				}
				return printRuntimeMachines(cmd, []machined.Machine{machine})
			}
			items, err := client.Machines(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
			return printRuntimeMachines(cmd, items)
		},
	}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}

func printRuntimeMachines(cmd *cobra.Command, items []machined.Machine) error {
	writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(writer, "NAME\tID\tPURPOSE\tSTATE\tCPUS\tMEMORY MiB\tDISK GiB\tVMM")
	for _, item := range items {
		purpose := item.Spec.Purpose
		if purpose == "" {
			purpose = "bootstrap"
		}
		_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%d\t%d\t%d\t%s\n", item.Spec.Name, item.ID, purpose, item.State, item.Spec.CPUs, item.Spec.MemoryMiB, item.Spec.DiskGiB, item.RuntimeVersion)
	}
	return writer.Flush()
}
