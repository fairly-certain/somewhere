package runtimecli

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimePreparePublicBuild(options *globalOptions) *cobra.Command {
	var socket, machine, layout, directory, approved, companion string
	command := &cobra.Command{Use: "prepare-public-base-build INPUTS", Short: "Freeze public inputs for a fresh reusable builder through fixed guest facts", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		facts, err := client.PublicBuilderFacts(cmd.Context(), machine, layout)
		if err != nil {
			return err
		}
		if err := updater.VerifyReleaseBinary(companion, facts.Platform); err != nil {
			return err
		}
		digest, err := companionDigest(companion)
		if err != nil {
			return err
		}
		target := baseinputs.BuildTarget{MachineID: facts.MachineID, RootID: facts.RootID, RootGUID: facts.RootGUID, GuestUser: facts.GuestUser, GuestMachineID: facts.GuestMachineID, KernelRelease: facts.KernelRelease, URLHost: facts.URLHost, HostAlias: facts.HostAlias}
		route, err := runtimeBuildNetwork(cmd.Context(), client, options.config, target)
		if err != nil {
			return err
		}
		source, err := filepath.Abs(args[0])
		if err != nil {
			return err
		}
		plan, err := filepath.Abs(directory)
		if err != nil {
			return err
		}
		item, err := baseinputs.PrepareBuild(cmd.Context(), source, approved, plan, baseinputs.BuildRequest{Target: target, Platform: facts.Platform, CompanionSHA256: digest, GuestSettings: options.config.Guest().Applied(), Network: route})
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Prepared public build %s for %s. Execution remains pending.\n", item.SHA256, target.URLHost)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime socket")
	command.Flags().StringVar(&machine, "machine", "", "Fresh reusable builder ID")
	command.Flags().StringVar(&layout, "storage-layout-id", "", "Expected complete builder layout")
	command.Flags().StringVar(&directory, "directory", "", "Private build-plan directory")
	command.Flags().StringVar(&approved, "inputs-sha256", "", "Approved source input SHA-256")
	command.Flags().StringVar(&companion, "companion", "", "Checked pinned Linux companion")
	for _, name := range []string{"machine", "storage-layout-id", "directory", "inputs-sha256", "companion"} {
		_ = command.MarkFlagRequired(name)
	}
	return command
}

func newRuntimeProvisionPublicBuild(options *globalOptions) *cobra.Command {
	var socket, inputs, approved, layout, request string
	command := &cobra.Command{Use: "provision-public-base-build PLAN", Short: "Deliver only reviewed public files and execute the pinned base build", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		plan, err := filepath.Abs(args[0])
		if err != nil {
			return err
		}
		source, err := filepath.Abs(inputs)
		if err != nil {
			return err
		}
		approval, err := baseinputs.PrepareBuildWork(cmd.Context(), source, plan, approved)
		if err != nil {
			return err
		}
		prepared, err := baseinputs.LoadBuild(cmd.Context(), plan, approved)
		if err != nil {
			return err
		}
		client := machined.NewClient(socket)
		defer client.Close()
		work, err := client.ReservePublicBuild(cmd.Context(), machined.PublicBuildRequest{RequestID: request, MachineID: prepared.Plan.Spec.Target.MachineID, StorageLayoutID: layout, Inputs: approval})
		if err != nil {
			return err
		}
		if _, err := client.PinPublicBuild(cmd.Context(), work.ID); err != nil {
			return err
		}
		files, err := client.PublicBuildFiles(cmd.Context(), work.ID)
		if err != nil {
			return err
		}
		if len(files) != len(work.Review.Files) {
			return fmt.Errorf("public build file inventory differs")
		}
		for i, file := range work.Review.Files {
			if files[i].AttemptID != "" {
				continue
			}
			var local string
			if name, ok := strings.CutPrefix(file.Name, "inputs/"); ok {
				local = filepath.Join(source, name)
			} else if name, ok := strings.CutPrefix(file.Name, "plan/"); ok {
				local = filepath.Join(plan, name)
			} else {
				return fmt.Errorf("unrecognised public input %q", file.Name)
			}
			if _, err := client.TransferPublicBuildFile(cmd.Context(), work, i, local); err != nil {
				return err
			}
		}
		result, err := client.RunPublicBuild(cmd.Context(), work.ID)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Public build %s completed on %s. Prepared local data and publication remain pending.\n", result.ID, result.Review.Target.URLHost)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime socket")
	command.Flags().StringVar(&inputs, "inputs", "", "Verified captured source directory")
	command.Flags().StringVar(&approved, "sha256", "", "Approved build-plan SHA-256")
	command.Flags().StringVar(&layout, "storage-layout-id", "", "Expected complete builder layout")
	command.Flags().StringVar(&request, "request-id", "", "Stable request ID for retries")
	for _, name := range []string{"inputs", "sha256", "storage-layout-id", "request-id"} {
		_ = command.MarkFlagRequired(name)
	}
	return command
}

func newRuntimePublicBuilds(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "public-base-builds", Short: "Read public build work without contacting guests", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		items, err := client.PublicBuilds(cmd.Context())
		if err != nil {
			return err
		}
		format := options.format
		if !structured(format) {
			format = output.JSON
		}
		return output.Encode(cmd.OutOrStdout(), format, items)
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime socket")
	return command
}
