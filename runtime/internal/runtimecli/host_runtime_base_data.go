package runtimecli

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeBaseData(options *globalOptions, inspect bool) *cobra.Command {
	var socket, approved, directory, companion string
	use, short := "prepare-base-data BUILD-PLAN", "Freeze public database inputs from a completed protected build without accessing QA"
	if inspect {
		use, short = "verify-base-data PLAN", "Read an approved data plan without contacting a guest or database"
	}
	command := &cobra.Command{Use: use, Short: short, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		selected, err := filepath.Abs(args[0])
		if err != nil {
			return err
		}
		var prepared baseinputs.PreparedData
		if inspect {
			prepared, err = baseinputs.LoadData(cmd.Context(), selected, approved)
		} else {
			build, loadErr := baseinputs.LoadBuild(cmd.Context(), selected, approved)
			if loadErr != nil {
				return loadErr
			}
			client := machined.NewClient(socket)
			defer client.Close()
			target, platform, targetErr := runtimeBuildTarget(cmd.Context(), client, build.Plan.Spec.Target.MachineID)
			if targetErr != nil {
				return targetErr
			}
			if target != build.Plan.Spec.Target || platform != build.Plan.Spec.Platform {
				return errors.New("data approval requires the original protected build root and guest")
			}
			if err := updater.VerifyReleaseBinary(companion, platform); err != nil {
				return err
			}
			digest, digestErr := companionDigest(companion)
			if digestErr != nil {
				return digestErr
			}
			connection, connectionErr := client.OpenGuestControl(cmd.Context(), target.MachineID)
			if connectionErr != nil {
				return connectionErr
			}
			var receipt bytes.Buffer
			result, readErr := guestcontrol.Execute(cmd.Context(), connection, guestcontrol.Request{Method: "exec", User: target.GuestUser, Argv: []string{"/usr/bin/head", "-c", "1048577", "--", filepath.Join("/home", target.GuestUser, "stack", ".forge-base-inputs", "build-result.json")}}, guestcontrol.Streams{Output: &receipt})
			if readErr != nil || result.ExitCode != 0 {
				return errors.New("cannot read a completed build receipt from the selected protected guest")
			}
			destination, pathErr := filepath.Abs(directory)
			if pathErr != nil {
				return pathErr
			}
			prepared, err = baseinputs.PrepareData(cmd.Context(), destination, build, receipt.Bytes(), digest)
		}
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, prepared)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Approved data inputs %s for %s. Database execution and application verification remain pending.\n", prepared.SHA256, prepared.Plan.Build.Plan.Spec.Target.URLHost)
		return err
	}}
	if inspect {
		command.Flags().StringVar(&approved, "sha256", "", "Approved data-plan SHA-256")
		_ = command.MarkFlagRequired("sha256")
	} else {
		command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
		command.Flags().StringVar(&approved, "build-sha256", "", "Approved completed build-plan SHA-256")
		command.Flags().StringVar(&directory, "directory", "", "Private data-plan directory")
		command.Flags().StringVar(&companion, "companion", "", "Checked Linux data companion")
		for _, name := range []string{"build-sha256", "directory", "companion"} {
			_ = command.MarkFlagRequired(name)
		}
	}
	return command
}
