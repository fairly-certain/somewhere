package runtimecli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/credentials"
	"github.com/fairly-certain/somewhere/runtime/internal/gateway"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/fairly-certain/somewhere/runtime/internal/temporaryaccess"
	"github.com/spf13/cobra"
)

func newRuntimePreparePublicData(options *globalOptions) *cobra.Command {
	var socket, directory string
	command := &cobra.Command{Use: "prepare-public-base-data BUILD-ID", Short: "Freeze data inputs from the runtime's stored public build receipt without guest or QA access", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		items, err := client.PublicBuilds(cmd.Context())
		if err != nil {
			return err
		}
		for _, work := range items {
			if work.ID != args[0] {
				continue
			}
			if work.Stage != "ready" || work.Result == nil || len(work.Result.Receipt) == 0 {
				return errors.New("data preparation requires a completed public build with its retained producer receipt")
			}
			selected, err := filepath.Abs(directory)
			if err != nil {
				return err
			}
			prepared, err := baseinputs.PreparePublicData(cmd.Context(), selected, work.Inputs, *work.Result)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, prepared)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Prepared public data approval %s for %s. Database execution and base publication remain pending.\n", prepared.SHA256, prepared.Plan.Build.Plan.Spec.Target.URLHost)
			return err
		}
		return errors.New("public build is not present in the current actor's retained work")
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime socket")
	command.Flags().StringVar(&directory, "directory", "", "Private data-plan directory")
	_ = command.MarkFlagRequired("directory")
	return command
}

func newRuntimeProvisionPublicData(options *globalOptions) *cobra.Command {
	var socket, approved, buildID, requestID string
	var timeout time.Duration
	command := &cobra.Command{Use: "provision-public-base-data PLAN", Short: "Prepare the retained public builder's local data through its fixed live operation", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if timeout <= 0 {
			return errors.New("data preparation timeout must be positive")
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
		defer cancel()
		directory, err := filepath.Abs(args[0])
		if err != nil {
			return err
		}
		inputs, err := baseinputs.PrepareDataWork(ctx, directory, approved)
		if err != nil {
			return err
		}
		prepared, err := baseinputs.LoadData(ctx, directory, approved)
		if err != nil {
			return err
		}
		client := machined.NewClient(socket)
		defer client.Close()
		work, err := client.ReservePublicData(ctx, machined.PublicDataRequest{RequestID: requestID, BuildID: buildID, Inputs: inputs})
		if err != nil {
			return err
		}
		if err := temporaryaccess.ProtectProcess(); err != nil {
			return err
		}
		load := func() (string, error) {
			plan := prepared.Plan
			if plan.Build.Plan.Spec.Network != nil && plan.Build.Plan.Spec.Network.Mode == gateway.ModeForward {
				service, err := runtimeGateway(ctx, client, options.config)
				if err != nil {
					return "", err
				}
				service.Config.DatabaseHost = plan.Build.Plan.Spec.GuestSettings["database.host"]
				service.Config.DatabasePort = plan.DatabasePort
				if service.Config.BridgeAddress != plan.DatabaseHost {
					return "", errors.New("data route no longer uses the approved Somewhere gateway")
				}
				if err := service.EnsureDatabaseForward(ctx); err != nil {
					return "", err
				}
			}
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			if _, err := (credentials.SecretsService{HomeDir: home}).Sync(); err != nil {
				return "", err
			}
			return credentials.LoadDatabasePassword(filepath.Join(home, ".config", "somewhere", "secrets.env"), options.config.Paths.EnvFile)
		}
		done, err := client.RunPublicData(ctx, work.ID, load, cmd.ErrOrStderr())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, done)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Prepared local data for %s. Application verification and base publication remain pending.\n", done.Review.Target.URLHost)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime socket")
	command.Flags().StringVar(&approved, "sha256", "", "Approved data-plan SHA-256")
	command.Flags().StringVar(&buildID, "build-id", "", "Retained completed public build")
	command.Flags().StringVar(&requestID, "request-id", "", "Stable data-work request identity")
	command.Flags().DurationVar(&timeout, "timeout", time.Hour, "Maximum data preparation time")
	for _, name := range []string{"sha256", "build-id", "request-id"} {
		_ = command.MarkFlagRequired(name)
	}
	return command
}

func newRuntimePublicData(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "public-base-data", Short: "Read retained public data work without guest or QA access", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		items, err := client.PublicData(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, items)
		}
		for _, item := range items {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\n", item.ID, item.Stage, item.BuildID); err != nil {
				return err
			}
		}
		return nil
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime socket")
	return command
}
