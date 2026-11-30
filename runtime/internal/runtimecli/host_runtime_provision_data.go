package runtimecli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/credentials"
	"github.com/fairly-certain/somewhere/runtime/internal/gateway"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeProvisionBaseData(options *globalOptions) *cobra.Command {
	var socket, approved, inputs, companion string
	var timeout time.Duration
	command := &cobra.Command{Use: "provision-base-data PLAN", Short: "Prepare the approved protected builder's local slice with temporary QA access", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if timeout <= 0 {
			return errors.New("data preparation timeout must be positive")
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
		defer cancel()
		directory, err := filepath.Abs(args[0])
		if err != nil {
			return err
		}
		prepared, err := baseinputs.LoadData(ctx, directory, approved)
		if err != nil {
			return err
		}
		if err := baseinputs.ValidateDataExecution(prepared); err != nil {
			return err
		}
		client := machined.NewClient(socket)
		defer client.Close()
		status, err := client.Status(ctx)
		if err != nil {
			return err
		}
		if !slices.Contains(status.Capabilities, machined.BaseDataWriterFenceCapability) {
			return errors.New("install a runtime with the base data writer fence before temporary QA access")
		}
		plan := prepared.Plan
		target, platform, err := runtimeBuildTarget(ctx, client, plan.Build.Plan.Spec.Target.MachineID)
		if err != nil {
			return err
		}
		if target != plan.Build.Plan.Spec.Target || platform != plan.Build.Plan.Spec.Platform {
			return errors.New("data preparation target changed from its approved builder")
		}
		if err := updater.VerifyReleaseBinary(companion, platform); err != nil {
			return err
		}
		if digest, err := companionDigest(companion); err != nil || digest != plan.CompanionSHA256 {
			return errors.New("data companion differs from its approval")
		}
		if _, err := baseinputs.Verify(ctx, inputs, plan.Build.Plan.InputsSHA256); err != nil {
			return err
		}
		if plan.Build.Plan.Spec.Network != nil && plan.Build.Plan.Spec.Network.Mode == gateway.ModeForward {
			service, err := runtimeGateway(ctx, client, options.config)
			if err != nil {
				return err
			}
			service.Config.DatabaseHost = plan.Build.Plan.Spec.GuestSettings["database.host"]
			service.Config.DatabasePort = plan.DatabasePort
			if service.Config.BridgeAddress != plan.DatabaseHost {
				return errors.New("data route no longer uses the approved Somewhere gateway")
			}
			if err := service.EnsureDatabaseForward(ctx); err != nil {
				return err
			}
		}
		cache := filepath.Join("/home", target.GuestUser, ".cache", "somewhere", "base-data", approved)
		for _, tree := range []struct{ source, name string }{{inputs, "inputs"}, {directory, "plan"}} {
			if err := client.PushDirectory(ctx, target.MachineID, tree.source, filepath.Join(cache, tree.name)); err != nil {
				return err
			}
		}
		guestCompanion := filepath.Join(cache, "forge")
		if err := client.PushFile(ctx, target.MachineID, companion, guestCompanion, 0o500); err != nil {
			return err
		}
		if digest, err := companionDigest(companion); err != nil || digest != plan.CompanionSHA256 {
			return errors.New("data companion changed during delivery")
		}
		current, _, err := runtimeBuildTarget(ctx, client, target.MachineID)
		if err != nil || current != target {
			return errors.New("data target changed during delivery")
		}
		boot, err := runtimeDataBoot(ctx, client, target.MachineID)
		if err != nil {
			return err
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		loadPassword := func() (string, error) {
			if _, err := (credentials.SecretsService{HomeDir: home}).Sync(); err != nil {
				return "", err
			}
			return credentials.LoadDatabasePassword(filepath.Join(home, ".config", "somewhere", "secrets.env"), options.config.Paths.EnvFile)
		}
		connection, err := client.OpenGuestControl(ctx, target.MachineID)
		if err != nil {
			return err
		}
		request := guestcontrol.Request{Method: "exec", User: target.GuestUser, ExpectedBootID: boot, Environment: map[string]string{"SOMEWHERE_ROLE": "guest"}, Argv: []string{guestCompanion, "internal", "provision-base-data", filepath.Join(cache, "inputs"), "--plan", filepath.Join(cache, "plan"), "--sha256", approved, "--expected-boot-id", boot}}
		result, err := baseinputs.ExecuteData(ctx, connection, request, prepared, boot, loadPassword, cmd.ErrOrStderr())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Prepared local data for %s. Application verification and base publication remain pending.\n", result.Target.URLHost)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	command.Flags().StringVar(&approved, "sha256", "", "Approved data-plan SHA-256")
	command.Flags().StringVar(&inputs, "inputs", "", "Local captured build inputs")
	command.Flags().StringVar(&companion, "companion", "", "Checked Linux data companion")
	command.Flags().DurationVar(&timeout, "timeout", time.Hour, "Maximum transfer and data preparation time")
	for _, name := range []string{"sha256", "inputs", "companion"} {
		_ = command.MarkFlagRequired(name)
	}
	return command
}

func runtimeDataBoot(ctx context.Context, client *machined.Client, machine string) (string, error) {
	observations, err := client.ObserveMachines(ctx)
	if err != nil {
		return "", err
	}
	id := ""
	for _, item := range observations.Machines {
		if item.Machine.ID == machine && item.State == "running" && item.ControlReady {
			id = item.AttemptID
		}
	}
	launches, err := client.Launches(ctx)
	if err != nil {
		return "", err
	}
	for _, launch := range launches {
		if launch.ID == id && launch.MachineID == machine && launch.Stage == "running" && launch.Desired == "running" && launch.Process.GuestBootID != "" {
			return launch.Process.GuestBootID, nil
		}
	}
	return "", errors.New("data operation requires the current verified guest boot")
}
