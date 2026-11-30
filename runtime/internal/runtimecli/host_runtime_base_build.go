package runtimecli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeProvisionBaseBuild(options *globalOptions) *cobra.Command {
	var socket, approved, inputs, companion string
	var timeout time.Duration
	command := &cobra.Command{Use: "provision-base-build PLAN", Short: "Provision a protected guest from its approved build plan", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		if timeout <= 0 {
			return errors.New("base build timeout must be positive")
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
		defer cancel()
		prepared, err := baseinputs.LoadBuild(ctx, args[0], approved)
		if err != nil {
			return err
		}
		client := machined.NewClient(socket)
		defer client.Close()
		item, err := provisionRuntimeBaseBuild(ctx, client, prepared, args[0], inputs, companion, cmd.ErrOrStderr())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Provisioned %s. Database preparation remains pending. Guest log: %s\n", item.Target.URLHost, item.Log)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	command.Flags().StringVar(&approved, "sha256", "", "Approved build-plan SHA-256")
	command.Flags().StringVar(&inputs, "inputs", "", "Local captured input directory")
	command.Flags().StringVar(&companion, "companion", "", "Checked Linux Forge companion")
	command.Flags().DurationVar(&timeout, "timeout", 90*time.Minute, "Maximum transfer and provisioning time")
	for _, name := range []string{"sha256", "inputs", "companion"} {
		_ = command.MarkFlagRequired(name)
	}
	return command
}

func provisionRuntimeBaseBuild(ctx context.Context, client *machined.Client, prepared baseinputs.PreparedBuild, directory, inputs, companion string, progress io.Writer) (baseinputs.BuildResult, error) {
	plan := prepared.Plan
	target, platform, err := runtimeBuildTarget(ctx, client, plan.Spec.Target.MachineID)
	if err != nil {
		return baseinputs.BuildResult{}, err
	}
	if target != plan.Spec.Target || platform != plan.Spec.Platform {
		return baseinputs.BuildResult{}, errors.New("protected builder no longer matches the approved build target")
	}
	if err := checkRuntimeBuildNetwork(ctx, plan); err != nil {
		return baseinputs.BuildResult{}, err
	}
	if err := checkGuestBuildNetwork(ctx, client, plan); err != nil {
		return baseinputs.BuildResult{}, err
	}
	if err := updater.VerifyReleaseBinary(companion, platform); err != nil {
		return baseinputs.BuildResult{}, err
	}
	digest, err := companionDigest(companion)
	if err != nil || digest != plan.Spec.CompanionSHA256 {
		return baseinputs.BuildResult{}, errors.New("companion differs from the approved build")
	}
	if _, err := baseinputs.Verify(ctx, inputs, plan.InputsSHA256); err != nil {
		return baseinputs.BuildResult{}, err
	}
	cache := filepath.Join("/home", target.GuestUser, ".cache", "somewhere", "base-builds", prepared.SHA256)
	for _, tree := range []struct{ local, guest string }{{inputs, "inputs"}, {directory, "plan"}} {
		if err := client.PushDirectory(ctx, target.MachineID, tree.local, filepath.Join(cache, tree.guest)); err != nil {
			return baseinputs.BuildResult{}, err
		}
	}
	guestCompanion := filepath.Join(cache, "forge")
	if err := client.PushFile(ctx, target.MachineID, companion, guestCompanion, 0o500); err != nil {
		return baseinputs.BuildResult{}, err
	}
	if digest, err := companionDigest(companion); err != nil || digest != plan.Spec.CompanionSHA256 {
		return baseinputs.BuildResult{}, errors.New("companion changed during delivery")
	}
	connection, err := client.OpenGuestControl(ctx, target.MachineID)
	if err != nil {
		return baseinputs.BuildResult{}, err
	}
	var response bytes.Buffer
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", User: target.GuestUser, Environment: map[string]string{"SOMEWHERE_ROLE": "guest"}, Argv: []string{guestCompanion, "internal", "provision-base-build", filepath.Join(cache, "inputs"), "--plan", filepath.Join(cache, "plan"), "--sha256", prepared.SHA256}}, guestcontrol.Streams{Output: &response, Error: progress})
	if err != nil {
		return baseinputs.BuildResult{}, err
	}
	if result.ExitCode != 0 {
		return baseinputs.BuildResult{}, fmt.Errorf("guest base build exited with status %d", result.ExitCode)
	}
	var receipt baseinputs.BuildResult
	if err := json.Unmarshal(response.Bytes(), &receipt); err != nil {
		return baseinputs.BuildResult{}, err
	}
	if receipt.Schema != 1 || receipt.PlanSHA256 != prepared.SHA256 || receipt.InputsSHA256 != plan.InputsSHA256 || receipt.CompanionSHA256 != digest || receipt.Target != target || receipt.DatabasePolicy != "defer" || receipt.CompletedAt.IsZero() || receipt.CompletedAt.Before(receipt.StartedAt) {
		return baseinputs.BuildResult{}, errors.New("guest returned a result for another build")
	}
	return receipt, nil
}

func newRuntimePrepareBaseBuild(options *globalOptions) *cobra.Command {
	var socket, machine, directory, approved, companion string
	command := &cobra.Command{Use: "prepare-base-build INPUTS", Short: "Freeze exact guest settings and code inputs for an existing protected builder", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		target, platform, err := runtimeBuildTarget(cmd.Context(), client, machine)
		if err != nil {
			return err
		}
		if err := updater.VerifyReleaseBinary(companion, platform); err != nil {
			return err
		}
		digest, err := companionDigest(companion)
		if err != nil {
			return err
		}
		inputs, err := filepath.Abs(args[0])
		if err != nil {
			return err
		}
		destination, err := filepath.Abs(directory)
		if err != nil {
			return err
		}
		route, err := runtimeBuildNetwork(cmd.Context(), client, options.config, target)
		if err != nil {
			return err
		}
		if err := checkGuestBuildNetwork(cmd.Context(), client, baseinputs.BuildPlan{Spec: baseinputs.BuildRequest{Target: target, Network: route, GuestSettings: options.config.Guest().Applied()}}); err != nil {
			return err
		}
		item, err := baseinputs.PrepareBuild(cmd.Context(), inputs, approved, destination, baseinputs.BuildRequest{Target: target, Platform: platform, CompanionSHA256: digest, GuestSettings: options.config.Guest().Applied(), Network: route})
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Prepared base build %s for %s. Provisioning remains pending.\n", item.SHA256, target.URLHost)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	command.Flags().StringVar(&machine, "machine", "", "Existing protected builder ID")
	command.Flags().StringVar(&directory, "directory", "", "Private build-plan directory")
	command.Flags().StringVar(&approved, "inputs-sha256", "", "Approved input manifest SHA-256")
	command.Flags().StringVar(&companion, "companion", "", "Checked Linux Forge companion")
	for _, name := range []string{"machine", "directory", "inputs-sha256", "companion"} {
		_ = command.MarkFlagRequired(name)
	}
	return command
}

func runtimeBuildTarget(ctx context.Context, client *machined.Client, id string) (baseinputs.BuildTarget, string, error) {
	items, err := client.ObserveMachines(ctx)
	if err != nil {
		return baseinputs.BuildTarget{}, "", err
	}
	for _, item := range items.Machines {
		if item.Machine.ID != id {
			continue
		}
		if item.Machine.Spec.Purpose != machined.BaseBuilderPurpose || int64(item.Machine.OwnerUID) != int64(os.Getuid()) || item.RootDisk == nil || item.RootDisk.Stage != "ready" || item.State != "running" || !item.ControlReady {
			return baseinputs.BuildTarget{}, "", errors.New("base build requires an owned running protected builder with a ready root and guest control")
		}
		network, err := client.NetworkInventory(ctx)
		if err != nil {
			return baseinputs.BuildTarget{}, "", err
		}
		if network.Topology == nil || network.Resolver == nil || network.Topology.Stage != "topology-ready" || network.Resolver.Stage != "ready" || network.Resolver.Plan.NetworkID != network.Topology.ID || network.Resolver.Plan.Gateway != network.Topology.Gateway {
			return baseinputs.BuildTarget{}, "", errors.New("base build requires the retained ready Forge network and resolver")
		}
		connection, err := client.OpenGuestControl(ctx, id)
		if err != nil {
			return baseinputs.BuildTarget{}, "", err
		}
		var identity bytes.Buffer
		result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", User: item.Machine.GuestUser, Argv: []string{"/usr/bin/cat", "/etc/machine-id"}}, guestcontrol.Streams{Output: &identity})
		if err != nil || result.ExitCode != 0 {
			return baseinputs.BuildTarget{}, "", errors.New("cannot bind the selected builder's guest identity")
		}
		return baseinputs.BuildTarget{MachineID: id, RootID: item.RootDisk.ID, RootGUID: item.RootDisk.GUID, GuestUser: item.Machine.GuestUser, GuestMachineID: strings.TrimSpace(identity.String()), KernelRelease: item.Machine.KernelRelease, URLHost: item.Machine.Spec.Name + "." + network.Resolver.Plan.Domain, HostAlias: network.Topology.Gateway}, "linux-" + item.Machine.Architecture, nil
	}
	return baseinputs.BuildTarget{}, "", machined.ErrMachineNotFound
}

func companionDigest(name string) (string, error) {
	file, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
