package runtimecli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/hostprereq"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/fairly-certain/somewhere/runtime/internal/onboarding"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

// SetupStep describes one host setup step owned by the local runtime setup command.
type SetupStep struct {
	ID       string
	Needs    []string
	Options  []string
	Required []string
	Shared   bool
}

// SetupRequest is one approved host setup step and its terminal streams.
type SetupRequest struct {
	Step     string
	Options  map[string]string
	In       io.Reader
	Out, Err io.Writer
}

var firecrackerStepSpecs = map[string]SetupStep{
	"prerequisites": {},
	"bootstrap":     {},
	"storage":       {Options: []string{"capacity-gib", "state-quota-gib"}},
	"artifacts":     {Options: []string{"image-directory", "kernel-directory", "vmm-directory"}},
	"network":       {Options: []string{"subnet", "mtu"}},
	"seed":          {Shared: true, Needs: []string{"storage", "artifacts", "network"}, Required: []string{"refresh-db"}},
}

// FirecrackerSetupSteps returns the Firecracker host setup steps in the
// onboarding checklist's order.
func FirecrackerSetupSteps() []SetupStep {
	var out []SetupStep
	for _, item := range onboarding.Steps("firecracker") {
		step, ok := firecrackerStepSpecs[item.ID]
		if !ok {
			step.Shared = true
		}
		step.ID = item.ID
		out = append(out, step)
	}
	return out
}

// installFirecrackerRuntime reviews, or with apply installs, the pinned host
// management service using the embedded installer script.
func installFirecrackerRuntime(ctx context.Context, process runner.Runner, binary string, apply bool, username string, terminal SetupRequest) error {
	directory, err := os.MkdirTemp("", "forge-runtime-install-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	script := filepath.Join(directory, "install-runtime-linux.sh")
	if err := os.WriteFile(script, assets.HostRuntimeInstaller, 0o600); err != nil { //nolint:forbidigo // ok(files): stages the runtime installer script to run
		return err
	}
	args := []string{script, "--forge", binary}
	if apply {
		args = append(args, "--apply")
	}
	if username != "" {
		args = append(args, "--user", username)
	}
	_, err = process.Run(ctx, runner.Command{Name: "bash", Args: args, Stdin: terminal.In, Stdout: terminal.Out, Stderr: terminal.Err})
	return err
}

type firecrackerSetupOptions struct {
	storage            machined.StorageRequest
	network            machined.NetworkRequest
	image, kernel, vmm string
}

func readFirecrackerSetupOptions(given map[string]string) (firecrackerSetupOptions, error) {
	var q firecrackerSetupOptions
	for name, target := range map[string]*uint32{
		"capacity-gib":    &q.storage.CapacityGiB,
		"state-quota-gib": &q.storage.StateQuotaGiB,
		"mtu":             &q.network.MTU,
	} {
		value, ok := given[name]
		if !ok {
			continue
		}
		parsed, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return q, fmt.Errorf("--%s: %w", name, err)
		}
		*target = uint32(parsed)
	}
	q.network.Subnet = given["subnet"]
	q.image = given["image-directory"]
	q.kernel = given["kernel-directory"]
	q.vmm = given["vmm-directory"]
	return q, nil
}

func prepareFirecrackerHost(ctx context.Context, process runner.Runner, binary string, cfg config.Config, request SetupRequest) error {
	switch request.Step {
	case "prerequisites":
		return hostprereq.Run(ctx, process, true, false, request.In, request.Out, request.Err)
	case "bootstrap":
		if cfg.Firecracker.Socket != "" && cfg.Firecracker.Socket != machined.DefaultSocket {
			return fmt.Errorf("the pinned installer exposes %s; review custom service setup before applying bootstrap for socket %s", machined.DefaultSocket, cfg.Firecracker.Socket)
		}
		return installFirecrackerRuntime(ctx, process, binary, true, "", request)
	case "storage", "artifacts", "network":
		opts, err := readFirecrackerSetupOptions(request.Options)
		if err != nil {
			return err
		}
		return opts.apply(ctx, cfg, request.Step)
	}
	return clierror.New("SW_HOST_SETUP_UNSUPPORTED", "unsupported Firecracker host setup step "+request.Step)
}

func (q firecrackerSetupOptions) apply(ctx context.Context, cfg config.Config, step string) error {
	client := machined.NewClient(cfg.Firecracker.Socket)
	defer client.Close()
	switch step {
	case "storage":
		if q.storage.CapacityGiB == 0 || q.storage.StateQuotaGiB == 0 {
			return errors.New("review storage capacity, then specify --capacity-gib and --state-quota-gib explicitly")
		}
		_, err := client.InitialiseStorage(ctx, q.storage)
		return err
	case "network":
		plan, err := client.NetworkPlan(ctx, q.network)
		if err != nil {
			return err
		}
		if cfg.Firecracker.HostAddress == "" || plan.Gateway != cfg.Firecracker.HostAddress {
			return fmt.Errorf("review runtime network plan and configure firecracker.host_address to its gateway %s before applying", plan.Gateway)
		}
		if _, err = client.InitialiseNetwork(ctx, plan.Spec); err != nil {
			return err
		}
		if _, err = client.EnsureNetworkService(ctx); err != nil {
			return err
		}
		if _, err = client.EnsureNetworkFirewall(ctx); err != nil {
			return err
		}
		_, err = client.EnsureNetworkResolver(ctx)
		return err
	default:
		items := []struct {
			kind              runtimeimage.Kind
			directory, digest string
		}{
			{runtimeimage.ImageKind, q.image, cfg.Firecracker.Base.ImageSHA256},
			{runtimeimage.KernelKind, q.kernel, cfg.Firecracker.Base.KernelSHA256},
			{runtimeimage.VMMKind, q.vmm, cfg.Firecracker.Base.VMMSHA256},
		}
		for _, item := range items {
			if item.directory == "" || item.digest == "" {
				return errors.New("artifact setup needs three directories and all configured firecracker.base manifest digests")
			}
			bundle, err := runtimeimage.ReadBundle(item.directory, item.kind)
			if err != nil {
				return err
			}
			d := bundle.Description()
			if d.ManifestSHA256 != item.digest || d.Architecture != runtime.GOARCH {
				return fmt.Errorf("%s directory differs from the configured manifest or host architecture", item.kind)
			}
		}
		for _, item := range items {
			if _, err := client.ImportArtifact(ctx, item.kind, item.directory, item.digest); err != nil {
				return err
			}
		}
		return nil
	}
}
