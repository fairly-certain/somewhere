package baserefresh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/fairly-certain/somewhere/runtime/internal/gateway"
	"github.com/fairly-certain/somewhere/runtime/internal/gitmirror"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

type operator struct {
	*workspace
	client  *machined.Client
	home    string
	output  io.Writer
	verbose io.Writer
}

func (o *operator) close() { o.client.Close() }

// traceRequests prints each runtime request's duration, and each timed local
// step's, so a long stage is attributable from the output alone.
func (o *operator) traceRequests(output io.Writer) {
	o.verbose = output
	o.client.SetTrace(func(trace machined.RequestTrace) {
		outcome := ""
		if trace.Err != nil {
			outcome = " (refused)"
		}
		_, _ = fmt.Fprintf(output, "  runtime %s %s: %s%s\n", trace.Method, trace.Endpoint, roundDuration(trace.Took), outcome)
	})
}

// timed runs one local step and, under verbose output, prints its duration.
func (o *operator) timed(name string, effect func() error) error {
	started := time.Now()
	err := effect()
	if o.verbose != nil {
		_, _ = fmt.Fprintf(o.verbose, "  local %s: %s\n", name, roundDuration(time.Since(started)))
	}
	return err
}

// roundDuration keeps sub-second precision only for short durations.
func roundDuration(value time.Duration) time.Duration {
	if value < time.Second {
		return value.Round(time.Millisecond)
	}
	return value.Round(100 * time.Millisecond)
}

func (o *operator) request(stage string) string { return requestID(o.intent.ID, stage) }

func (o *operator) source(ctx context.Context) error {
	delivery, mirror := o.intent.Settings.delivery()
	checked, err := baseinputs.CaptureGitLab(ctx, gitmirror.DefaultStore(o.home, o.intent.Settings.GitLabURL), o.directory("inputs"), delivery, mirror)
	if err != nil {
		return err
	}
	o.progress.InputsSHA256 = checked.ManifestSHA256
	return nil
}

func (o *operator) storage(ctx context.Context) error {
	return o.step(ctx, "builder-storage", func() error {
		settings := o.intent.Settings
		b, err := o.client.CreateBuilderStorage(ctx, machined.BuilderStorageRequest{
			RequestID: o.request("builder-storage"), Profile: machined.ReusableBuilderProfile,
			ImagePolicy: runtimeimage.ReusableImagePolicy, Spec: settings.Builder, Data: settings.Data,
		})
		if err != nil {
			return err
		}
		o.progress.Builder = &b
		return nil
	})
}

func (o *operator) builder(ctx context.Context) (machined.BuilderStorage, error) {
	retained := o.progress.Builder
	if retained == nil {
		return machined.BuilderStorage{}, errors.New("retained refresh builder does not match its immutable operation")
	}
	items, err := o.client.BuilderStorages(ctx)
	if err != nil {
		return machined.BuilderStorage{}, err
	}
	for _, b := range items {
		if b.Request.RequestID != o.request("builder-storage") || int64(b.ActorUID) != int64(os.Getuid()) {
			continue
		}
		if b.Stage != "ready" || b.Layout == nil || b.Root == nil || retained.Root == nil || b.Request.Spec != o.intent.Settings.Builder || !slices.Equal(b.Request.Data, o.intent.Settings.Data) ||
			b.ID != retained.ID || b.Machine.ID != retained.Machine.ID || b.LayoutID != retained.LayoutID || b.Root.ID != retained.Root.ID || b.Root.GUID != retained.Root.GUID {
			return machined.BuilderStorage{}, errors.New("runtime builder no longer matches the original refresh receipt")
		}
		return b, nil
	}
	return machined.BuilderStorage{}, errors.New("original refresh builder is unavailable; no replacement was created")
}

func (o *operator) checkedCompanion() error {
	s := o.intent.Settings
	if err := updater.VerifyReleaseBinary(s.Companion, "linux-"+runtime.GOARCH); err != nil {
		return err
	}
	actual, err := companionDigest(s.Companion)
	if err != nil || actual != s.CompanionSHA256 {
		return errors.Join(errors.New("restore the original retained base-refresh companion before retrying"), err)
	}
	return nil
}

func (o *operator) ensureBuilderRunning(ctx context.Context, b machined.BuilderStorage) error {
	attempts, err := o.client.Launches(ctx)
	if err != nil {
		return err
	}
	key := o.request(fmt.Sprintf("builder-start-%d", o.progress.BuilderBootEpoch))
	terminal := false
	for _, attempt := range attempts {
		if attempt.MachineID != b.Machine.ID {
			continue
		}
		inactive := attempt.Stage == "stopped" || attempt.Stage == "exited" || attempt.Stage == "failed"
		if attempt.RequestID == key {
			if int64(attempt.ActorUID) != int64(os.Getuid()) {
				return errors.New("builder boot owner changed")
			}
			terminal = inactive
		} else if !inactive {
			return errors.New("another retained builder boot requires inspection before this refresh can continue")
		}
	}
	if terminal {
		if o.progress.BuilderBootEpoch == math.MaxUint32 {
			return errors.New("builder boot epoch exhausted")
		}
		o.progress.BuilderBootEpoch++
		if err := o.save(); err != nil {
			o.progress.BuilderBootEpoch--
			return err
		}
		key = o.request(fmt.Sprintf("builder-start-%d", o.progress.BuilderBootEpoch))
	}
	// The canonical cold owner independently requires positive native inactivity
	// before another attempt can activate. Unknown/transitional history keeps its
	// original request; an observation failure never advances this host epoch.
	_, err = o.client.StartMachine(ctx, b.Machine.ID, key)
	return err
}

func (o *operator) route(ctx context.Context) (gateway.Status, error) {
	settings := o.intent.Settings
	network, err := o.client.NetworkInventory(ctx)
	if err != nil || network.Topology == nil || network.Topology.Stage != "topology-ready" || network.Topology.Gateway != settings.Gateway.BridgeAddress {
		return gateway.Status{}, errors.Join(errors.New("restore the operation's original Forge gateway before retrying"), err)
	}
	service := gateway.New(runner.ExecRunner{}, settings.Gateway)
	status, err := service.StartFor(ctx, gateway.Requirements{Registry: true})
	return status, err
}

func (o *operator) build(ctx context.Context) error {
	b, err := o.builder(ctx)
	if err != nil {
		return err
	}
	if err := o.checkedCompanion(); err != nil {
		return err
	}
	if err := o.ensureBuilderRunning(ctx, b); err != nil {
		return err
	}
	if err := o.step(ctx, "build-plan", func() error {
		facts, err := o.client.PublicBuilderFacts(ctx, b.Machine.ID, b.LayoutID)
		if err != nil {
			return err
		}
		route, err := o.route(ctx)
		if err != nil {
			return err
		}
		network := &baseinputs.BuildNetwork{Mode: route.Mode}
		if route.Mode == gateway.ModeForward {
			if port := o.intent.Settings.Gateway.SocksPort; port < 1 || port > 65535 {
				return errors.New("retained SOCKS port is invalid")
			}
			network.SocksPort, network.RegistryAddress = uint16(o.intent.Settings.Gateway.SocksPort), route.RegistryAddress
		}
		if route.Mode != gateway.ModeForward && route.Mode != gateway.ModeDirect {
			return errors.New("restore private package access before preparing a base")
		}
		target := baseinputs.BuildTarget{MachineID: facts.MachineID, RootID: facts.RootID, RootGUID: facts.RootGUID, GuestUser: facts.GuestUser, GuestMachineID: facts.GuestMachineID, KernelRelease: facts.KernelRelease, URLHost: facts.URLHost, HostAlias: facts.HostAlias}
		return o.timed("build plan", func() error {
			prepared, err := baseinputs.PrepareBuild(ctx, o.directory("inputs"), o.progress.InputsSHA256, o.directory("build"), baseinputs.BuildRequest{Target: target, Platform: facts.Platform, CompanionSHA256: o.intent.Settings.CompanionSHA256, GuestSettings: o.intent.Settings.Guest, Network: network})
			if err != nil {
				return err
			}
			o.progress.BuildSHA256 = prepared.SHA256
			return nil
		})
	}); err != nil {
		return err
	}
	var approval basework.Inputs
	if err := o.timed("build approval", func() error {
		var err error
		approval, err = baseinputs.PrepareBuildWork(ctx, o.directory("inputs"), o.directory("build"), o.progress.BuildSHA256)
		return err
	}); err != nil {
		return err
	}
	prepared, err := baseinputs.LoadBuild(ctx, o.directory("build"), o.progress.BuildSHA256)
	if err != nil {
		return err
	}
	if err := o.restoreBuildRoute(ctx, prepared.Plan); err != nil {
		return err
	}
	work, err := o.client.ReservePublicBuild(ctx, machined.PublicBuildRequest{RequestID: o.request("public-build"), MachineID: b.Machine.ID, StorageLayoutID: b.LayoutID, Inputs: approval})
	if err != nil {
		return err
	}
	o.progress.BuildID = work.ID
	if err := o.save(); err != nil {
		return err
	}
	if work.Stage == "ready" {
		return nil
	}
	if _, err := o.client.PinPublicBuild(ctx, work.ID); err != nil {
		return err
	}
	files, err := o.client.PublicBuildFiles(ctx, work.ID)
	if err != nil || len(files) != len(work.Review.Files) {
		return errors.Join(errors.New("public build file inventory changed"), err)
	}
	for i, file := range work.Review.Files {
		if files[i].AttemptID != "" {
			continue
		}
		var source string
		if name, ok := strings.CutPrefix(file.Name, "inputs/"); ok {
			source = filepath.Join(o.directory("inputs"), name)
		} else if name, ok := strings.CutPrefix(file.Name, "plan/"); ok {
			source = filepath.Join(o.directory("build"), name)
		} else {
			return fmt.Errorf("unknown public build file %q", file.Name)
		}
		if _, err := o.client.TransferPublicBuildFile(ctx, work, i, source); err != nil {
			return err
		}
	}
	_, err = o.client.RunPublicBuild(ctx, work.ID)
	return err
}

func (o *operator) restoreBuildRoute(ctx context.Context, plan baseinputs.BuildPlan) error {
	proxy := ""
	if route := plan.Spec.Network; route != nil && route.Mode == gateway.ModeForward {
		if _, err := o.route(ctx); err != nil {
			return err
		}
		proxy = "socks5://" + net.JoinHostPort(plan.Spec.Target.HostAlias, strconv.Itoa(int(route.SocksPort)))
	}
	service := gateway.New(runner.ExecRunner{}, o.intent.Settings.Gateway)
	if err := service.HTTPProbe(ctx, plan.Spec.GuestSettings["network.proget_probe_url"], proxy); err != nil {
		return errors.New("restore the original approved package route before resuming this base build") //nolint:gocritic // debt(cause): drops the package route HTTP probe error
	}
	return nil
}
