//go:build linux

package baseinputs

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/runtime/internal/temporaryaccess"
)

func provisionPackData(ctx context.Context, inputs, home string, prepared PreparedData, boot string, input io.Reader, output io.Writer, workLease *os.File) error {
	plan := prepared.Plan
	build := plan.Build.Plan
	if err := ValidateDataExecution(prepared); err != nil {
		return err
	}
	if os.Geteuid() != 1000 || os.Getegid() != 1000 || workLease == nil || build.Spec.Platform != "linux-"+runtime.GOARCH {
		return errors.New("base pack data requires the protected guest account and work lease")
	}
	if err := checkPackDataIdentity(plan, boot); err != nil {
		return err
	}
	if err := temporaryaccess.ProtectProcess(); err != nil {
		return err
	}
	stack := filepath.Join(home, "stack")
	metadata, err := privateDirectory(filepath.Join(stack, materializedMetadata))
	if err != nil {
		return err
	}
	defer func() { _ = metadata.Close() }()
	lease, err := lock(ctx, metadata, "build.lock")
	if err != nil {
		return err
	}
	defer func() { _ = lease.Close() }()
	cfg, err := packDataPreflight(ctx, inputs, home, prepared, metadata)
	if err != nil {
		return err
	}
	program, err := verifiedPackWorker(ctx, metadata, build.Spec.Pack.GuestSHA256)
	if err != nil {
		return err
	}
	defer func() { _ = program.Close() }()
	commands := dataRunner{home: home, user: build.Spec.Target.GuestUser, lease: lease, workLease: workLease}
	if err := startLocalPostgres(ctx, commands, cfg.Database.LocalPort, PostgresStartWait, PostgresReadyWait); err != nil {
		return err
	}
	worker := packDataWorker{program: program, home: home, user: build.Spec.Target.GuestUser, lease: lease}
	request := newPackDataRequest(cfg, prepared, stack)
	if err := retainPackDataIntent(ctx, prepared, metadata, worker, request, workLease); err != nil {
		return err
	}
	return runPackData(ctx, prepared, boot, input, output, metadata, worker, request, workLease)
}

func checkPackDataIdentity(plan DataPlan, boot string) error {
	target := plan.Build.Plan.Spec.Target
	for _, file := range []struct{ path, expected string }{
		{"/etc/machine-id", target.GuestMachineID},
		{"/proc/sys/kernel/osrelease", target.KernelRelease},
		{"/proc/sys/kernel/random/boot_id", boot},
	} {
		text, err := os.ReadFile(file.path) // #nosec G304 -- fixed guest identity observations.
		if err != nil || file.expected == "" || strings.TrimSpace(string(text)) != file.expected {
			return errors.New("base pack data belongs to another guest identity, kernel or boot")
		}
	}
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil || sum(self) != plan.CompanionSHA256 {
		return errors.New("base pack data companion differs from its approval")
	}
	swaps, err := os.ReadFile("/proc/swaps")
	if err != nil || strings.Contains(strings.TrimSpace(string(swaps)), "\n") {
		return errors.New("temporary database access requires guest swap to be absent")
	}
	return nil
}

func packDataPreflight(ctx context.Context, inputs, home string, prepared PreparedData, metadata *os.Root) (config.Config, error) {
	plan := prepared.Plan
	build := plan.Build.Plan
	if _, err := VerifyMaterialized(ctx, inputs, build.InputsSHA256, filepath.Join(home, "stack")); err != nil {
		return config.Config{}, fmt.Errorf("approved repositories changed before data preparation: %w", err)
	}
	for _, file := range []struct{ name, expected string }{
		{"build-result.json", plan.BuildResultSHA256},
		{buildPlanName, plan.Build.SHA256},
	} {
		value, err := readSmall(metadata, file.name)
		if err != nil || sum(value) != file.expected {
			return config.Config{}, errors.New("completed build metadata differs from the data approval")
		}
	}
	cfg, err := buildConfiguration(build)
	if err != nil {
		return config.Config{}, err
	}
	public, err := os.ReadFile(config.GlobalPath(home))
	if err != nil || !bytes.Equal(public, cfg.Guest().Document()) {
		return config.Config{}, errors.New("installed public configuration differs from the data approval")
	}
	companion := filepath.Join(home, ".local", "bin", "forge")
	value, err := os.ReadFile(companion)
	if err != nil || sum(value) != build.Spec.CompanionSHA256 {
		return config.Config{}, errors.New("installed build companion differs from the data approval")
	}
	versions, err := probeBuildToolchain(ctx, cfg, home, buildEnvironment(cfg, home, build.Spec.Target.GuestUser, inputs, companion, build))
	if err != nil || checkRecordedBuildVersions(cfg, versions) != nil {
		return config.Config{}, errors.New("installed toolchain changed before data preparation")
	}
	return cfg, nil
}

func retainPackDataIntent(ctx context.Context, prepared PreparedData, metadata *os.Root, worker packDataWorker, request packDataRequest, workLease *os.File) error {
	for _, name := range []string{"data-intent.json", "data-result.json"} {
		if err := clearPending(metadata, name); err != nil {
			return err
		}
	}
	if current, err := readSmall(metadata, "data-intent.json"); err == nil {
		expected, err := canonicalPlan(prepared)
		if err != nil || !bytes.Equal(current, expected) {
			return errors.New("builder retains another data intent")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	status, err := worker.call(ctx, "exists", request, nil, workLease)
	if err != nil {
		return err
	}
	if status.Exists == nil || status.Marker == nil || *status.Exists || *status.Marker {
		return errors.New("data preparation refuses an existing unowned application database or slice marker")
	}
	return saveJSON(metadata, "data-intent.json", prepared)
}

func runPackData(ctx context.Context, prepared PreparedData, boot string, input io.Reader, output io.Writer, metadata *os.Root, worker packDataWorker, request packDataRequest, workLease *os.File) error {
	emit := func(kind, phase string, result *DataResult, receipt []byte) error {
		return json.NewEncoder(output).Encode(dataEvent{Kind: kind, PlanSHA256: prepared.SHA256, GuestBootID: boot, Phase: phase, Result: result, Receipt: receipt})
	}
	if current, err := readSmall(metadata, "data-result.json"); err == nil {
		var result DataResult
		if decode(current, &result) != nil || checkDataResult(prepared, result) != nil {
			return errors.New("retained data result differs from the approved operation")
		}
		request.Fetch = &result.Fetch
		got, err := worker.call(ctx, "verify", request, nil, nil)
		if err != nil || got.LocalVersion != result.LocalVersion {
			return errors.New("retained local data no longer matches the completed receipt")
		}
		return emit("result", "", &result, current)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	started := time.Now().UTC()
	if err := emit("ready", "", nil, nil); err != nil {
		return err
	}
	secret, err := io.ReadAll(io.LimitReader(input, 4101))
	defer clear(secret)
	if err != nil || len(secret) < 5 || len(secret) > 4100 || int(binary.BigEndian.Uint32(secret[:4])) != len(secret)-4 || bytes.IndexByte(secret[4:], 0) >= 0 {
		return errors.New("invalid temporary database access envelope")
	}
	if err := emit("phase", "fetch", nil, nil); err != nil {
		return err
	}
	reply, err := worker.call(ctx, "prepare", request, secret, workLease)
	if err != nil {
		return err
	}
	if reply.Fetch == nil {
		return errors.New("base pack returned no verified database slice")
	}
	result := DataResult{
		Schema: 2, PlanSHA256: prepared.SHA256, Target: prepared.Plan.Build.Plan.Spec.Target, GuestBootID: boot,
		StartedAt: started, CompletedAt: time.Now().UTC(), SchemaSHA256: reply.SchemaSHA256, SchemaNamespaces: reply.SchemaNamespaces,
		SourceVersion: reply.SourceVersion, LocalVersion: reply.LocalVersion, Fetch: *reply.Fetch,
	}
	if err := checkDataResult(prepared, result); err != nil {
		return err
	}
	receipt, err := saveJSONBytes(metadata, "data-result.json", result)
	if err != nil {
		return err
	}
	return emit("result", "", &result, receipt)
}
