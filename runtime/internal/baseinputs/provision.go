package baseinputs

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/guestfiles"

	"golang.org/x/sys/unix"
)

// BuildResult records completed recipe execution and critical tool versions.
// It is not prepared-database evidence or permission to publish a base head.
type BuildResult struct {
	Schema              int               `json:"schema" yaml:"schema"`
	PlanSHA256          string            `json:"plan_sha256" yaml:"plan_sha256"`
	InputsSHA256        string            `json:"inputs_sha256" yaml:"inputs_sha256"`
	CompanionSHA256     string            `json:"companion_sha256" yaml:"companion_sha256"`
	ConfigurationSHA256 string            `json:"configuration_sha256" yaml:"configuration_sha256"`
	Target              BuildTarget       `json:"target" yaml:"target"`
	GuestBootID         string            `json:"guest_boot_id" yaml:"guest_boot_id"`
	StartedAt           time.Time         `json:"started_at" yaml:"started_at"`
	CompletedAt         time.Time         `json:"completed_at" yaml:"completed_at"`
	Log                 string            `json:"log" yaml:"log"`
	Versions            map[string]string `json:"versions" yaml:"versions"`
	DatabasePolicy      string            `json:"database_policy" yaml:"database_policy"`
}

// ProvisionBuild executes only inside the plan's guest, under its ordinary
// account, with no ambient credential environment or inherited host settings.
func ProvisionBuild(ctx context.Context, inputs, directory, approved string, progress io.Writer) (BuildResult, error) {
	result, _, err := provisionBuild(ctx, inputs, directory, approved, progress, nil)
	return result, err
}

func provisionBuild(ctx context.Context, inputs, directory, approved string, progress io.Writer, workLease *os.File) (BuildResult, []byte, error) {
	phase := newPhaseClock(progress)
	prepared, err := LoadBuild(ctx, directory, approved)
	if err != nil {
		return BuildResult{}, nil, err
	}
	plan := prepared.Plan
	if runtime.GOOS != "linux" || plan.Spec.Platform != runtime.GOOS+"-"+runtime.GOARCH || role.Current() != role.Guest {
		return BuildResult{}, nil, errors.New("base provisioning requires the selected Linux guest")
	}
	account, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	if err != nil {
		return BuildResult{}, nil, err
	}
	identity, err := os.ReadFile("/etc/machine-id")
	if err != nil || account.Username != plan.Spec.Target.GuestUser || strings.TrimSpace(string(identity)) != plan.Spec.Target.GuestMachineID {
		return BuildResult{}, nil, errors.New("base build belongs to another guest identity or account")
	}
	kernel, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil || strings.TrimSpace(string(kernel)) != plan.Spec.Target.KernelRelease {
		return BuildResult{}, nil, errors.New("base build belongs to another guest kernel")
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return BuildResult{}, nil, err
	}
	defer func() { _ = self.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, self); err != nil {
		return BuildResult{}, nil, err
	}
	if hex.EncodeToString(hash.Sum(nil)) != plan.Spec.CompanionSHA256 {
		return BuildResult{}, nil, errors.New("running companion differs from the approved build")
	}
	checked, err := Verify(ctx, inputs, plan.InputsSHA256)
	if err != nil {
		return BuildResult{}, nil, err
	}
	if err := checkBuildRecipe(checked); err != nil {
		return BuildResult{}, nil, err
	}
	if !sameProvisionPack(checked.Plan.Pack, plan.Spec.Pack) {
		return BuildResult{}, nil, errors.New("approved build selects another base provisioning pack")
	}
	if plan.Spec.Pack != nil && workLease == nil {
		return BuildResult{}, nil, errors.New("external base provisioning requires reviewed public build work")
	}
	if err := CheckMirrorHost(checked.Plan, plan.Spec.Target.HostAlias); err != nil {
		return BuildResult{}, nil, err
	}
	phase.done("verify companion and inputs")
	target := filepath.Join(account.HomeDir, "stack")
	if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
		if _, err := Materialize(ctx, inputs, plan.InputsSHA256, target); err != nil {
			return BuildResult{}, nil, err
		}
	} else if err != nil {
		return BuildResult{}, nil, err
	} else if _, err := VerifyMaterialized(ctx, inputs, plan.InputsSHA256, target); err != nil {
		return BuildResult{}, nil, err
	}
	phase.done("materialize stack")
	metadata, err := privateDirectory(filepath.Join(target, materializedMetadata))
	if err != nil {
		return BuildResult{}, nil, err
	}
	defer func() { _ = metadata.Close() }()
	lease, err := lock(ctx, metadata, "build.lock")
	if err != nil {
		return BuildResult{}, nil, err
	}
	defer func() { _ = lease.Close() }()
	phase.done("take build.lock")
	for _, name := range []string{buildPlanName, "build-result.json"} {
		if err := clearPending(metadata, name); err != nil {
			return BuildResult{}, nil, err
		}
	}
	if current, err := readSmall(metadata, buildPlanName); err == nil {
		if sum(current) != prepared.SHA256 {
			return BuildResult{}, nil, errors.New("builder retains a different approved build; inspect it before retrying")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return BuildResult{}, nil, err
	} else if err := saveJSON(metadata, buildPlanName, plan); err != nil {
		return BuildResult{}, nil, err
	}
	cfg, err := buildConfiguration(plan)
	if err != nil {
		return BuildResult{}, nil, err
	}
	document := cfg.Guest().Document()
	var retained *BuildResult
	var retainedBytes []byte
	if data, err := readSmall(metadata, "build-result.json"); err == nil {
		retainedBytes = data
		retained = new(BuildResult)
		if err := decode(data, retained); err != nil {
			return BuildResult{}, nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return BuildResult{}, nil, err
	}
	if retained != nil {
		current, err := os.ReadFile(config.GlobalPath(account.HomeDir))
		if err != nil || !bytes.Equal(current, document) {
			return BuildResult{}, nil, errors.New("retained build configuration changed")
		}
		current, err = os.ReadFile(filepath.Join(account.HomeDir, ".local", "bin", "forge"))
		if err != nil || sum(current) != plan.Spec.CompanionSHA256 {
			return BuildResult{}, nil, errors.New("retained build companion changed")
		}
	} else {
		if err := installBuildBytes(ctx, account.HomeDir, config.GlobalPath(account.HomeDir), document, 0o400); err != nil {
			return BuildResult{}, nil, err
		}
		if _, err := self.Seek(0, io.SeekStart); err != nil {
			return BuildResult{}, nil, err
		}
		info, err := self.Stat()
		if err != nil {
			return BuildResult{}, nil, err
		}
		companion := filepath.Join(account.HomeDir, ".local", "bin", "forge")
		if err := guestfiles.Receive(ctx, account.HomeDir, companion, guestfiles.Metadata{Size: info.Size(), SHA256: plan.Spec.CompanionSHA256, Mode: 0o755}, self); err != nil {
			return BuildResult{}, nil, err
		}
	}
	phase.done("install configuration and companion")
	companion := filepath.Join(account.HomeDir, ".local", "bin", "forge")
	env := buildEnvironment(cfg, account.HomeDir, account.Username, inputs, companion, plan)
	if retained != nil {
		result := *retained
		versions, err := probeBuildToolchain(ctx, cfg, account.HomeDir, env)
		if err != nil || result.Schema != 1 || result.PlanSHA256 != prepared.SHA256 || result.InputsSHA256 != plan.InputsSHA256 || result.CompanionSHA256 != plan.Spec.CompanionSHA256 || !reflect.DeepEqual(result.Target, plan.Spec.Target) || result.DatabasePolicy != "defer" || result.CompletedAt.Before(result.StartedAt) || result.ConfigurationSHA256 != sum(document) || !reflect.DeepEqual(result.Versions, versions) {
			return BuildResult{}, nil, errors.New("retained build result no longer matches the approved builder")
		}
		phase.done("probe toolchain for the retained result")
		return result, retainedBytes, nil
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return BuildResult{}, nil, err
	}
	result := BuildResult{Schema: 1, PlanSHA256: prepared.SHA256, InputsSHA256: plan.InputsSHA256, CompanionSHA256: plan.Spec.CompanionSHA256, ConfigurationSHA256: sum(document), Target: plan.Spec.Target, GuestBootID: strings.TrimSpace(string(boot)), StartedAt: time.Now().UTC(), DatabasePolicy: "defer"}
	name := "build-" + rand.Text() + ".log"
	log, err := metadata.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return BuildResult{}, nil, err
	}
	defer func() { _ = log.Close() }()
	result.Log = filepath.Join(target, materializedMetadata, name)
	stream := io.Writer(log)
	if progress != nil {
		stream = io.MultiWriter(log, progress)
	}
	// Stay in the guest control command's process group. The generic runner
	// creates another group, which would escape cancellation of that stream.
	// The base phase: everything a base holds and nothing a ticket adds.
	provisionCtx, cancelProvision := context.WithTimeout(ctx, ProvisionWait)
	defer cancelProvision()
	command := exec.CommandContext(provisionCtx, "/bin/bash", filepath.Join(target, materializedMetadata, "provision", "guest", "provision.sh"), BuildPhase) //nolint:forbidigo // debt(process): runs the guest provision.sh build phase
	command.Dir, command.Stdout, command.Stderr = account.HomeDir, stream, stream
	command.WaitDelay = runner.WaitDelay
	if workLease != nil {
		command.ExtraFiles = []*os.File{workLease}
	}
	for key, value := range env {
		command.Env = append(command.Env, key+"="+value)
	}
	runErr := command.Run()
	if runErr != nil && ctx.Err() == nil && errors.Is(provisionCtx.Err(), context.DeadlineExceeded) {
		runErr = &WaitError{What: "provision.sh " + BuildPhase, Waited: ProvisionWait}
	}
	phase.done("provision.sh " + BuildPhase)
	if err := errors.Join(runErr, log.Sync(), syncRoot(metadata)); err != nil {
		return BuildResult{}, nil, fmt.Errorf("base provisioning failed; retained log %s: %w", result.Log, err)
	}
	if _, err := VerifyMaterialized(ctx, inputs, plan.InputsSHA256, target); err != nil {
		return BuildResult{}, nil, err
	}
	phase.done("verify stack")
	versions, err := probeBuildToolchain(ctx, cfg, account.HomeDir, env)
	if err != nil {
		return BuildResult{}, nil, err
	}
	phase.done("probe toolchain")
	result.Versions, result.CompletedAt = versions, time.Now().UTC()
	receipt, err := saveJSONBytes(metadata, "build-result.json", result)
	if err != nil {
		return BuildResult{}, nil, err
	}
	return result, receipt, nil
}

// BuildPhase is the provision.sh phase a public base build runs.
const BuildPhase = "base"

// buildContainerImages keeps the public builder's container stores empty: the runtime's
// empty-container-stores-v2 sealing policy refuses any image until it accepts an
// allow-list of the pinned digests (toolchains.json, stack.ContainerImages).
const buildContainerImages = "skip"

func buildEnvironment(cfg config.Config, home, username, inputs, companion string, plan BuildPlan) map[string]string {
	env := cfg.Guest().Environment()
	for key, value := range map[string]string{
		"HOME": home, "USER": username, "LOGNAME": username, "SHELL": "/bin/bash", "LANG": "C.UTF-8", "PATH": filepath.Join(home, ".local", "bin") + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"SOMEWHERE_ROLE": "guest", "SOMEWHERE_BACKEND": "firecracker", "SOMEWHERE_GUEST_USER": username, "SOMEWHERE_HOST_HOME": "", "SOMEWHERE_MAC_HOME": "", "SOMEWHERE_HOST_APPS": "", "SOMEWHERE_CACHE_ROOT": "", "SOMEWHERE_NO_CREDENTIALS": "1", "SOMEWHERE_DB_SETUP_MODE": "defer", "SOMEWHERE_BASE_CONTAINER_IMAGES": buildContainerImages,
		"SOMEWHERE_BASE_INPUTS_DIRECTORY": inputs, "SOMEWHERE_BASE_INPUTS_SHA256": plan.InputsSHA256, "SOMEWHERE_BASE_INPUTS_COMPANION": companion, "SOMEWHERE_URL_HOST": plan.Spec.Target.URLHost, "SOMEWHERE_HOST_ALIAS": plan.Spec.Target.HostAlias,
		"SOMEWHERE_BASE_PROVISION_DIRECTORY": filepath.Join(home, "stack", materializedMetadata, "provision", "guest"),
	} {
		env[key] = value
	}
	if route := plan.Spec.Network; route != nil {
		env["SOMEWHERE_NETWORK_MODE"] = route.Mode
		if route.SocksPort != 0 {
			env["SOMEWHERE_SOCKS_PROXY"] = net.JoinHostPort(plan.Spec.Target.HostAlias, strconv.Itoa(int(route.SocksPort)))
			probe, _ := url.Parse(cfg.Network.ProGetProbeURL)
			env["SOMEWHERE_HOSTS_EXTRA"] = route.RegistryAddress + " " + probe.Hostname()
		}
	}
	return env
}

func buildUnsetEnvironment(env map[string]string) []string {
	var unset []string
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if _, keep := env[key]; !keep {
			unset = append(unset, key)
		}
	}
	return unset
}

func installBuildBytes(ctx context.Context, home, name string, data []byte, mode os.FileMode) error {
	if info, err := os.Lstat(name); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm() != mode {
			return errors.New("existing guest build configuration has unexpected type or modes")
		}
		current, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(current, data) {
			return errors.New("existing guest configuration differs from the approved build")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return guestfiles.Receive(ctx, home, name, guestfiles.Metadata{Size: int64(len(data)), SHA256: sum(data), Mode: mode}, bytes.NewReader(data))
}
