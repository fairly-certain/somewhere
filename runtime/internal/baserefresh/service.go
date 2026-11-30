package baserefresh

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/credentials"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

type Options struct {
	Resume       bool
	DryRun       bool
	NewOperation bool
	// Gate selects a new public construction's verification gate; empty
	// chooses the local gate. A retained operation keeps the gate it began
	// with, and naming a different one refuses rather than switching.
	Gate machined.BaseVerificationGate
}

// Values of --campaign.
const (
	CampaignLocal = "local"
	CampaignFull  = "full"
)

// ParseCampaign maps --campaign to a verification gate: local is the one-clone
// local gate, full the two-clone complete campaign, and empty leaves the choice
// to the operation (local for a new one, the retained gate otherwise).
func ParseCampaign(value string) (machined.BaseVerificationGate, error) {
	switch value {
	case "":
		return "", nil
	case CampaignLocal:
		return machined.LocalGate, nil
	case CampaignFull:
		return machined.CompleteCampaignGate, nil
	}
	return "", fmt.Errorf("--campaign takes %s or %s, not %q", CampaignLocal, CampaignFull, value)
}

// selectGate is a new public construction's gate: the requested one, or the
// local gate when none is named.
func selectGate(requested machined.BaseVerificationGate) machined.BaseVerificationGate {
	if requested == "" {
		return machined.LocalGate
	}
	return requested
}

type Result struct {
	Outcome               string    `json:"outcome,omitempty" yaml:"outcome,omitempty"`
	Gate                  string    `json:"gate,omitempty" yaml:"gate,omitempty"`
	GenerationID          string    `json:"generation_id,omitempty" yaml:"generation_id,omitempty"`
	DataPolicy            string    `json:"data_policy,omitempty" yaml:"data_policy,omitempty"`
	OperationID           string    `json:"operation_id" yaml:"operation_id"`
	PublicationID         string    `json:"publication_id,omitempty" yaml:"publication_id,omitempty"`
	CandidateID           string    `json:"candidate_id,omitempty" yaml:"candidate_id,omitempty"`
	DryRun                bool      `json:"dry_run" yaml:"dry_run"`
	ExpectedPublicationID string    `json:"expected_publication_id,omitempty" yaml:"expected_publication_id,omitempty"`
	Plan                  *Settings `json:"plan,omitempty" yaml:"plan,omitempty"`
}

// applicationWork separates workflow persistence from the existing native
// owners. Each operation must use the retained intent and stable request IDs.
type applicationWork interface {
	source(context.Context) error
	storage(context.Context) error
	build(context.Context) error
	data(context.Context) error
	seal(context.Context) error
	verify(context.Context) error
	publish(context.Context) error
	result(context.Context) (Result, error)
	close()
}

type Service struct {
	policy    string
	directory string
	output    io.Writer
	requests  io.Writer
	create    func(context.Context, machined.BaseVerificationGate) (intent, error)
	work      func(*workspace) applicationWork
}

// New keeps host workflow state separate from both credentials and the runtime
// registry. The runtime remains authoritative for all allocation and receipts.
func New(home string, settings Settings, output io.Writer) Service {
	policy := "refresh"
	if settings.Retained != nil {
		policy = "reuse"
	}
	return Service{
		policy:    policy,
		directory: filepath.Join(home, ".local", "state", "somewhere", "application-base-refresh"),
		output:    output,
		create: func(ctx context.Context, gate machined.BaseVerificationGate) (intent, error) {
			return newIntent(ctx, settings, gate)
		},
		work: func(w *workspace) applicationWork {
			if w.intent.Schema == 2 && w.intent.Settings.Retained != nil {
				return &seedOperator{operator: operator{workspace: w, client: machined.NewClient(w.intent.Settings.Socket), home: home, output: output}}
			}
			return &operator{workspace: w, client: machined.NewClient(w.intent.Settings.Socket), home: home, output: output}
		},
	}
}

func newIntent(ctx context.Context, settings Settings, gate machined.BaseVerificationGate) (intent, error) {
	if runtime.GOOS != "linux" {
		return intent{}, errors.New("application base refresh requires the local Linux Firecracker host")
	}
	companion, err := filepath.EvalSymlinks(settings.Companion)
	if err != nil {
		return intent{}, err
	}
	settings.Companion = companion
	settings.GitLabURL = strings.TrimRight(settings.GitLabURL, "/")
	if err := settings.verifyCompanion(); err != nil {
		return intent{}, err
	}
	settings.CompanionSHA256, err = companionDigest(companion)
	if err != nil {
		return intent{}, err
	}
	if settings.Retained != nil {
		return newSeedIntent(ctx, settings)
	}
	if err := settings.validate(); err != nil {
		return intent{}, err
	}
	if settings.Provision == nil {
		if err := baseinputs.CheckRepositoryCatalog(); err != nil {
			return intent{}, err
		}
	} else {
		source, err := baseinputs.LoadProvisionSource(settings.Provision.Path)
		if err != nil {
			return intent{}, err
		}
		if err := baseinputs.CheckProvisionPin(source.Pack); err != nil {
			return intent{}, err
		}
		if err := credentials.CheckPrivateDatabaseFile(settings.CredentialFile); err != nil {
			return intent{}, fmt.Errorf("firecracker.base.credential_file: %w", err)
		}
		settings.Provision = &source
	}
	client := machined.NewClient(settings.Socket)
	defer client.Close()
	status, err := client.Status(ctx)
	if err != nil {
		return intent{}, err
	}
	if settings.Provision != nil && !slices.Contains(status.Capabilities, machined.ExternalBasePackCapability) {
		return intent{}, errors.New("install a runtime with external base pack support before reserving a builder")
	}
	for _, required := range []string{"application-base-publication", "complete-base-verification", "public-base-builds", "public-base-data", "reusable-image-admission"} {
		if !slices.Contains(status.Capabilities, required) {
			return intent{}, fmt.Errorf("installed runtime lacks %s; install the qualified management service before refreshing a base", required)
		}
	}
	gate = selectGate(gate)
	if gate == machined.LocalGate && !slices.Contains(status.Capabilities, machined.LocalGateCapability) {
		return intent{}, fmt.Errorf("installed runtime lacks %s for the default local gate; install the qualified management service, or verify with --campaign %s", machined.LocalGateCapability, CampaignFull)
	}
	artifacts, err := client.Artifacts(ctx)
	if err != nil {
		return intent{}, err
	}
	for kind, digest := range map[runtimeimage.Kind]string{runtimeimage.ImageKind: settings.Builder.ImageSHA256, runtimeimage.KernelKind: settings.Builder.KernelSHA256, runtimeimage.VMMKind: settings.Builder.VMMSHA256} {
		found := false
		for _, artifact := range artifacts {
			if artifact.Description.Kind == kind && artifact.Description.ManifestSHA256 == digest && artifact.Description.Architecture == runtime.GOARCH {
				found = true
				break
			}
		}
		if !found {
			return intent{}, fmt.Errorf("configured %s artifact %s is not imported for %s", kind, digest, runtime.GOARCH)
		}
	}
	head, err := client.ApplicationBase(ctx)
	if err != nil {
		return intent{}, err
	}
	network, err := client.NetworkInventory(ctx)
	if err != nil || network.Topology == nil || network.Topology.Stage != "topology-ready" || network.Topology.Gateway != settings.Gateway.BridgeAddress {
		return intent{}, errors.Join(errors.New("application refresh requires the configured ready Forge network gateway"), err)
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return intent{}, err
	}
	value := intent{Schema: 1, ID: hex.EncodeToString(random[:]), Gate: gate, Settings: settings}
	if head.Publication != nil {
		value.ExpectedPublication = head.Publication.ID
	}
	value.Settings.Builder.Name = "fc-base-" + value.ID[:12]
	return value, nil
}

func (s Settings) verifyCompanion() error {
	platform := "linux-" + runtime.GOARCH
	if s.Retained != nil {
		return updater.VerifyReleaseBinary(s.Companion, platform)
	}
	return updater.VerifyReleaseRuntimeBinary(s.Companion, platform)
}

func (s Settings) validate() error {
	if err := baseinputs.ValidateGitLabSource(s.GitLabURL); err != nil {
		return err
	}
	var missing []string
	for _, field := range []struct {
		name string
		sha  string
	}{
		{"firecracker.base.image_sha256", s.Builder.ImageSHA256},
		{"firecracker.base.kernel_sha256", s.Builder.KernelSHA256},
		{"firecracker.base.vmm_sha256", s.Builder.VMMSHA256},
	} {
		if !digestPattern.MatchString(field.sha) {
			missing = append(missing, field.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("application base requires approved manifest digests in %s", strings.Join(missing, ", "))
	}
	if s.Gateway.BridgeAddress == "" {
		return errors.New("set firecracker.host_address to the runtime bridge gateway before refreshing a base")
	}
	if !filepath.IsAbs(s.Socket) || !filepath.IsAbs(s.Companion) || !digestPattern.MatchString(s.CompanionSHA256) ||
		s.Builder.CPUs < 1 || s.Builder.CPUs > 32 || s.Builder.MemoryMiB < 128 || s.Builder.MemoryMiB > 1048576 || s.Builder.DiskGiB < 1 || s.Builder.DiskGiB > 65536 ||
		s.Builder.GenerationID != "" || s.Builder.GuestIdentity != 0 || s.Builder.Purpose != "" || len(s.Data) != 2 {
		return errors.New("configure explicit firecracker.base artifacts, companion and complete storage before refreshing a base")
	}
	if s.InputDelivery != "" && s.InputDelivery != baseinputs.DeliverBundles {
		return fmt.Errorf("an application refresh delivers its inputs from the host mirror, or explicitly by bundles, not %q", s.InputDelivery)
	}
	seen := map[string]bool{}
	for _, disk := range s.Data {
		if (disk.Key != "database" && disk.Key != "containers") || seen[disk.Key] || disk.CapacityBytes < 1<<30 || disk.CapacityBytes > 65536<<30 || disk.CapacityBytes%(1<<30) != 0 {
			return errors.New("application refresh requires one concrete database disk and one container disk")
		}
		seen[disk.Key] = true
	}
	return nil
}

func (w *workspace) selectOperation(ctx context.Context, options Options, create func(context.Context, machined.BaseVerificationGate) (intent, error)) error {
	found, err := w.load()
	if err != nil {
		return err
	}
	if found && !options.NewOperation && (options.Resume || !w.progress.Done["publish"]) {
		return w.retainedGate(options.Gate)
	}
	if options.Resume {
		return errors.New("no retained application base refresh to resume")
	}
	value, err := create(ctx, options.Gate)
	if err != nil {
		return err
	}
	return w.create(value)
}

// retainedGate refuses a named gate that differs from the retained operation's:
// a gate is fixed when an operation begins and is never switched mid-way.
func (w *workspace) retainedGate(requested machined.BaseVerificationGate) error {
	if requested == "" || w.intent.Settings.Retained == nil && requested == w.intent.gate() {
		return nil
	}
	if w.intent.Settings.Retained != nil {
		return fmt.Errorf("retained code-only refresh %s verifies with its own smoke clone; --campaign applies to a public construction with --refresh-db", w.intent.ID)
	}
	return fmt.Errorf("retained application base refresh %s verifies with gate %s, not %s; resume without --campaign or start --new-operation", w.intent.ID, w.intent.gate(), requested)
}

// retained names the step a failed refresh stopped at and how to go on: resume
// it, or, when the runtime says its retained work cannot continue, start anew.
func (w *workspace) retained(name string, err error) error {
	if reason, stale := staleRetainedWork(err); stale {
		return fmt.Errorf("application base refresh %s cannot continue at %s because %s; start a new operation with --new-operation: %w", w.intent.ID, name, reason, err)
	}
	policy := ""
	if w.intent.Settings.Retained == nil {
		policy = " --refresh-db"
	}
	return fmt.Errorf("application base refresh %s retained at %s; resume with sw machine refresh base --resume%s: %w", w.intent.ID, name, policy, err)
}

// staleRetainedWork says why a runtime refusal means the retained operation
// cannot continue, as opposed to a refusal a resume can get past. A retained
// intent pins its builder image, the builder storage recipe and profile it
// started under, and the companion its plans name.
func staleRetainedWork(err error) (string, bool) {
	var refusal *machined.RuntimeError
	if !errors.As(err, &refusal) {
		return "", false
	}
	detail := refusal.Detail
	if detail == "" {
		detail = refusal.Message
	}
	switch {
	case refusal.Code == "reusable-image-rejected":
		return "the builder image it pins no longer matches the runtime's reusable image recipe (" + detail + ")", true
	case strings.Contains(detail, "builder storage recipe sha256:") && strings.Contains(detail, "differs from this runtime's"):
		return "the runtime's builder storage recipe or profile changed (" + detail + ")", true
	case strings.Contains(detail, "pins companion sha256:"):
		return "the companion its plan pins differs from the runtime's (" + detail + ")", true
	}
	return "", false
}

func (w *workspace) step(ctx context.Context, name string, effect func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if w.progress.Done[name] {
		return nil
	}
	if err := effect(); err != nil {
		return w.retained(name, err)
	}
	w.progress.Done[name] = true
	if err := w.save(); err != nil {
		delete(w.progress.Done, name)
		return err
	}
	return nil
}

func (s Service) Run(ctx context.Context, options Options) (Result, error) {
	if options.Resume && options.NewOperation {
		return Result{}, errors.New("resume and new-operation are mutually exclusive")
	}
	if options.DryRun {
		return s.preview(ctx, options)
	}
	w, err := openWorkspace(s.directory)
	if err != nil {
		return Result{}, err
	}
	defer w.close()
	if err := w.selectOperation(ctx, options, s.create); err != nil {
		return Result{}, err
	}
	if s.policy == "reuse" && w.intent.Settings.Retained == nil {
		return w.result(false), errors.New("retained operation requires explicit QA refresh; resume with --refresh-db or start a new code-only operation")
	}
	if s.policy == "reuse" && options.Gate != "" {
		return w.result(false), fmt.Errorf("--campaign applies to a public construction with --refresh-db; code-only refresh %s verifies with its own smoke clone", w.intent.ID)
	}
	// Resume is the default. A default resume starts one new operation when
	// the runtime says the retained work cannot continue; an explicit --resume
	// stops and says why instead.
	resumedByDefault := !options.Resume && !w.created
	result, err := s.runOperation(ctx, w)
	reason, stale := staleRetainedWork(err)
	if !stale || !resumedByDefault {
		return result, err
	}
	if s.output != nil {
		_, _ = fmt.Fprintf(s.output, "Application base %s cannot continue because %s; starting a new operation.\n", w.intent.ID, reason)
	}
	value, createErr := s.create(ctx, options.Gate)
	if createErr != nil {
		return result, errors.Join(err, createErr)
	}
	if createErr := w.create(value); createErr != nil {
		return result, errors.Join(err, createErr)
	}
	return s.runOperation(ctx, w)
}

// runOperation runs the selected operation's remaining stages.
func (s Service) runOperation(ctx context.Context, w *workspace) (Result, error) {
	work := s.work(w)
	defer work.close()
	if traced, ok := work.(interface{ traceRequests(io.Writer) }); ok && s.requests != nil {
		traced.traceRequests(s.requests)
	}
	for _, phase := range []struct {
		name string
		run  func(context.Context) error
	}{{"source", work.source}, {"storage", work.storage}, {"build", work.build}, {"data", work.data}, {"seal", work.seal}, {"verify", work.verify}, {"publish", work.publish}} {
		if w.progress.Done[phase.name] {
			continue
		}
		if s.output != nil {
			_, _ = fmt.Fprintf(s.output, "Application base %s: %s\n", w.intent.ID, phase.name)
		}
		started := time.Now()
		err := w.step(ctx, phase.name, func() error { return phase.run(ctx) })
		s.reportStage(w.intent.ID, phase.name, time.Since(started), err)
		if err != nil {
			return w.result(false), err
		}
	}
	return work.result(ctx)
}

// reportStage prints a stage's duration when it ends.
func (s Service) reportStage(id, name string, took time.Duration, err error) {
	if s.output == nil {
		return
	}
	outcome := "done"
	if err != nil {
		outcome = "stopped"
	}
	_, _ = fmt.Fprintf(s.output, "Application base %s: %s %s in %s\n", id, name, outcome, roundDuration(took))
}

// WithRequestTimes also prints every runtime request's duration and each timed
// local step's to output, as the refresh command's verbose mode does.
func (s Service) WithRequestTimes(output io.Writer) Service {
	s.requests = output
	return s
}

func (w *workspace) result(dry bool) Result {
	value := Result{OperationID: w.intent.ID, CandidateID: w.progress.CandidateID, DryRun: dry, ExpectedPublicationID: w.intent.ExpectedPublication}
	if w.intent.Settings.Retained != nil {
		value.DataPolicy = "reuse"
	} else {
		value.Gate = string(w.intent.gate())
	}
	if w.progress.Seed != nil && w.progress.Seed.Generation != nil {
		value.GenerationID = w.progress.Seed.Generation.ID
	}
	if w.progress.Seed != nil && w.progress.Seed.Unchanged {
		value.GenerationID = w.intent.Settings.Retained.GenerationID
		value.Outcome = "unchanged"
	}
	if dry {
		value.Plan = &w.intent.Settings
	}
	if w.progress.Publication != nil {
		value.PublicationID = w.progress.Publication.ID
	}
	return value
}

func (s Service) preview(ctx context.Context, options Options) (Result, error) {
	root, err := privateRoot(s.directory)
	if err == nil {
		w := &workspace{root: root, path: s.directory}
		defer w.close()
		found, err := w.load()
		if err != nil {
			return Result{}, err
		}
		if found && !options.NewOperation && (options.Resume || !w.progress.Done["publish"]) {
			return w.result(true), nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return Result{}, err
	}
	if options.Resume {
		return Result{}, errors.New("no retained application base refresh to resume")
	}
	if s.policy == "reuse" && options.Gate != "" {
		return Result{}, fmt.Errorf("--campaign applies to a public construction with --refresh-db; a code-only refresh verifies with its own smoke clone")
	}
	value, err := s.create(ctx, options.Gate)
	result := Result{OperationID: value.ID, DryRun: true, ExpectedPublicationID: value.ExpectedPublication, Plan: &value.Settings}
	if value.Schema == 1 {
		result.Gate = string(value.gate())
	}
	return result, err
}
