package baseinputs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

// buildWorkMetadata carries only exact public producer documents. Bundle bytes,
// when the plan delivers by bundles, remain outside this bounded review and must
// match the listed transfers. Mirror delivery transfers no repository bytes.
type buildWorkMetadata struct {
	Schema         int    `json:"schema"`
	BuildSHA256    string `json:"build_sha256"`
	BuildPlan      []byte `json:"build_plan"`
	SourceManifest []byte `json:"source_manifest"`
	SourcePlan     []byte `json:"source_plan"`
}

// ProvisionPublicBuild binds actual execution to the reviewed public documents.
// The JSON result digest comes from the producer while its workspace lease is
// still held, including exact retained bytes after an interrupted acknowledgement.
func ProvisionPublicBuild(ctx context.Context, work basework.Inputs, inputs, directory string, progress io.Writer, leaseFD int) (basework.Result, error) {
	var result basework.Result
	lease, err := publicWorkLease(leaseFD)
	if err != nil {
		return result, err
	}
	defer func() { _ = lease.Close() }()
	_, review, err := publicBuildApproval(work)
	if err != nil {
		return result, err
	}
	// The core verifies the actual executable, guest identity, source files and
	// on-disk build plan before execution, and returns bytes under its lease.
	actual, receipt, err := provisionBuild(ctx, inputs, directory, review.BuildSHA256, progress, lease)
	if err != nil {
		return result, err
	}
	result = basework.Result{Schema: 1, InputsSHA256: work.SHA256, BuildSHA256: actual.PlanSHA256, ResultSHA256: sum(receipt), Receipt: receipt, GuestBootID: actual.GuestBootID, StartedAt: actual.StartedAt, CompletedAt: actual.CompletedAt}
	return result, result.Validate(review)
}

func publicWorkLease(leaseFD int) (*os.File, error) {
	if leaseFD < 3 || leaseFD > 64 {
		return nil, basework.Refused("leaseFD < 3 || leaseFD > 64")
	}
	lease := os.NewFile(uintptr(leaseFD), "public-build-root-lease")
	if lease == nil {
		return nil, basework.Refused("lease == nil")
	}
	info, err := lease.Stat()
	if err != nil {
		_ = lease.Close()
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || stat.Uid != 0 || stat.Nlink != 1 || info.Size() != 0 {
		_ = lease.Close()
		return nil, basework.ErrWork
	}
	return lease, nil
}

// PrepareBuildWork verifies captured private copies under the ordinary account
// before describing the fixed public files needed by the runtime's build owner.
// This approval is not a completed build or permission to publish a base.
func PrepareBuildWork(ctx context.Context, inputs, directory, approved string) (basework.Inputs, error) {
	prepared, err := LoadBuild(ctx, directory, approved)
	if err != nil {
		return basework.Inputs{}, err
	}
	root, err := privateDirectory(directory)
	if err != nil {
		return basework.Inputs{}, err
	}
	build, err := readSmall(root, buildPlanName)
	_ = root.Close()
	if err != nil || sum(build) != approved {
		return basework.Inputs{}, errors.Join(basework.ErrWork, err)
	}
	source, err := privateDirectory(inputs)
	if err != nil {
		return basework.Inputs{}, err
	}
	manifest, err := readSmall(source, manifestName)
	_ = source.Close()
	if err != nil || sum(manifest) != prepared.Plan.InputsSHA256 {
		return basework.Inputs{}, errors.Join(basework.ErrWork, err)
	}
	var plan []byte
	_, err = approvedInputs(ctx, inputs, prepared.Plan.InputsSHA256, func(checked Checked, snapshot *os.Root, _ string) error {
		if err := checkBuildRecipe(checked); err != nil {
			return err
		}
		var err error
		plan, err = readSmall(snapshot, planName)
		return err
	})
	if err != nil {
		return basework.Inputs{}, err
	}
	payload, err := json.Marshal(buildWorkMetadata{Schema: 1, BuildSHA256: approved, BuildPlan: build, SourceManifest: manifest, SourcePlan: plan})
	if err != nil {
		return basework.Inputs{}, err
	}
	result := basework.Inputs{SHA256: sum(payload), Payload: payload}
	if _, err := InspectBuildWork(result, prepared.Plan.Spec.CompanionSHA256); err != nil {
		return basework.Inputs{}, err
	}
	return result, nil
}

// InspectBuildWork is the selected executable's pure public-metadata review.
// It never opens host input paths or runs Git. The guest's ordinary-account
// verifier must check the actual bundles before running the provisioning recipe.
func InspectBuildWork(inputs basework.Inputs, verifierSHA256 string) (basework.Review, error) {
	var result basework.Review
	if inputs.Validate() != nil || !digestPattern.MatchString(verifierSHA256) {
		return result, errors.Join(basework.ErrWork, errors.New("the inputs or the verifier digest are malformed"))
	}
	var metadata buildWorkMetadata
	if decode(inputs.Payload, &metadata) != nil || metadata.Schema != 1 || len(metadata.BuildPlan) > 1<<20 || len(metadata.SourceManifest) > 1<<20 || len(metadata.SourcePlan) > 1<<20 {
		return result, errors.Join(basework.ErrWork, errors.New("the build work metadata does not decode, is not schema 1 or exceeds 1 MiB per part"))
	}
	build, err := decodeBuildPlan(metadata.BuildPlan, metadata.BuildSHA256)
	if err != nil {
		return result, errors.Join(basework.ErrWork, err)
	}
	if build.Plan.Spec.CompanionSHA256 != verifierSHA256 {
		return result, errors.Join(basework.ErrWork, fmt.Errorf("the build plan names companion sha256:%s but this verifier is sha256:%s; the host's forge and the installed runtime must be the same bytes", build.Plan.Spec.CompanionSHA256, verifierSHA256))
	}
	if sum(metadata.SourceManifest) != build.Plan.InputsSHA256 {
		return result, errors.Join(basework.ErrWork, errors.New("the source manifest's digest is not the build plan's inputs digest"))
	}
	manifest, _, err := decodeInputManifest(metadata.SourceManifest)
	if err != nil {
		return result, errors.Join(basework.ErrWork, err)
	}
	if manifest.Files[0].SHA256 != sum(metadata.SourcePlan) || manifest.Files[0].Bytes != int64(len(metadata.SourcePlan)) {
		return result, errors.Join(basework.ErrWork, errors.New("the source plan is not the manifest's first file"))
	}
	var plan Plan
	if decode(metadata.SourcePlan, &plan) != nil {
		return result, errors.Join(basework.ErrWork, errors.New("the source plan does not decode"))
	}
	if _, err := validatePlan(plan); err != nil {
		return result, err
	}
	if !sameProvisionPack(plan.Pack, build.Plan.Spec.Pack) {
		return result, errors.New("build plan selects a different provisioning pack than its captured source")
	}
	if len(manifest.Files) != plan.bundles()+2 {
		return result, errors.Join(basework.ErrWork, fmt.Errorf("the manifest lists %d files for a plan, a provisioning recipe and %d bundles", len(manifest.Files), plan.bundles()))
	}
	if err := CheckMirrorHost(plan, build.Plan.Spec.Target.HostAlias); err != nil {
		return result, errors.Join(basework.ErrWork, err)
	}
	if manifest.Files[1].SHA256 != plan.ProvisionSHA256 {
		return result, errors.Join(basework.ErrWork, errors.New("the manifest's provisioning recipe is not the plan's"))
	}
	if err := checkBuildRecipe(Checked{Plan: plan, Files: manifest.Files}); err != nil {
		return result, errors.Join(basework.ErrWork, err)
	}
	t := build.Plan.Spec.Target
	result = basework.Review{Schema: 1, InputsSHA256: inputs.SHA256, BuildSHA256: build.SHA256, SourceSHA256: build.Plan.InputsSHA256, CompanionSHA256: verifierSHA256,
		Target: basework.Target{MachineID: t.MachineID, RootID: t.RootID, RootGUID: t.RootGUID, GuestUser: t.GuestUser, GuestMachineID: t.GuestMachineID, KernelRelease: t.KernelRelease, Platform: build.Plan.Spec.Platform, URLHost: t.URLHost, HostAlias: t.HostAlias},
		Files:  []basework.File{{Name: "plan/" + buildPlanName, Bytes: int64(len(metadata.BuildPlan)), SHA256: build.SHA256}, {Name: "inputs/" + manifestName, Bytes: int64(len(metadata.SourceManifest)), SHA256: build.Plan.InputsSHA256}}}
	for _, file := range manifest.Files {
		result.Files = append(result.Files, basework.File{Name: "inputs/" + file.Name, Bytes: file.Bytes, SHA256: file.SHA256})
	}
	for _, file := range result.Files {
		result.TotalBytes += file.Bytes
	}
	return result, result.Validate()
}

// CheckBuildProvisionPin is called by the native runtime when it reserves a new
// public build, after verifying the approval with its selected executable.
// Guest and retained receipt checks never depend on the host's approval files.
func CheckBuildProvisionPin(inputs basework.Inputs) error {
	var metadata buildWorkMetadata
	var plan BuildPlan
	if inputs.Validate() != nil || decode(inputs.Payload, &metadata) != nil ||
		decode(metadata.BuildPlan, &plan) != nil {
		return basework.ErrWork
	}
	if plan.Spec.Pack == nil {
		return nil
	}
	return CheckProvisionPin(*plan.Spec.Pack)
}
