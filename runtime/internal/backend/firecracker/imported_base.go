package firecracker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// Explicit seed captures have their own admission. They do not acquire a
// public construction certificate or adopt unrelated qualification clones.
func (b Backend) managesClone(c machined.GenerationClone) bool {
	return c.PublicationID != "" || c.CandidateID == "" && importedSeedGeneration(c.Source) && c.Source.ID == c.Request.GenerationID && slices.Contains(b.options.ImportedBaseGenerations, c.Source.ID)
}

// A refresh captures a completed private clone. Explicit admission preserves
// imported provenance without granting a public construction certificate.
func importedSeedGeneration(g machined.DiskGeneration) bool {
	s := g.Machine.Spec
	return validID(g.ID) && g.Stage == "ready" && g.SuspensionID == "" && g.SealID == "" && s.GenerationID == "" &&
		(s.Purpose == "" || s.Purpose == machined.GenerationClonePurpose)
}

func (b Backend) importedBase(ctx context.Context, r runner.Runner) (machined.DiskGeneration, error) {
	var empty machined.DiskGeneration
	if len(b.options.ImportedBaseGenerations) == 0 {
		return empty, errors.New("no published application base or imported seed generation is configured")
	}
	var generations []machined.DiskGeneration
	if err := b.read(ctx, r, "disk-generations", &generations); err != nil {
		return empty, err
	}
	for _, g := range generations {
		if g.ID == b.options.ImportedBaseGenerations[0] && importedSeedGeneration(g) {
			return g, nil
		}
	}
	return empty, errors.New("configured imported seed requires its complete ordinary disk generation")
}

// importedCloneFailure names the generation and, for a refusal at the source,
// says that the configured generation itself is the problem.
func importedCloneFailure(generation string, err error) error {
	var refusal *machined.RuntimeError
	if errors.As(err, &refusal) && (refusal.Step == "source-storage" || refusal.Step == "source-generation") {
		return fmt.Errorf("configured imported generation %s cannot be cloned; check it with forge --backend firecracker doctor: %w", generation, err)
	}
	return fmt.Errorf("clone imported generation %s: %w", generation, err)
}

func (b Backend) cloneImportedBase(ctx context.Context, r runner.Runner, q machined.GenerationCloneRequest, recovered bool) (backend.CreationReceipt, error) {
	if !slices.Contains(b.options.ImportedBaseGenerations, q.GenerationID) {
		return backend.CreationReceipt{}, errors.New("clone source is not an explicitly admitted imported seed generation")
	}
	var c machined.GenerationClone
	if err := b.read(ctx, r, "clone-disk-generation", &c, q.GenerationID, "--request-id", q.RequestID, "--name", q.Name, "--cpus", strconv.FormatUint(uint64(q.CPUs), 10), "--memory-mib", strconv.FormatUint(uint64(q.MemoryMiB), 10)); err != nil {
		return backend.CreationReceipt{}, importedCloneFailure(q.GenerationID, err)
	}
	if !validID(c.ID) || c.Stage != "ready" || c.Request != q || c.Source.ID != q.GenerationID || c.PublicationID != "" || c.CandidateID != "" || c.Machine.Spec.Name != q.Name || c.Machine.Spec.CPUs != q.CPUs || c.Machine.Spec.MemoryMiB != q.MemoryMiB {
		return backend.CreationReceipt{}, errors.New("runtime returned a different imported seed clone")
	}
	return backend.CreationReceipt{Recovered: recovered, MemoryMiB: int(q.MemoryMiB)}, nil
}
