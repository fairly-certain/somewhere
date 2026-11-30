package machined

import (
	"context"
	"errors"
)

const publishedCloneCapability = "published-application-clones"

// These three source variants share one allocator and recovery journal. A
// candidate without a publication remains a protected verification machine.
type cloneSourceBinding struct {
	CandidateID   string
	PublicationID string
}

func (c GenerationClone) sourceBinding() cloneSourceBinding {
	return cloneSourceBinding{CandidateID: c.CandidateID, PublicationID: c.PublicationID}
}

func (b cloneSourceBinding) machineSpec(q GenerationCloneRequest, g DiskGeneration) MachineSpec {
	s := cloneMachineSpec(q, g)
	if b.CandidateID != "" && b.PublicationID == "" {
		s.Purpose, s.GenerationID = BaseVerificationPurpose, b.CandidateID
	}
	return s
}

type PublicationCloneRequest struct {
	PublicationID string `json:"publication_id" yaml:"publication_id"`
	RequestID     string `json:"request_id" yaml:"request_id"`
	Name          string `json:"name" yaml:"name"`
	CPUs          uint32 `json:"cpus" yaml:"cpus"`
	MemoryMiB     uint32 `json:"memory_mib" yaml:"memory_mib"`
}

func (q PublicationCloneRequest) cloneRequest(generation string) GenerationCloneRequest {
	return GenerationCloneRequest{RequestID: q.RequestID, GenerationID: generation, Name: q.Name, CPUs: q.CPUs, MemoryMiB: q.MemoryMiB}
}

func validatePublicationCloneRequest(q PublicationCloneRequest) error {
	return validateGenerationCloneRequest(q.cloneRequest(q.PublicationID))
}

func (r *Registry) publishedCloneBinding(ctx context.Context, c GenerationClone) error {
	if c.PublicationID == "" {
		return nil
	}
	p, err := r.basePublication(ctx, c.PublicationID)
	if err != nil || p.Request.CandidateID != c.CandidateID {
		return errors.Join(ErrGenerationClone, err)
	}
	// candidateCloneBinding has already checked the exact captured generation,
	// snapshot set and filesystem receipts. The publication resolves its original
	// construction and campaign, independently of the current head.
	return nil
}

// CloneApplicationBase selects one immutable publication. It never resolves the
// moving head, rebuilds application data or fetches replacement QA data.
func (r *Registry) CloneApplicationBase(ctx context.Context, q PublicationCloneRequest, actor uint32) (GenerationClone, error) {
	if err := validatePublicationCloneRequest(q); err != nil {
		return GenerationClone{}, err
	}
	p, err := r.basePublication(ctx, q.PublicationID)
	if err != nil {
		return GenerationClone{}, err
	}
	b, err := r.baseGeneration(ctx, p.Request.CandidateID)
	if err != nil || b.DiskGenerationID == "" {
		return GenerationClone{}, errors.Join(ErrGenerationClone, err)
	}
	return r.cloneDiskGeneration(ctx, q.cloneRequest(b.DiskGenerationID), actor, cloneSourceBinding{CandidateID: b.ID, PublicationID: p.ID})
}
