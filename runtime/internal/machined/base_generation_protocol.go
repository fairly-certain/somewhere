package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const baseGenerationCapability = "application-base-candidates"

func (c *Client) requireBaseCandidates(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, baseGenerationCapability) {
		return errors.New("install a runtime supporting application base candidates")
	}
	return nil
}

func (c *Client) BaseGenerations(ctx context.Context) ([]BaseGeneration, error) {
	if err := c.requireBaseCandidates(ctx); err != nil {
		return nil, err
	}
	var items []BaseGeneration
	if err := c.request(ctx, http.MethodGet, "/v1/base-generations", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateGeneration(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) PrepareBaseGeneration(ctx context.Context, request BaseGenerationRequest) (BaseGeneration, error) {
	var item BaseGeneration
	if !importIDPattern.MatchString(request.CaptureID) || !importIDPattern.MatchString(request.RequestID) || request.StorageLayoutID != "" && !importIDPattern.MatchString(request.StorageLayoutID) {
		return item, ErrBaseGeneration
	}
	if err := c.requireBaseCandidates(ctx); err != nil {
		return item, err
	}
	if request.StorageLayoutID != "" {
		if err := c.requireCompleteCandidates(ctx); err != nil {
			return item, err
		}
	}
	if err := c.request(ctx, http.MethodPost, "/v1/base-generations", request, &item); err != nil {
		return item, err
	}
	if validateGeneration(item) != nil || item.CaptureID != request.CaptureID || item.RequestID != request.RequestID || (request.StorageLayoutID == "") != (item.DiskGenerationID == "") {
		return item, ErrBaseGeneration
	}
	return item, nil
}

func (c *Client) CreateVerificationClone(ctx context.Context, request VerificationCloneRequest) (MachineReceipt, error) {
	var item MachineReceipt
	if !importIDPattern.MatchString(request.GenerationID) {
		return item, ErrBaseGeneration
	}
	ctx, cancel := context.WithTimeout(ctx, diskPrepareTimeout+4*launchTimeout)
	defer cancel()
	if err := c.requireBaseCandidates(ctx); err != nil {
		return item, err
	}
	if request.StorageLayoutID != "" {
		if !importIDPattern.MatchString(request.StorageLayoutID) {
			return item, ErrBaseGeneration
		}
		if err := c.requireCompleteCandidates(ctx); err != nil {
			return item, err
		}
	}
	id := request.GenerationID
	request.GenerationID = ""
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/base-generations/"+id+"/verification-clones", request, &item); err != nil {
		return item, err
	}
	if item.Machine.Spec.GenerationID != id || item.Machine.Spec.Purpose != BaseVerificationPurpose || item.Machine.Spec.Name != request.Name || item.Machine.Spec.CPUs != request.CPUs || item.Machine.Spec.MemoryMiB != request.MemoryMiB || item.Machine.Spec.DiskGiB != request.DiskGiB {
		return item, ErrBaseGeneration
	}
	return item, nil
}

func (c *Client) requireCompleteCandidates(ctx context.Context) error {
	s, err := c.Status(ctx)
	if err != nil {
		return err
	}
	for _, capability := range []string{completeCandidateCapability, generationCloneCapability, storageDeviceIdentityCapability} {
		if !slices.Contains(s.Capabilities, capability) {
			return errors.New("install a runtime supporting complete base candidates, cloning and device identities")
		}
	}
	return nil
}
