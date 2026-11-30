package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

func (c *Client) requireGenerationRetirement(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, generationRetirementCapability) {
		return errors.New("install a runtime supporting checked disk generation retirement")
	}
	return nil
}

func (c *Client) ReviewGenerationRetirement(ctx context.Context, id string) (GenerationRetirementReview, error) {
	var item GenerationRetirementReview
	if !importIDPattern.MatchString(id) {
		return item, ErrGenerationRetirement
	}
	if err := c.requireGenerationRetirement(ctx); err != nil {
		return item, err
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout)
	defer cancel()
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodGet, "/v1/disk-generations/"+id+"/retirement-review", nil, &item); err != nil {
		return item, err
	}
	sha, err := generationRetirementSHA(item.Plan)
	if err != nil || sha != item.SHA256 || item.Plan.Generation.ID != id {
		return GenerationRetirementReview{}, ErrGenerationRetirement
	}
	return item, nil
}

func (c *Client) RetireDiskGeneration(ctx context.Context, id string, q GenerationRetirementRequest) (GenerationRetirement, error) {
	var item GenerationRetirement
	if !importIDPattern.MatchString(id) || !importIDPattern.MatchString(q.RequestID) || !artifactDigestPattern.MatchString(q.ReviewSHA256) {
		return item, ErrGenerationRetirement
	}
	if err := c.requireGenerationRetirement(ctx); err != nil {
		return item, err
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout)
	defer cancel()
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/disk-generations/"+id+"/retirement", q, &item); err != nil {
		return item, err
	}
	if validateGenerationRetirement(item) != nil || item.Plan.Generation.ID != id || item.Request != q || item.Stage != "ready" {
		return GenerationRetirement{}, ErrGenerationRetirement
	}
	return item, nil
}

func (c *Client) GenerationRetirements(ctx context.Context) ([]GenerationRetirement, error) {
	if err := c.requireGenerationRetirement(ctx); err != nil {
		return nil, err
	}
	var items []GenerationRetirement
	if err := c.request(ctx, http.MethodGet, "/v1/generation-retirements", nil, &items); err != nil {
		return nil, err
	}
	for i, item := range items {
		if validateGenerationRetirement(item) != nil || i > 0 && items[i-1].ID >= item.ID {
			return nil, ErrGenerationRetirement
		}
	}
	return items, nil
}

func (c *Client) CancelGenerationRetirement(ctx context.Context, id, request string) (GenerationRetirement, error) {
	var item GenerationRetirement
	if !importIDPattern.MatchString(id) || !importIDPattern.MatchString(request) {
		return item, ErrGenerationRetirement
	}
	if err := c.requireGenerationRetirement(ctx); err != nil {
		return item, err
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout)
	defer cancel()
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/generation-retirements/"+id+"/cancel", struct {
		RequestID string `json:"request_id"`
	}{request}, &item); err != nil {
		return item, err
	}
	if validateGenerationRetirement(item) != nil || item.ID != id || item.Stage != "cancelled" || item.CancelRequestID != request {
		return GenerationRetirement{}, ErrGenerationRetirement
	}
	return item, nil
}
