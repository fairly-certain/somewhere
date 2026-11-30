package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

const baseProbeCapability = "base-clone-probes"

func (c *Client) baseProbeOperation(ctx context.Context, method, path string, body, result any) error {
	ctx, cancel := context.WithTimeout(ctx, baseInspectionTimeout)
	defer cancel()
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, baseProbeCapability) {
		return errors.New("install a runtime supporting fixed application clone probes")
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	return client.request(ctx, method, path, body, result)
}
func (c *Client) BaseProbes(ctx context.Context) ([]BaseProbe, error) {
	var items []BaseProbe
	if err := c.baseProbeOperation(ctx, http.MethodGet, "/v1/base-probes", nil, &items); err != nil {
		return nil, err
	}
	for _, s := range items {
		if validateBaseProbe(s) != nil {
			return nil, errors.Join(baseverify.ErrInspection, errors.New("refused check: validateBaseProbe(s) != nil"))
		}
	}
	return items, nil
}
func (c *Client) BaseProbeChallenges(ctx context.Context) ([]BaseProbeChallenge, error) {
	var items []BaseProbeChallenge
	if err := c.baseProbeOperation(ctx, http.MethodGet, "/v1/base-probe-challenges", nil, &items); err != nil {
		return nil, err
	}
	for _, s := range items {
		if s.Challenge.Validate() != nil || s.CreatedAt.IsZero() {
			return nil, errors.Join(baseverify.ErrInspection, errors.New("refused check: s.Challenge.Validate() != nil || s.CreatedAt.IsZero()"))
		}
	}
	return items, nil
}
func (c *Client) BaseVerificationReleases(ctx context.Context) ([]BaseVerificationRelease, error) {
	var items []BaseVerificationRelease
	if err := c.baseProbeOperation(ctx, http.MethodGet, "/v1/base-verification-releases", nil, &items); err != nil {
		return nil, err
	}
	for _, s := range items {
		if !validVerificationRelease(s) {
			return nil, ErrBaseVerification
		}
	}
	return items, nil
}
func (c *Client) ProbeBaseVerificationBoot(ctx context.Context, id string) (BaseProbe, error) {
	var s BaseProbe
	if !importIDPattern.MatchString(id) {
		return s, errors.Join(baseverify.ErrInspection, errors.New("refused check: !importIDPattern.MatchString(id)"))
	}
	if err := c.baseProbeOperation(ctx, http.MethodPost, "/v1/base-verification-boots/"+id+"/probe", struct{}{}, &s); err != nil {
		return s, err
	}
	if validateBaseProbe(s) != nil || s.BootID != id || s.Stage != "checked" {
		return s, errors.Join(baseverify.ErrInspection, errors.New("refused check: validateBaseProbe(s) != nil || s.BootID != id || s.Stage != \"checked\""))
	}
	return s, nil
}
func (c *Client) ReleaseBaseVerificationBoot(ctx context.Context, id string) (BaseVerificationRelease, error) {
	var s BaseVerificationRelease
	if !importIDPattern.MatchString(id) {
		return s, ErrBaseVerification
	}
	if err := c.baseProbeOperation(ctx, http.MethodPost, "/v1/base-verification-boots/"+id+"/release", struct{}{}, &s); err != nil {
		return s, err
	}
	if !validVerificationRelease(s) || s.BootID != id {
		return s, ErrBaseVerification
	}
	return s, nil
}
