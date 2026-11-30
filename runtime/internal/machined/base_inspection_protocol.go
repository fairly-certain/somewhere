package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

const baseInspectionCapability = "base-clone-inspection"

func (c *Client) baseInspectionOperation(ctx context.Context, method, path string, body, result any) error {
	ctx, cancel := context.WithTimeout(ctx, baseInspectionTimeout)
	defer cancel()
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, baseInspectionCapability) {
		return errors.New("install a runtime supporting fixed application clone inspection")
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	return client.request(ctx, method, path, body, result)
}
func (c *Client) BaseInspections(ctx context.Context) ([]BaseInspection, error) {
	var items []BaseInspection
	if err := c.baseInspectionOperation(ctx, http.MethodGet, "/v1/base-inspections", nil, &items); err != nil {
		return nil, err
	}
	for _, s := range items {
		if validateBaseInspection(s) != nil {
			return nil, errors.Join(baseverify.ErrInspection, errors.New("refused check: validateBaseInspection(s) != nil"))
		}
	}
	return items, nil
}
func (c *Client) InspectBaseVerificationBoot(ctx context.Context, id string) (BaseInspection, error) {
	var s BaseInspection
	if !importIDPattern.MatchString(id) {
		return s, errors.Join(baseverify.ErrInspection, errors.New("refused check: !importIDPattern.MatchString(id)"))
	}
	if err := c.baseInspectionOperation(ctx, http.MethodPost, "/v1/base-verification-boots/"+id+"/inspect", struct{}{}, &s); err != nil {
		return s, err
	}
	if validateBaseInspection(s) != nil || s.BootID != id || s.Stage != "checked" {
		return s, errors.Join(baseverify.ErrInspection, errors.New("refused check: validateBaseInspection(s) != nil || s.BootID != id || s.Stage != \"checked\""))
	}
	return s, nil
}
