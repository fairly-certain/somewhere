package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
)

const builderPreparationCapability = "builder-guest-preparation"
const applicationPreparationCapability = "application-builder-preparation"

func (c *Client) requireBuilderPreparation(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, builderPreparationCapability) {
		return errors.New("install a runtime supporting bound builder guest preparation")
	}
	return nil
}

func (c *Client) BuilderSealPreparations(ctx context.Context) ([]BuilderSealPreparation, error) {
	if err := c.requireBuilderPreparation(ctx); err != nil {
		return nil, err
	}
	var items []BuilderSealPreparation
	if err := c.request(ctx, http.MethodGet, "/v1/builder-seal-preparations", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validatePreparation(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) PrepareBuilderSeal(ctx context.Context, id string) (BuilderSealPreparation, error) {
	var item BuilderSealPreparation
	if !importIDPattern.MatchString(id) {
		return item, ErrBuilderPreparation
	}
	ctx, cancel := context.WithTimeout(ctx, builderPreparationTimeout)
	defer cancel()
	if err := c.requireBuilderPreparation(ctx); err != nil {
		return item, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/builder-seal-reservations/"+id+"/prepare", struct{}{}, &item); err != nil {
		return item, err
	}
	if err := validatePreparation(item); err != nil {
		return item, err
	}
	if item.ReservationID != id || item.Stage != "prepared" {
		return item, ErrBuilderPreparation
	}
	return item, nil
}

func (c *Client) PrepareApplicationBuilderSeal(ctx context.Context, id string, inputs baseseal.Inputs) (BuilderSealPreparation, error) {
	var item BuilderSealPreparation
	if !importIDPattern.MatchString(id) || inputs.Validate() != nil {
		return item, ErrBuilderPreparation
	}
	ctx, cancel := context.WithTimeout(ctx, applicationBuilderPreparationTimeout)
	defer cancel()
	status, err := c.Status(ctx)
	if err != nil {
		return item, err
	}
	if !slices.Contains(status.Capabilities, applicationPreparationCapability) || !slices.Contains(status.Capabilities, publicSealingCapability) {
		return item, errors.New("install a runtime supporting bound application builder preparation with retained public provenance")
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/builder-seal-reservations/"+id+"/prepare-application", inputs, &item); err != nil {
		return item, err
	}
	if validatePreparation(item) != nil || item.ReservationID != id || item.Stage != "prepared" || item.Application == nil || item.Application.Inputs.SHA256 != inputs.SHA256 {
		return item, ErrBuilderPreparation
	}
	return item, nil
}
