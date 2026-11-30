package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const builderSealCapability = "builder-seal-reservations"

type BuilderSealRequest struct {
	RequestID       string `json:"request_id"`
	StorageLayoutID string `json:"storage_layout_id,omitempty"`
}

func (c *Client) requireBuilderSeals(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, builderSealCapability) {
		return errors.New("install a runtime supporting builder sealing reservations")
	}
	return nil
}

func (c *Client) BuilderSealReservations(ctx context.Context) ([]BuilderSealReservation, error) {
	if err := c.requireBuilderSeals(ctx); err != nil {
		return nil, err
	}
	var items []BuilderSealReservation
	if err := c.request(ctx, http.MethodGet, "/v1/builder-seal-reservations", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateBuilderSeal(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) builderSealOperation(ctx context.Context, id, request, layout string, abandon bool) (BuilderSealReservation, error) {
	var item BuilderSealReservation
	if !importIDPattern.MatchString(id) || !abandon && !importIDPattern.MatchString(request) {
		return item, ErrBuilderSeal
	}
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	if err := c.requireBuilderSeals(ctx); err != nil {
		return item, err
	}
	if layout != "" {
		if !importIDPattern.MatchString(layout) {
			return item, ErrBuilderSeal
		}
		if err := c.requireCompleteBuilderPreparation(ctx); err != nil {
			return item, err
		}
	}
	endpoint := "/v1/base-builders/" + id + "/seal-reservations"
	var body any = BuilderSealRequest{RequestID: request, StorageLayoutID: layout}
	if abandon {
		endpoint, body = "/v1/builder-seal-reservations/"+id+"/abandon", struct{}{}
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, endpoint, body, &item); err != nil {
		return item, err
	}
	if err := validateBuilderSeal(item); err != nil {
		return item, err
	}
	if abandon && (item.ID != id || item.Stage != "abandoned") || !abandon && (item.Machine.ID != id || item.RequestID != request || item.Storage.LayoutID != layout) {
		return item, ErrBuilderSeal
	}
	return item, nil
}

func (c *Client) ReserveBuilderSeal(ctx context.Context, id, request string) (BuilderSealReservation, error) {
	return c.builderSealOperation(ctx, id, request, "", false)
}
func (c *Client) AbandonBuilderSeal(ctx context.Context, id string) (BuilderSealReservation, error) {
	return c.builderSealOperation(ctx, id, "", "", true)
}

func (c *Client) requireCompleteBuilderPreparation(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, completeBuilderPreparationCapability) || !slices.Contains(status.Capabilities, storageDeviceIdentityCapability) {
		return errors.New("install a runtime supporting complete builder preparation and device identities")
	}
	return nil
}
func (c *Client) ReserveCompleteBuilderSeal(ctx context.Context, id, request, layout string) (BuilderSealReservation, error) {
	if !importIDPattern.MatchString(layout) {
		return BuilderSealReservation{}, ErrBuilderSeal
	}
	return c.builderSealOperation(ctx, id, request, layout, false)
}
