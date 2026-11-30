package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const builderCaptureCapability = "builder-seal-capture"

type BuilderCaptureRequest struct {
	StorageLayoutID string `json:"storage_layout_id,omitempty"`
}

func (c *Client) requireBuilderCapture(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, builderCaptureCapability) {
		return errors.New("install a runtime supporting checked immutable builder capture")
	}
	return nil
}

func (c *Client) BuilderSealCaptures(ctx context.Context) ([]BuilderSealCapture, error) {
	if err := c.requireBuilderCapture(ctx); err != nil {
		return nil, err
	}
	var items []BuilderSealCapture
	if err := c.request(ctx, http.MethodGet, "/v1/builder-seal-captures", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateBuilderCapture(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) CaptureBuilderSeal(ctx context.Context, id string) (BuilderSealCapture, error) {
	return c.captureBuilderSeal(ctx, id, "")
}
func (c *Client) CaptureCompleteBuilderSeal(ctx context.Context, id, layout string) (BuilderSealCapture, error) {
	if !importIDPattern.MatchString(layout) {
		return BuilderSealCapture{}, ErrBuilderCapture
	}
	return c.captureBuilderSeal(ctx, id, layout)
}
func (c *Client) captureBuilderSeal(ctx context.Context, id, layout string) (BuilderSealCapture, error) {
	var item BuilderSealCapture
	if !importIDPattern.MatchString(id) {
		return item, ErrBuilderCapture
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout)
	defer cancel()
	if err := c.requireBuilderCapture(ctx); err != nil {
		return item, err
	}
	if layout != "" {
		status, err := c.Status(ctx)
		if err != nil {
			return item, err
		}
		if !slices.Contains(status.Capabilities, completeBuilderCaptureCapability) {
			return item, errors.New("install a runtime supporting complete builder capture")
		}
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/builder-seal-reservations/"+id+"/capture", BuilderCaptureRequest{StorageLayoutID: layout}, &item); err != nil {
		return item, err
	}
	if err := validateBuilderCapture(item); err != nil {
		return item, err
	}
	if item.ReservationID != id || item.Stage != "captured" || (layout == "") != (item.Complete == nil) || item.Complete != nil && item.Complete.Storage.Layout.ID != layout {
		return item, ErrBuilderCapture
	}
	return item, nil
}
