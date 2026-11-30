package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const suspensionCapability = "paired-suspend-capture"

type MachineSuspensionRequest struct {
	RequestID string `json:"request_id"`
}

func (c *Client) requireSuspension(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, suspensionCapability) {
		return errors.New("install a runtime supporting paired suspension capture")
	}
	return nil
}
func (c *Client) Suspensions(ctx context.Context) ([]MachineSuspension, error) {
	if err := c.requireSuspension(ctx); err != nil {
		return nil, err
	}
	var items []MachineSuspension
	if err := c.request(ctx, http.MethodGet, "/v1/machine-suspensions", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateSuspension(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}
func (c *Client) SuspendMachine(ctx context.Context, machine, request string) (MachineSuspension, error) {
	var item MachineSuspension
	if !importIDPattern.MatchString(machine) || !importIDPattern.MatchString(request) {
		return item, ErrSuspension
	}
	ctx, cancel := context.WithTimeout(ctx, suspensionTimeout)
	defer cancel()
	if err := c.requireSuspension(ctx); err != nil {
		return item, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/machines/"+machine+"/suspend", MachineSuspensionRequest{RequestID: request}, &item); err != nil {
		return item, err
	}
	if validateSuspension(item) != nil || item.Machine.ID != machine || item.RequestID != request || item.Stage != "ready" || item.ErrorCode != "" {
		return item, ErrSuspension
	}
	return item, nil
}

func (c *Client) AbandonSuspension(ctx context.Context, id string) (MachineSuspension, error) {
	var item MachineSuspension
	if !importIDPattern.MatchString(id) {
		return item, ErrSuspension
	}
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	if err := c.requireSuspension(ctx); err != nil {
		return item, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/machine-suspensions/"+id+"/abandon", struct{}{}, &item); err != nil {
		return item, err
	}
	if validateSuspension(item) != nil || item.ID != id || item.Stage != "abandoned" || item.ErrorCode != "" {
		return item, ErrSuspension
	}
	return item, nil
}
