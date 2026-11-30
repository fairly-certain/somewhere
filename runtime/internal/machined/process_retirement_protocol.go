package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const processRetirementCapability = "machine-process-retirement"

type ProcessRetirementRequest struct {
	RequestID string `json:"request_id"`
	Force     bool   `json:"force"`
}

func (c *Client) requireProcessRetirements(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, processRetirementCapability) {
		return errors.New("install a runtime supporting checked machine process retirement")
	}
	return nil
}

func (c *Client) ProcessRetirements(ctx context.Context) ([]MachineProcessRetirement, error) {
	if err := c.requireProcessRetirements(ctx); err != nil {
		return nil, err
	}
	var items []MachineProcessRetirement
	if err := c.request(ctx, http.MethodGet, "/v1/machine-process-retirements", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateProcessRetirement(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) RetireMachineProcesses(ctx context.Context, reservation, request string, force bool) (MachineProcessRetirement, error) {
	var item MachineProcessRetirement
	if !importIDPattern.MatchString(reservation) || !importIDPattern.MatchString(request) {
		return item, ErrMachineDestruction
	}
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	if err := c.requireProcessRetirements(ctx); err != nil {
		return item, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/machine-destruction-reservations/"+reservation+"/retire-processes", ProcessRetirementRequest{RequestID: request, Force: force}, &item); err != nil {
		return item, err
	}
	if validateProcessRetirement(item) != nil || item.ReservationID != reservation || item.RequestID != request || item.Force != force || item.Stage != "inactive" || item.ErrorCode != "" {
		return item, ErrMachineDestruction
	}
	return item, nil
}
