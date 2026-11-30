package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const machineRetirementCapability = "machine-retirement"

type MachineRetirementRequest struct {
	RequestID string `json:"request_id"`
}

func (c *Client) requireMachineRetirements(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, machineRetirementCapability) {
		return errors.New("install a runtime supporting terminal machine retirement")
	}
	return nil
}
func (c *Client) MachineRetirements(ctx context.Context) ([]MachineRetirement, error) {
	if err := c.requireMachineRetirements(ctx); err != nil {
		return nil, err
	}
	var items []MachineRetirement
	if err := c.request(ctx, http.MethodGet, "/v1/machine-retirements", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateMachineRetirement(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}
func (c *Client) RetireMachine(ctx context.Context, account, request string) (MachineRetirement, error) {
	var item MachineRetirement
	if !importIDPattern.MatchString(account) || !importIDPattern.MatchString(request) {
		return item, ErrMachineDestruction
	}
	ctx, cancel := context.WithTimeout(ctx, accountCleanupTimeout)
	defer cancel()
	if err := c.requireMachineRetirements(ctx); err != nil {
		return item, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/machine-account-cleanups/"+account+"/retirement", MachineRetirementRequest{RequestID: request}, &item); err != nil {
		return item, err
	}
	if validateMachineRetirement(item) != nil || item.AccountCleanupID != account || item.RequestID != request {
		return item, ErrMachineDestruction
	}
	return item, nil
}
