package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const machineDestructionCapability = "machine-destruction"

type MachineDestructionRequest struct {
	RequestID string `json:"request_id"`
	Force     bool   `json:"force"`
}

func (c *Client) DestroyMachine(ctx context.Context, machine, request string, force bool) (MachineDestructionReceipt, error) {
	var item MachineDestructionReceipt
	if !importIDPattern.MatchString(machine) || !importIDPattern.MatchString(request) {
		return item, ErrMachineDestruction
	}
	ctx, cancel := context.WithTimeout(ctx, machineDestructionTimeout)
	defer cancel()
	status, err := c.Status(ctx)
	if err != nil {
		return item, err
	}
	if !slices.Contains(status.Capabilities, machineDestructionCapability) {
		return item, errors.New("install a runtime supporting resumable machine destruction")
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/machines/"+machine+"/destroy", MachineDestructionRequest{RequestID: request, Force: force}, &item); err != nil {
		return item, err
	}
	if validateMachineRetirement(item.Retirement) != nil || item.Retirement.Machine.ID != machine || item.Retirement.RequestID != request || item.Force != force {
		return item, ErrMachineDestruction
	}
	return item, nil
}
