package machined

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
)

const machineCapability = "machine-definitions"
const baseBuilderCapability = "base-builders"

func (c *Client) DefineMachine(ctx context.Context, request DefineMachineRequest) (MachineReceipt, error) {
	return c.defineMachine(ctx, request, "")
}

func (c *Client) DefineBaseBuilder(ctx context.Context, request DefineMachineRequest) (MachineReceipt, error) {
	return c.defineMachine(ctx, request, BaseBuilderPurpose)
}

func (c *Client) defineMachine(ctx context.Context, request DefineMachineRequest, purpose string) (MachineReceipt, error) {
	var receipt MachineReceipt
	status, err := c.Status(ctx)
	if err != nil {
		return receipt, err
	}
	if !slices.Contains(status.Capabilities, machineCapability) {
		return receipt, fmt.Errorf("installed runtime does not support machine definitions; install a compatible management service")
	}
	endpoint := "/v1/machines"
	if purpose == BaseBuilderPurpose {
		if !slices.Contains(status.Capabilities, baseBuilderCapability) {
			return receipt, errors.New("installed runtime does not support base builders; install a compatible management service")
		}
		endpoint = "/v1/base-builders"
	}
	err = c.request(ctx, http.MethodPost, endpoint, request, &receipt)
	if err != nil {
		return receipt, err
	}
	expected := request.Spec
	expected.Purpose = purpose
	if receipt.Machine.Spec != expected || receipt.Machine.RequestID != request.RequestID || !importIDPattern.MatchString(receipt.Machine.ID) || receipt.Machine.State != "defined" {
		return MachineReceipt{}, fmt.Errorf("runtime returned an inconsistent machine definition")
	}
	return receipt, nil
}

func (c *Client) Machines(ctx context.Context) ([]Machine, error) {
	var items []Machine
	err := c.request(ctx, http.MethodGet, "/v1/machines", nil, &items)
	return items, err
}

func (c *Client) Machine(ctx context.Context, id string) (Machine, error) {
	if !importIDPattern.MatchString(id) {
		return Machine{}, ErrMachineNotFound
	}
	var machine Machine
	err := c.request(ctx, http.MethodGet, "/v1/machines/"+id, nil, &machine)
	return machine, err
}
