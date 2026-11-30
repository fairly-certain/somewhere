package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const exitStatusCapability = "private-exit-status"

func (c *Client) ExitStatus(ctx context.Context, id string) (ExitStatus, error) {
	if !importIDPattern.MatchString(id) {
		return ExitStatus{}, ErrLaunchConflict
	}
	status, err := c.Status(ctx)
	if err != nil {
		return ExitStatus{}, err
	}
	if !slices.Contains(status.Capabilities, exitStatusCapability) {
		return ExitStatus{}, errors.New("install a runtime supporting private exit receipts")
	}
	var result ExitStatus
	if err := c.request(ctx, http.MethodGet, "/v1/launches/"+id+"/exit-status", nil, &result); err != nil {
		return result, err
	}
	if result.AttemptID != id || !importIDPattern.MatchString(result.MachineID) {
		return ExitStatus{}, ErrLaunchConflict
	}
	if result.Available {
		return result, validateExitStatus(result)
	}
	if result.HostBootID != "" || result.InvocationID != "" || result.Result != "" || result.Code != "" || result.Status != "" {
		return ExitStatus{}, ErrLaunchConflict
	}
	return result, nil
}
