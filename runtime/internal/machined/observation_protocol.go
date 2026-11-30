package machined

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
)

const machineObservationCapability = "machine-observations"

// machineObservationFilterCapability names the observation of one machine:
// GET /v1/observations?machine=ID observes and returns only that machine, with
// totals for that machine alone.
const machineObservationFilterCapability = "machine-observation-filter"

func (c *Client) ObserveMachines(ctx context.Context) (MachineObservations, error) {
	status, err := c.Status(ctx)
	if err != nil {
		return MachineObservations{}, err
	}
	if !slices.Contains(status.Capabilities, machineObservationCapability) {
		return MachineObservations{}, errors.New("installed runtime does not support machine observations; install a compatible management service")
	}
	return c.observations(ctx, "/v1/observations")
}

// ObserveMachine observes the machine id. A runtime without
// machine-observation-filter observes every machine, and this keeps the one
// row. The result holds no row when the runtime holds no such machine. Only the
// filtered read limits the totals to that machine.
func (c *Client) ObserveMachine(ctx context.Context, id string) (MachineObservations, error) {
	if !importIDPattern.MatchString(id) {
		return MachineObservations{}, ErrMachineNotFound
	}
	status, err := c.Status(ctx)
	if err != nil {
		return MachineObservations{}, err
	}
	if !slices.Contains(status.Capabilities, machineObservationCapability) {
		return MachineObservations{}, errors.New("installed runtime does not support machine observations; install a compatible management service")
	}
	filtered := slices.Contains(status.Capabilities, machineObservationFilterCapability)
	path := "/v1/observations"
	if filtered {
		path += "?machine=" + url.QueryEscape(id)
	}
	result, err := c.observations(ctx, path)
	if err != nil {
		return result, err
	}
	kept := []MachineObservation{}
	for _, item := range result.Machines {
		if item.Machine.ID == id {
			kept = append(kept, item)
		} else if filtered {
			return MachineObservations{}, errors.New("runtime returned another machine's observation")
		}
	}
	if len(kept) > 1 {
		return MachineObservations{}, errors.New("runtime returned one machine twice")
	}
	result.Machines = kept
	return result, nil
}

func (c *Client) observations(ctx context.Context, path string) (MachineObservations, error) {
	var result MachineObservations
	err := c.request(ctx, http.MethodGet, path, nil, &result)
	if err == nil && (result.StartedAt.IsZero() || result.CompletedAt.Before(result.StartedAt) || result.Machines == nil) {
		return MachineObservations{}, errors.New("runtime returned an inconsistent observation interval")
	}
	return result, err
}
