package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const resumeCapability = "paired-machine-resume"
const resumeClockCapability = "resume-clock-sync"

func (c *Client) requireResume(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, resumeCapability) || !slices.Contains(status.Capabilities, resumeClockCapability) {
		return errors.New("install a runtime supporting paired machine resume and clock synchronisation")
	}
	return nil
}
func (c *Client) Resumes(ctx context.Context) ([]MachineResume, error) {
	if err := c.requireResume(ctx); err != nil {
		return nil, err
	}
	var items []MachineResume
	if err := c.request(ctx, http.MethodGet, "/v1/machine-resumes", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if validateResume(item) != nil {
			return nil, ErrResume
		}
	}
	return items, nil
}
func (c *Client) ResumeMachine(ctx context.Context, machine, request string) (MachineResume, error) {
	var item MachineResume
	if !importIDPattern.MatchString(machine) || !importIDPattern.MatchString(request) {
		return item, ErrResume
	}
	ctx, cancel := context.WithTimeout(ctx, suspensionTimeout)
	defer cancel()
	if err := c.requireResume(ctx); err != nil {
		return item, err
	}
	transport := *c.http
	transport.Timeout = 0
	client := Client{http: &transport, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/machines/"+machine+"/resume", MachineSuspensionRequest{RequestID: request}, &item); err != nil {
		return item, err
	}
	if validateResume(item) != nil || item.MachineID != machine || item.RequestID != request || item.Stage != "ready" || item.ErrorCode != "" {
		return item, ErrResume
	}
	return item, nil
}
