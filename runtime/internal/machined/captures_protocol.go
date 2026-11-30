package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

func (c *Client) requireCaptures(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, captureCapability) {
		return errors.New("install a runtime supporting machine captures")
	}
	return nil
}

func (c *Client) long() *Client {
	longHTTP := *c.http
	longHTTP.Timeout = 0
	return &Client{http: &longHTTP, socket: c.socket, trace: c.trace}
}

// CaptureMachine captures a stopped machine under a name and request ID.
func (c *Client) CaptureMachine(ctx context.Context, machine string, q CaptureRequest) (MachineCapture, error) {
	var item MachineCapture
	if !importIDPattern.MatchString(machine) || validateCaptureRequest(q) != nil {
		return item, ErrCapture
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout+launchTimeout)
	defer cancel()
	if err := c.requireCaptures(ctx); err != nil {
		return item, err
	}
	if err := c.long().request(ctx, http.MethodPost, "/v1/machines/"+machine+"/captures", q, &item); err != nil {
		return item, err
	}
	if validateCapture(item) != nil || item.MachineID != machine || item.RequestID != q.RequestID || item.Name != q.Name || item.Stage == "planned" {
		return MachineCapture{}, ErrCapture
	}
	return item, nil
}

// Captures lists this user's captures, retired ones included.
func (c *Client) Captures(ctx context.Context) ([]MachineCapture, error) {
	if err := c.requireCaptures(ctx); err != nil {
		return nil, err
	}
	var items []MachineCapture
	if err := c.request(ctx, http.MethodGet, "/v1/captures", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if validateCapture(item) != nil {
			return nil, ErrCapture
		}
	}
	return items, nil
}

// RestoreCapture puts a stopped machine back to a capture of itself.
func (c *Client) RestoreCapture(ctx context.Context, capture string, q CaptureRestoreRequest) (CaptureRestore, error) {
	var item CaptureRestore
	if !importIDPattern.MatchString(capture) || !importIDPattern.MatchString(q.RequestID) || !importIDPattern.MatchString(q.MachineID) {
		return item, ErrCapture
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout+launchTimeout)
	defer cancel()
	if err := c.requireCaptures(ctx); err != nil {
		return item, err
	}
	if err := c.long().request(ctx, http.MethodPost, "/v1/captures/"+capture+"/restores", q, &item); err != nil {
		return item, err
	}
	if validateCaptureRestore(item) != nil || item.CaptureID != capture || item.MachineID != q.MachineID || item.RequestID != q.RequestID || item.Stage != "ready" {
		return CaptureRestore{}, ErrCapture
	}
	return item, nil
}

// CaptureRestores lists this user's restores in place.
func (c *Client) CaptureRestores(ctx context.Context) ([]CaptureRestore, error) {
	if err := c.requireCaptures(ctx); err != nil {
		return nil, err
	}
	var items []CaptureRestore
	if err := c.request(ctx, http.MethodGet, "/v1/capture-restores", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if validateCaptureRestore(item) != nil {
			return nil, ErrCapture
		}
	}
	return items, nil
}

// RetireCapture removes a capture no machine depends on.
func (c *Client) RetireCapture(ctx context.Context, capture string, q CaptureRetireRequest) (MachineCapture, error) {
	var item MachineCapture
	if !importIDPattern.MatchString(capture) || !importIDPattern.MatchString(q.RequestID) {
		return item, ErrCapture
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout)
	defer cancel()
	if err := c.requireCaptures(ctx); err != nil {
		return item, err
	}
	if err := c.long().request(ctx, http.MethodPost, "/v1/captures/"+capture+"/retirement", q, &item); err != nil {
		return item, err
	}
	if validateCapture(item) != nil || item.ID != capture || item.RetireRequestID != q.RequestID || item.Stage != "retired" {
		return MachineCapture{}, ErrCapture
	}
	return item, nil
}
