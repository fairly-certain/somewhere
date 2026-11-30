package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const destructionReservationCapability = "machine-destruction-reservations"

type DestructionReservationRequest struct {
	RequestID string `json:"request_id"`
}

func (c *Client) requireDestructionReservations(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, destructionReservationCapability) {
		return errors.New("install a runtime supporting machine destruction reservations")
	}
	return nil
}

func (c *Client) DestructionReservations(ctx context.Context) ([]MachineDestructionReservation, error) {
	if err := c.requireDestructionReservations(ctx); err != nil {
		return nil, err
	}
	var items []MachineDestructionReservation
	if err := c.request(ctx, http.MethodGet, "/v1/machine-destruction-reservations", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateDestructionReservation(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) destructionReservationOperation(ctx context.Context, id, request string, abandon bool) (MachineDestructionReservation, error) {
	var item MachineDestructionReservation
	if !importIDPattern.MatchString(id) || !abandon && !importIDPattern.MatchString(request) {
		return item, ErrMachineDestruction
	}
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	if err := c.requireDestructionReservations(ctx); err != nil {
		return item, err
	}
	endpoint := "/v1/machines/" + id + "/destruction-reservations"
	var body any = DestructionReservationRequest{RequestID: request}
	if abandon {
		endpoint, body = "/v1/machine-destruction-reservations/"+id+"/abandon", struct{}{}
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, endpoint, body, &item); err != nil {
		return item, err
	}
	if err := validateDestructionReservation(item); err != nil {
		return item, err
	}
	if abandon && (item.ID != id || item.Stage != "abandoned") || !abandon && (item.Machine.ID != id || item.RequestID != request) {
		return item, ErrMachineDestruction
	}
	return item, nil
}

func (c *Client) ReserveMachineDestruction(ctx context.Context, id, request string) (MachineDestructionReservation, error) {
	return c.destructionReservationOperation(ctx, id, request, false)
}
func (c *Client) AbandonMachineDestruction(ctx context.Context, id string) (MachineDestructionReservation, error) {
	return c.destructionReservationOperation(ctx, id, "", true)
}
