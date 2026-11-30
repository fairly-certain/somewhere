package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const dataVolumeCapability = "data-volume-staging"

func (c *Client) requireDataVolumes(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, dataVolumeCapability) {
		return errors.New("install a runtime supporting data-volume staging")
	}
	return nil
}

func (c *Client) DataVolumes(ctx context.Context) ([]DataVolume, error) {
	if err := c.requireDataVolumes(ctx); err != nil {
		return nil, err
	}
	var items []DataVolume
	if err := c.request(ctx, http.MethodGet, "/v1/data-volumes", nil, &items); err != nil {
		return nil, err
	}
	for _, v := range items {
		if err := validateDataVolume(v); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) PrepareDataVolume(ctx context.Context, machine string, q DataVolumeRequest) (DataVolume, error) {
	var v DataVolume
	if !importIDPattern.MatchString(machine) || validateDataVolumeRequest(q) != nil {
		return v, ErrDataVolume
	}
	ctx, cancel := context.WithTimeout(ctx, diskPrepareTimeout)
	defer cancel()
	if err := c.requireDataVolumes(ctx); err != nil {
		return v, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/machines/"+machine+"/data-volumes", q, &v); err != nil {
		return v, err
	}
	if validateDataVolume(v) != nil || v.MachineID != machine || v.RequestID != q.RequestID || v.Key != q.Key || v.CapacityBytes != q.CapacityBytes || v.Stage != "ready" || v.ErrorCode != "" {
		return DataVolume{}, ErrDataVolume
	}
	return v, nil
}
