package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const bootLogCapability = "private-boot-log"

func (c *Client) BootLog(ctx context.Context, id string) (BootLog, error) {
	if !importIDPattern.MatchString(id) {
		return BootLog{}, ErrLaunchConflict
	}
	status, err := c.Status(ctx)
	if err != nil {
		return BootLog{}, err
	}
	if !slices.Contains(status.Capabilities, bootLogCapability) {
		return BootLog{}, errors.New("install a runtime supporting private boot diagnostics")
	}
	var result BootLog
	if err := c.request(ctx, http.MethodGet, "/v1/launches/"+id+"/boot-log", nil, &result); err != nil {
		return BootLog{}, err
	}
	if !slices.Contains([]string{"unavailable", "open-or-interrupted", "finished", "io-error"}, result.CaptureState) || result.AttemptID != id || !importIDPattern.MatchString(result.MachineID) || result.LimitBytes != bootLogLimit || len(result.Data) > bootLogLimit {
		return BootLog{}, errors.New("inconsistent boot log response")
	}
	return result, nil
}
