package machined

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
)

const launchHistoryCapability = "paged-launch-history"

// machineLaunchHistoryCapability names the paged launch history of one machine:
// GET /v1/launches/page?machine=ID returns only that machine's records, with
// the same pages, ordering and membership boundary as the whole history.
const machineLaunchHistoryCapability = "machine-launch-history"
const launchHistoryPageItems = 64

var errLaunchHistoryCursor = errors.New("invalid launch-history cursor")
var errLaunchHistoryMachine = errors.New("invalid launch-history machine")

// A cursor of one machine's history names that machine, so it cannot continue
// another machine's read or the whole history's.
type launchHistoryCursor struct {
	After   string `json:"after"`
	Through int64  `json:"through"`
	Machine string `json:"machine,omitempty"`
}
type launchHistoryPage struct {
	Attempts []LaunchAttempt `json:"attempts"`
	Through  int64           `json:"through"`
	Next     string          `json:"next,omitempty"`
}

func decodeLaunchHistoryCursor(value string) (launchHistoryCursor, error) {
	var cursor launchHistoryCursor
	if value == "" {
		return cursor, nil
	}
	if len(value) > 256 {
		return cursor, errLaunchHistoryCursor
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil {
		return cursor, errLaunchHistoryCursor
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cursor) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) || !importIDPattern.MatchString(cursor.After) || cursor.Through <= 0 || cursor.Machine != "" && !importIDPattern.MatchString(cursor.Machine) {
		return cursor, errLaunchHistoryCursor
	}
	return cursor, nil
}

// MachineLaunches reads the launch history of one machine. A runtime without
// machine-launch-history serves the whole history, which this filters.
func (c *Client) MachineLaunches(ctx context.Context, machine string) ([]LaunchAttempt, error) {
	if !importIDPattern.MatchString(machine) {
		return nil, ErrMachineNotFound
	}
	status, err := c.Status(ctx)
	if err != nil {
		return nil, err
	}
	if slices.Contains(status.Capabilities, machineLaunchHistoryCapability) {
		return c.readLaunchPages(ctx, machine)
	}
	all, err := c.launchHistory(ctx, status)
	if err != nil {
		return nil, err
	}
	result := []LaunchAttempt{}
	for _, attempt := range all {
		if attempt.MachineID == machine {
			result = append(result, attempt)
		}
	}
	return result, nil
}

func (c *Client) readLaunchHistory(ctx context.Context) ([]LaunchAttempt, error) {
	status, err := c.Status(ctx)
	if err != nil {
		return nil, err
	}
	return c.launchHistory(ctx, status)
}

func (c *Client) launchHistory(ctx context.Context, status Status) ([]LaunchAttempt, error) {
	if !slices.Contains(status.Capabilities, launchHistoryCapability) {
		var result []LaunchAttempt
		err := c.request(ctx, http.MethodGet, "/v1/launches", nil, &result)
		return result, err
	}
	return c.readLaunchPages(ctx, "")
}

// readLaunchPages collects every page of the history, or of one machine's
// history when machine is not empty, and rejects an inconsistent page.
func (c *Client) readLaunchPages(ctx context.Context, machine string) ([]LaunchAttempt, error) {
	filter := ""
	if machine != "" {
		filter = "&machine=" + url.QueryEscape(machine)
	}
	result := []LaunchAttempt{}
	cursor := ""
	previous := launchHistoryCursor{}
	for {
		var page launchHistoryPage
		if err := c.request(ctx, http.MethodGet, "/v1/launches/page?cursor="+url.QueryEscape(cursor)+filter, nil, &page); err != nil {
			return nil, err
		}
		if page.Through < 0 || cursor != "" && page.Through != previous.Through || len(page.Attempts) > launchHistoryPageItems {
			return nil, errLaunchHistoryCursor
		}
		after := previous.After
		for _, attempt := range page.Attempts {
			if !importIDPattern.MatchString(attempt.ID) || attempt.ID <= after || machine != "" && attempt.MachineID != machine {
				return nil, errLaunchHistoryCursor
			}
			after = attempt.ID
		}
		if page.Next == "" {
			return append(result, page.Attempts...), nil
		}
		next, err := decodeLaunchHistoryCursor(page.Next)
		if err != nil || len(page.Attempts) == 0 || next.After != after || next.Through != page.Through || next.After <= previous.After || next.Machine != machine {
			return nil, errLaunchHistoryCursor
		}
		result = append(result, page.Attempts...)
		cursor, previous = page.Next, next
	}
}
