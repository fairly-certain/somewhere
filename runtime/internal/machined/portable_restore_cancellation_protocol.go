package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"
)

func cancellationTimeout(p PortableRestore) time.Duration {
	var size int64
	for _, v := range p.Archive.Manifest.Volumes {
		size += v.Bytes
	}
	return machineDestructionTimeout + rootRestoreTimeout(32*size)
}

func (c *Client) requireRestoreCancellation(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, restoreCancellationCapability) {
		return errors.New("installed runtime does not support portable restore cancellation; install a compatible management service")
	}
	return nil
}

func (c *Client) PortableRestoreCancellations(ctx context.Context) ([]PortableRestoreCancellation, error) {
	if err := c.requireRestoreCancellation(ctx); err != nil {
		return nil, err
	}
	var list []PortableRestoreCancellation
	if err := c.request(ctx, http.MethodGet, "/v1/portable-restore-cancellations", nil, &list); err != nil {
		return nil, err
	}
	for _, item := range list {
		if validateRestoreCancellation(item) != nil {
			return nil, ErrRestoreCancellation
		}
	}
	return list, nil
}

func (c *Client) CancelPortableRestore(ctx context.Context, restore, request string, force bool) (PortableRestoreCancellation, error) {
	var item PortableRestoreCancellation
	if !importIDPattern.MatchString(restore) || !importIDPattern.MatchString(request) {
		return item, ErrStorageRequest
	}
	if err := c.requireRestoreCancellation(ctx); err != nil {
		return item, err
	}
	list, err := c.PortableRestores(ctx)
	if err != nil {
		return item, err
	}
	var p *PortableRestore
	for i := range list {
		if list[i].ID == restore {
			p = &list[i]
			break
		}
	}
	if p == nil {
		return item, ErrRestoreCancellation
	}
	ctx, cancel := context.WithTimeout(ctx, cancellationTimeout(*p))
	defer cancel()
	raw, err := json.Marshal(struct {
		RequestID string `json:"request_id"`
		Force     bool   `json:"force"`
	}{request, force})
	if err != nil {
		return item, err
	}
	q, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://forge/v1/portable-restores/"+restore+"/cancel", bytes.NewReader(raw))
	if err != nil {
		return item, err
	}
	q.Header.Set("Content-Type", "application/json")
	stream := *c.http
	stream.Timeout = 0
	if err := c.do(q, &stream, &item); err != nil {
		return item, err
	}
	if validateRestoreCancellation(item) != nil || item.RestoreID != restore || item.RequestID != request || item.Force != force || item.Stage != "ready" {
		return item, ErrRestoreCancellation
	}
	return item, nil
}
