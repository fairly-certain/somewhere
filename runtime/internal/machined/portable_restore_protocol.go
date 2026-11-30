package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"runtime"
	"slices"
	"time"
)

const portableRestoreCapability = "portable-backup-restores"
const portableCompleteRestoreCapability = "portable-complete-restores"

type PortableRestoreReview struct {
	Source            PortableImport `json:"source" yaml:"source"`
	RequiredHostBytes int64          `json:"required_host_bytes" yaml:"required_host_bytes"`
	RequiredPoolBytes int64          `json:"required_pool_bytes" yaml:"required_pool_bytes"`
	HostReserveBytes  int64          `json:"host_reserve_bytes" yaml:"host_reserve_bytes"`
}

func (r *Registry) ReviewPortableRestore(ctx context.Context, id string, actor uint32) (PortableRestoreReview, error) {
	source, err := r.portableImport(ctx, id, actor)
	if err != nil || source.Stage != "ready" {
		return PortableRestoreReview{}, errors.Join(ErrPortableRestore, err)
	}
	budget, err := restoreHostBudget(source.Archive)
	if err != nil || source.Archive.Manifest.Machine.Architecture != runtime.GOARCH {
		return PortableRestoreReview{}, errors.Join(ErrPortableRestore, err)
	}
	return PortableRestoreReview{Source: source, RequiredHostBytes: budget, RequiredPoolBytes: restorePoolBudget(source.Archive), HostReserveBytes: 64 << 30}, nil
}
func (r *Registry) StopPortableRestore(ctx context.Context, id string, actor uint32, force bool) (MachineStopReceipt, error) {
	item, err := r.portableRestore(ctx, id, actor)
	if err != nil || item.Machine == nil {
		return MachineStopReceipt{}, errors.Join(ErrPortableRestore, err)
	}
	attempt, err := r.stopMachine(ctx, item.Machine.ID, force, actor, portableRestoreMode)
	if err != nil && errors.Is(err, ErrLaunchConflict) && r.restoreInactive(ctx, item.Machine.ID) == nil {
		return MachineStopReceipt{MachineID: item.Machine.ID}, nil
	}
	return MachineStopReceipt{MachineID: item.Machine.ID, Launch: &attempt}, err
}

func (c *Client) requirePortableRestores(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, portableRestoreCapability) {
		return errors.New("installed runtime does not support portable VM restoration; install a compatible management service")
	}
	return nil
}
func (c *Client) PortableRestores(ctx context.Context) ([]PortableRestore, error) {
	if err := c.requirePortableRestores(ctx); err != nil {
		return nil, err
	}
	var items []PortableRestore
	if err := c.request(ctx, http.MethodGet, "/v1/portable-restores", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if validatePortableRestore(item) != nil {
			return nil, ErrPortableRestore
		}
	}
	return items, nil
}
func (c *Client) ReviewPortableRestore(ctx context.Context, id string) (PortableRestoreReview, error) {
	var item PortableRestoreReview
	if !importIDPattern.MatchString(id) {
		return item, ErrStorageRequest
	}
	if err := c.requirePortableRestores(ctx); err != nil {
		return item, err
	}
	err := c.request(ctx, http.MethodGet, "/v1/portable-imports/"+id+"/restore-review", nil, &item)
	budget, budgetErr := restoreHostBudget(item.Source.Archive)
	if err == nil && (budgetErr != nil || item.RequiredHostBytes != budget || item.RequiredPoolBytes != restorePoolBudget(item.Source.Archive) || item.HostReserveBytes != 64<<30 || item.Source.ID != id || validatePortableImport(item.Source) != nil || item.Source.Stage != "ready") {
		err = ErrPortableRestore
	}
	if err == nil && item.Source.Archive.Manifest.Schema == 2 {
		status, statusErr := c.Status(ctx)
		if statusErr != nil {
			return item, statusErr
		}
		if !slices.Contains(status.Capabilities, portableCompleteRestoreCapability) {
			return item, ErrPortableRestore
		}
	}
	return item, err
}
func (c *Client) RestorePortableBackup(ctx context.Context, request PortableRestoreRequest) (PortableRestore, error) {
	var item PortableRestore
	review, err := c.ReviewPortableRestore(ctx, request.ImportID)
	if err != nil {
		return item, err
	}
	if review.Source.Archive.Manifest.Schema == 2 {
		if err := c.requireStorageDeviceIdentities(ctx); err != nil {
			return item, err
		}
	}
	if review.Source.Archive.Manifest.Schema == 2 && request.StorageLayoutID == "" {
		request.StorageLayoutID = review.Source.Archive.Manifest.Storage.LayoutID
	}
	ctx, cancel := context.WithTimeout(ctx, rootRestoreTimeout(4*review.RequiredHostBytes))
	defer cancel()
	raw, err := json.Marshal(request)
	if err != nil {
		return item, err
	}
	q, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://forge/v1/portable-restores", bytes.NewReader(raw))
	if err != nil {
		return item, err
	}
	q.Header.Set("Content-Type", "application/json")
	stream := *c.http
	stream.Timeout = 0
	if err := c.do(q, &stream, &item); err != nil {
		return item, err
	}
	if validatePortableRestore(item) != nil || item.ImportID != request.ImportID || item.Name != request.Name || item.RequestID != request.RequestID || item.Stage != "ready" {
		return item, ErrPortableRestore
	}
	return item, nil
}
func (c *Client) StopPortableRestore(ctx context.Context, id string, force bool) (MachineStopReceipt, error) {
	var receipt MachineStopReceipt
	if !importIDPattern.MatchString(id) {
		return receipt, ErrStorageRequest
	}
	if err := c.requirePortableRestores(ctx); err != nil {
		return receipt, err
	}
	raw, err := json.Marshal(struct {
		Force bool `json:"force"`
	}{force})
	if err != nil {
		return receipt, err
	}
	q, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://forge/v1/portable-restores/"+id+"/stop", bytes.NewReader(raw))
	if err != nil {
		return receipt, err
	}
	q.Header.Set("Content-Type", "application/json")
	stream := *c.http
	stream.Timeout = launchTimeout + 5*time.Second
	err = c.do(q, &stream, &receipt)
	return receipt, err
}
