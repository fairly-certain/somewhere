package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const applicationRestoreCapability = "application-restore-admission"

// Admission is explicit. Completing a recovery experiment must never add it to
// normal provisioning, credentials, bulk sleep or destruction inventory.
func (r *Registry) AdmitApplicationRestore(ctx context.Context, id string, actor uint32) (PortableRestore, error) {
	item, err := r.portableRestore(ctx, id, actor)
	if err != nil || item.Stage != "ready" || item.Machine == nil {
		return item, errors.Join(ErrPortableRestore, err)
	}
	result, err := r.db.ExecContext(ctx, `INSERT INTO application_restores(restore_id,machine_id,actor_uid)
 SELECT id,machine_id,actor_uid FROM portable_restores p
 WHERE id=? AND actor_uid=? AND stage='ready'
 AND NOT EXISTS(SELECT 1 FROM machine_retirements m WHERE m.machine_id=p.machine_id)
 ON CONFLICT(restore_id) DO UPDATE SET restore_id=excluded.restore_id
 WHERE application_restores.machine_id=excluded.machine_id AND application_restores.actor_uid=excluded.actor_uid`, id, actor)
	if err := diskJournalResult(result, err); err != nil {
		return item, err
	}
	return item, nil
}

func (r *Registry) ApplicationRestores(ctx context.Context, actor uint32) ([]PortableRestore, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+portableRestoreColumns+` FROM portable_restores p
 WHERE actor_uid=? AND EXISTS(SELECT 1 FROM application_restores a
 WHERE a.restore_id=p.id AND a.machine_id=p.machine_id AND a.actor_uid=p.actor_uid) ORDER BY id`, actor)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []PortableRestore{}
	for rows.Next() {
		item, err := scanPortableRestore(rows)
		if err != nil || item.Stage != "ready" {
			return nil, errors.Join(ErrPortableRestore, err)
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Client) requireApplicationRestores(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, applicationRestoreCapability) {
		return errors.New("install a runtime supporting explicit application restore admission")
	}
	return nil
}
func (c *Client) ApplicationRestores(ctx context.Context) ([]PortableRestore, error) {
	if err := c.requireApplicationRestores(ctx); err != nil {
		return nil, err
	}
	var items []PortableRestore
	if err := c.request(ctx, http.MethodGet, "/v1/application-restores", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if validatePortableRestore(item) != nil || item.Stage != "ready" {
			return nil, ErrPortableRestore
		}
	}
	return items, nil
}
func (c *Client) AdmitApplicationRestore(ctx context.Context, id string) (PortableRestore, error) {
	var item PortableRestore
	if !importIDPattern.MatchString(id) {
		return item, ErrStorageRequest
	}
	if err := c.requireApplicationRestores(ctx); err != nil {
		return item, err
	}
	if err := c.request(ctx, http.MethodPost, "/v1/portable-restores/"+id+"/application", struct{}{}, &item); err != nil {
		return item, err
	}
	if validatePortableRestore(item) != nil || item.ID != id || item.Stage != "ready" {
		return item, ErrPortableRestore
	}
	return item, nil
}
