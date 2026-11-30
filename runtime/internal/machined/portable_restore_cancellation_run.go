package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

func (r *Registry) reserveRestoreCancellation(ctx context.Context, restore, request string, actor uint32, force bool) (PortableRestoreCancellation, error) {
	var c PortableRestoreCancellation
	if !importIDPattern.MatchString(restore) || !importIDPattern.MatchString(request) {
		return c, ErrStorageRequest
	}
	prior, err := scanRestoreCancellation(r.db.QueryRowContext(ctx, "SELECT "+restoreCancellationColumns+" FROM portable_restore_cancellations WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil {
		if prior.RestoreID != restore || prior.Force != force {
			return c, ErrRestoreCancellation
		}
		current, err := r.restoreCancellation(ctx, restore)
		if err != nil || current == nil {
			return c, errors.Join(ErrRestoreCancellation, err)
		}
		return *current, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return c, err
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	p, err := r.portableRestore(ctx, restore, actor)
	if err != nil || p.Stage == "ready" {
		return c, errors.Join(ErrRestoreCancellation, err)
	}
	if existing, err := r.restoreCancellation(ctx, restore); err != nil || existing != nil {
		return c, errors.Join(ErrRestoreCancellation, err)
	}
	if err := r.checkPortableRelation(ctx, p); err != nil {
		return c, err
	}
	if err := r.checkCancelledRestoreAllocations(ctx, p); err != nil {
		return c, err
	}
	if p.Machine != nil && r.guestStreams[p.Machine.ID] != 0 {
		return c, ErrRestoreCancellation
	}
	var source []byte
	if err := r.db.QueryRowContext(ctx, "SELECT record FROM portable_restores WHERE id=?", restore).Scan(&source); err != nil {
		return c, err
	}
	id, err := newResourceID()
	if err != nil {
		return c, err
	}
	now := time.Now().UTC()
	c = PortableRestoreCancellation{ID: id, RestoreID: restore, ActorUID: actor, RequestID: request, Force: force, Stage: "verifying", SourceSHA256: digest(source), SourceRecord: source, CreatedAt: now, UpdatedAt: now}
	if validateRestoreCancellation(c) != nil {
		return c, ErrRestoreCancellation
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return c, err
	}
	var machine any
	if p.Machine != nil {
		machine = p.Machine.ID
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO portable_restore_cancellations(id,restore_id,actor_uid,request_id,machine_id,stage,restore_sha256,record) VALUES(?,?,?,?,?,'verifying',?,?)", c.ID, restore, actor, request, machine, c.SourceSHA256, raw)
	return c, err
}

func (r *Registry) verifyCancelledRestoreArchive(ctx context.Context, c PortableRestoreCancellation) error {
	p, err := c.restore()
	if err != nil {
		return err
	}
	source, err := r.portableImport(ctx, p.ImportID, p.ActorUID)
	if err != nil || source.Stage != "ready" || !reflect.DeepEqual(source.Archive, p.Archive) {
		return errors.Join(ErrRestoreCancellation, err)
	}
	root, err := r.openPortableImport(source, false)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	checked, err := runtimebackup.Verify(ctx, filepath.Join(root.Name(), "backup.forge"), p.Archive.ArchiveSHA256)
	if err != nil || !reflect.DeepEqual(checked, p.Archive) {
		return errors.Join(ErrRestoreCancellation, err)
	}
	return nil
}

// The per-restore operation lock excludes preparation and both identity recipes.
// Existing destruction owners retain all process, disk and account authority.
func (r *Registry) CancelPortableRestore(ctx context.Context, restore, request string, actor uint32, force bool) (c PortableRestoreCancellation, resultErr error) {
	if !importIDPattern.MatchString(restore) || !importIDPattern.MatchString(request) {
		return c, ErrStorageRequest
	}
	source, err := r.portableRestore(ctx, restore, actor)
	if err != nil || source.Stage == "ready" {
		return c, errors.Join(ErrRestoreCancellation, err)
	}
	ctx, timeout := context.WithTimeout(ctx, cancellationTimeout(source))
	defer timeout()
	finish, err := r.beginPortableRestoreOperation(ctx, portableRestoreKey{actor, source.RequestID}, true, nil)
	if err != nil {
		return c, err
	}
	defer finish()
	c, err = r.reserveRestoreCancellation(ctx, restore, request, actor, force)
	if err != nil {
		return c, err
	}
	if c.Stage == "ready" {
		return c, nil
	}
	defer func() {
		if resultErr == nil {
			return
		}
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finish()
		current, err := r.restoreCancellation(cleanup, c.RestoreID)
		if err != nil || current == nil {
			resultErr = errors.Join(resultErr, err)
			return
		}
		if current.Stage != "ready" {
			current.ErrorCode = "portable-restore-cancellation-incomplete"
			current.UpdatedAt = time.Now().UTC()
			resultErr = errors.Join(resultErr, r.saveRestoreCancellation(cleanup, *current))
		}
		c = *current
	}()
	advance := func(next string) error {
		c.Stage, c.ErrorCode, c.UpdatedAt = next, "", time.Now().UTC()
		return r.saveRestoreCancellation(ctx, c)
	}
	p, err := c.restore()
	if err != nil {
		return c, err
	}
	if err := r.verifyCancelledRestoreArchive(ctx, c); err != nil {
		return c, err
	}
	if c.Stage == "verifying" {
		c.ArchiveSHA256 = p.Archive.ArchiveSHA256
		next := "reviewing"
		if p.Machine != nil {
			next = "destroying"
		}
		if err := advance(next); err != nil {
			return c, err
		}
	}
	if c.Stage == "destroying" {
		receipt, err := r.DestroyMachine(ctx, p.Machine.ID, c.RequestID, c.ActorUID, c.Force)
		if err != nil {
			return c, err
		}
		current, err := r.restoreCancellation(ctx, c.RestoreID)
		if err != nil || current == nil {
			return c, errors.Join(ErrRestoreCancellation, err)
		}
		c = *current
		c.Retirement = &receipt.Retirement
		if err := advance("reviewing"); err != nil {
			return c, err
		}
	}
	if c.Stage == "reviewing" {
		files, err := r.reviewRestoreCancellationFiles(ctx, c)
		if err != nil {
			return c, err
		}
		c.Files = files
		if err := advance("removing"); err != nil {
			return c, err
		}
	}
	if c.Stage == "removing" {
		// This cache dies with this worker. Every step still reopens and checks
		// the whole namespace; only unchanged inode content can reuse a digest.
		cache := newCleanupContentCache()
		defer cache.close()
		for _, entry := range restoreRemovalOrder(c.Files) {
			if slices.Contains(c.Completed, entry.Path) {
				continue
			}
			if err := r.removeRestoreCancellationFile(ctx, c, entry, cache); err != nil {
				return c, err
			}
			c.Completed = append(c.Completed, entry.Path)
			slices.Sort(c.Completed)
			if err := advance(c.Stage); err != nil {
				return c, err
			}
		}
		if err := r.restoreCancellationFilesAbsent(ctx, c); err != nil {
			return c, err
		}
		c.Stage, c.ErrorCode, c.UpdatedAt = "ready", "", time.Now().UTC()
		if err := r.completeRestoreCancellation(ctx, c); err != nil {
			return c, err
		}
	}
	return c, nil
}

func (r *Registry) completeRestoreCancellation(ctx context.Context, c PortableRestoreCancellation) error {
	if validateRestoreCancellation(c) != nil || c.Stage != "ready" {
		return ErrRestoreCancellation
	}
	p, _ := c.restore()
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if p.Machine == nil {
		result, err := tx.ExecContext(ctx, "DELETE FROM machine_names WHERE name=? AND restore_id=? AND machine_id IS NULL", p.Name, p.ID)
		if err := diskJournalResult(result, err); err != nil {
			return err
		}
	}
	result, err := tx.ExecContext(ctx, "UPDATE portable_restore_cancellations SET stage='ready',record=? WHERE id=? AND stage='removing' AND restore_sha256=?", raw, c.ID, c.SourceSHA256)
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	return tx.Commit()
}
