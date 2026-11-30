package machined

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"slices"
	"time"
)

var ErrRestoreCancellation = errors.New("portable restore cancellation is retained; retry its unchanged request or inspect its destination and files")

const restoreCancellationColumns = "id,restore_id,actor_uid,request_id,machine_id,reservation_id,retirement_id,stage,restore_sha256,archive_sha256,record"
const restoreCancellationCapability = "portable-restore-cancellation"

// SourceRecord retains the original receipt bytes. Cancellation never turns an
// incomplete restore into a ready machine or erases its recovery history.
type PortableRestoreCancellation struct {
	ID            string                `json:"id" yaml:"id"`
	RestoreID     string                `json:"restore_id" yaml:"restore_id"`
	ActorUID      uint32                `json:"actor_uid" yaml:"actor_uid"`
	RequestID     string                `json:"request_id" yaml:"request_id"`
	Force         bool                  `json:"force" yaml:"force"`
	Stage         string                `json:"stage" yaml:"stage"`
	ArchiveSHA256 string                `json:"archive_sha256,omitempty" yaml:"archive_sha256,omitempty"`
	SourceSHA256  string                `json:"restore_sha256" yaml:"restore_sha256"`
	SourceRecord  []byte                `json:"restore_record" yaml:"restore_record"`
	ReservationID string                `json:"reservation_id,omitempty" yaml:"reservation_id,omitempty"`
	Retirement    *MachineRetirement    `json:"retirement,omitempty" yaml:"retirement,omitempty"`
	Files         []CleanupFileIdentity `json:"files,omitempty" yaml:"files,omitempty"`
	Completed     []string              `json:"completed,omitempty" yaml:"completed,omitempty"`
	ErrorCode     string                `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	CreatedAt     time.Time             `json:"created_at" yaml:"created_at"`
	UpdatedAt     time.Time             `json:"updated_at" yaml:"updated_at"`
}

func (c PortableRestoreCancellation) restore() (PortableRestore, error) {
	var p PortableRestore
	d := json.NewDecoder(bytes.NewReader(c.SourceRecord))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || validatePortableRestore(p) != nil || digest(c.SourceRecord) != c.SourceSHA256 || p.ID != c.RestoreID || p.ActorUID != c.ActorUID || p.Stage == "ready" {
		return p, ErrRestoreCancellation
	}
	return p, nil
}

func validateRestoreCancellation(c PortableRestoreCancellation) error {
	p, err := c.restore()
	if err != nil || !importIDPattern.MatchString(c.ID) || !importIDPattern.MatchString(c.RequestID) || c.CreatedAt.IsZero() || c.UpdatedAt.Before(c.CreatedAt) || c.ErrorCode != "" && c.ErrorCode != "portable-restore-cancellation-incomplete" || !slices.IsSorted(c.Completed) {
		return ErrRestoreCancellation
	}
	switch c.Stage {
	case "verifying", "destroying", "reviewing", "removing", "ready":
	default:
		return ErrRestoreCancellation
	}
	if c.ReservationID != "" && (!importIDPattern.MatchString(c.ReservationID) || p.Machine == nil) {
		return ErrRestoreCancellation
	}
	if c.Retirement != nil && (p.Machine == nil || validateMachineRetirement(*c.Retirement) != nil || c.Retirement.Machine != *p.Machine || c.Retirement.ActorUID != c.ActorUID || c.Retirement.RequestID != c.RequestID || c.Retirement.ReservationID != c.ReservationID) {
		return ErrRestoreCancellation
	}
	if c.Stage == "verifying" && (c.ArchiveSHA256 != "" || c.ReservationID != "" || c.Retirement != nil) || c.Stage != "verifying" && c.ArchiveSHA256 != p.Archive.ArchiveSHA256 {
		return ErrRestoreCancellation
	}
	if p.Machine == nil && c.Stage == "destroying" || p.Machine != nil && c.Stage != "verifying" && c.Stage != "destroying" && c.Retirement == nil {
		return ErrRestoreCancellation
	}
	if (c.Stage == "verifying" || c.Stage == "destroying" || c.Stage == "reviewing") && (len(c.Files) != 0 || len(c.Completed) != 0) {
		return ErrRestoreCancellation
	}
	paths := []string{}
	for i, f := range c.Files {
		if validateCleanupFile(f) != nil || !validRestoreCleanupPath(p, f) || i > 0 && c.Files[i-1].Path >= f.Path {
			return ErrRestoreCancellation
		}
		paths = append(paths, f.Path)
	}
	for i, path := range c.Completed {
		if !slices.Contains(paths, path) || i > 0 && c.Completed[i-1] == path {
			return ErrRestoreCancellation
		}
	}
	if c.Stage == "ready" && (c.ErrorCode != "" || !slices.Equal(paths, c.Completed)) {
		return ErrRestoreCancellation
	}
	return nil
}

func scanRestoreCancellation(row interface{ Scan(...any) error }) (PortableRestoreCancellation, error) {
	var c PortableRestoreCancellation
	var id, restore, request, stage, sha string
	var actor uint32
	var machine, reservation, retirement, archive sql.NullString
	var raw []byte
	if err := row.Scan(&id, &restore, &actor, &request, &machine, &reservation, &retirement, &stage, &sha, &archive, &raw); err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || validateRestoreCancellation(c) != nil || c.ID != id || c.RestoreID != restore || c.ActorUID != actor || c.RequestID != request || c.Stage != stage || c.SourceSHA256 != sha || c.ArchiveSHA256 != archive.String || archive.Valid != (c.ArchiveSHA256 != "") || c.ReservationID != reservation.String || reservation.Valid != (c.ReservationID != "") || retirement.Valid != (c.Retirement != nil) {
		return PortableRestoreCancellation{}, ErrRestoreCancellation
	}
	p, _ := c.restore()
	if machine.Valid != (p.Machine != nil) || p.Machine != nil && machine.String != p.Machine.ID || c.Retirement != nil && retirement.String != c.Retirement.ID {
		return PortableRestoreCancellation{}, ErrRestoreCancellation
	}
	return c, nil
}

func (r *Registry) restoreCancellation(ctx context.Context, restore string) (*PortableRestoreCancellation, error) {
	c, err := scanRestoreCancellation(r.db.QueryRowContext(ctx, "SELECT "+restoreCancellationColumns+" FROM portable_restore_cancellations WHERE restore_id=?", restore))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var raw []byte
	if err := r.db.QueryRowContext(ctx, "SELECT record FROM portable_restores WHERE id=?", restore).Scan(&raw); err != nil || !bytes.Equal(raw, c.SourceRecord) {
		return nil, errors.Join(ErrRestoreCancellation, err)
	}
	return &c, nil
}

func (r *Registry) restoreCancellationBusy(ctx context.Context, restore string) error {
	c, err := r.restoreCancellation(ctx, restore)
	if err != nil {
		return err
	}
	if c != nil {
		return ErrRestoreCancellation
	}
	return nil
}

func (r *Registry) saveRestoreCancellation(ctx context.Context, c PortableRestoreCancellation) error {
	if validateRestoreCancellation(c) != nil {
		return ErrRestoreCancellation
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	var retirement any
	if c.Retirement != nil {
		retirement = c.Retirement.ID
	}
	result, err := r.db.ExecContext(ctx, `UPDATE portable_restore_cancellations SET reservation_id=?,retirement_id=?,stage=?,record=?,archive_sha256=? WHERE id=? AND restore_sha256=? AND (archive_sha256 IS NULL OR archive_sha256=?) AND (reservation_id IS NULL OR reservation_id=?) AND (retirement_id IS NULL OR retirement_id=?)`, nullableGeneration(c.ReservationID), retirement, c.Stage, raw, nullableGeneration(c.ArchiveSHA256), c.ID, c.SourceSHA256, nullableGeneration(c.ArchiveSHA256), nullableGeneration(c.ReservationID), retirement)
	return diskJournalResult(result, err)
}

func (r *Registry) PortableRestoreCancellations(ctx context.Context, actor uint32) ([]PortableRestoreCancellation, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+restoreCancellationColumns+" FROM portable_restore_cancellations WHERE actor_uid=? ORDER BY id", actor)
	if err != nil {
		return nil, err
	}
	var list []PortableRestoreCancellation
	for rows.Next() {
		c, err := scanRestoreCancellation(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		list = append(list, c)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	for _, c := range list {
		current, err := r.restoreCancellation(ctx, c.RestoreID)
		if err != nil || current == nil || !reflect.DeepEqual(*current, c) {
			return nil, errors.Join(ErrRestoreCancellation, err)
		}
	}
	return list, nil
}
