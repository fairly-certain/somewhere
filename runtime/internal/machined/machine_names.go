package machined

import (
	"context"
	"database/sql"
	"errors"
)

// Names belong to active reservations rather than immutable machine history.
// A restore reserves its name before it creates a machine. The same transaction
// that defines that machine attaches it to the restore's existing reservation.
func claimMachineName(ctx context.Context, tx *sql.Tx, machine Machine) error {
	if machine.Spec.Purpose == PortableRestorePurpose {
		result, err := tx.ExecContext(ctx, `UPDATE machine_names SET machine_id=?
WHERE name=? AND restore_id=? AND machine_id IS NULL`, machine.ID, machine.Spec.Name, machine.RequestID)
		if err != nil {
			return errors.Join(ErrDefinitionConflict, err)
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return errors.Join(ErrDefinitionConflict, err)
		}
		return nil
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO machine_names(name,machine_id) VALUES(?,?)", machine.Spec.Name, machine.ID)
	if err != nil {
		return errors.Join(ErrDefinitionConflict, err)
	}
	return nil
}
