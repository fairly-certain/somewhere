package machined

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ErrBaseBacking refuses to destroy a machine whose volumes hold a live disk
// generation's snapshots. Destroying it would hand them to storage cleanup.
var ErrBaseBacking = errors.New("machine storage backs a live disk generation")

// baseBacking names the generation a machine still backs and why it is live.
// The runtime cannot read the CLI's configured generations, so every ready,
// unretired ordinary generation counts: configured ones are among them.
type baseBacking struct {
	MachineID    string
	GenerationID string
	Published    string
}

func (e *baseBacking) Error() string {
	if e.Published != "" {
		return fmt.Sprintf("machine %s backs disk generation %s, the source of published application base %s; publish another base before destroying it", e.MachineID, e.GenerationID, e.Published)
	}
	return fmt.Sprintf("machine %s backs live disk generation %s; retire the generation first (sw host runtime review-generation-retirement %s, then retire-disk-generation)", e.MachineID, e.GenerationID, e.GenerationID)
}

func (e *baseBacking) Is(target error) bool {
	return target == ErrBaseBacking || target == ErrMachineDestruction
}

// baseBackingRefusal returns a *baseBacking when destroying machine would
// orphan a generation that can still be cloned. Planned (partial) and
// suspension-owned generations transfer to their own cleanup as before.
func (r *Registry) baseBackingRefusal(ctx context.Context, machine string) error {
	generations, err := r.diskGenerations(ctx, machine)
	if err != nil {
		return err
	}
	var head *BasePublication
	headRead := false
	for _, g := range generations {
		if g.Stage != "ready" || g.SuspensionID != "" {
			continue
		}
		if g.SealID == "" {
			retired, err := r.generationRetired(ctx, g.ID)
			if err != nil {
				return err
			}
			if !retired {
				return &baseBacking{MachineID: machine, GenerationID: g.ID}
			}
			continue
		}
		if !headRead {
			current, err := r.ApplicationBase(ctx)
			if err != nil {
				return errors.Join(ErrMachineDestruction, err)
			}
			head, headRead = current.Publication, true
		}
		if head == nil {
			continue
		}
		source, err := r.publicationSource(ctx, *head)
		if err != nil {
			// A head whose source cannot be read cannot prove it is elsewhere.
			return errors.Join(&baseBacking{MachineID: machine, GenerationID: g.ID, Published: head.ID}, err)
		}
		if source.ID == g.ID {
			return &baseBacking{MachineID: machine, GenerationID: g.ID, Published: head.ID}
		}
	}
	return nil
}

// generationRetired reports a completed retirement: its snapshots are gone.
func (r *Registry) generationRetired(ctx context.Context, id string) (bool, error) {
	var stage string
	err := r.db.QueryRowContext(ctx, "SELECT stage FROM disk_generation_retirements WHERE generation_id=? AND stage<>'cancelled'", id).Scan(&stage)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return stage == "ready", err
}
