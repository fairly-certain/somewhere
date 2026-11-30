package machined

import (
	"context"
	"database/sql"
	"errors"
)

func publicBuildWorkKey(w PublicBuild) portableRestoreKey {
	return portableRestoreKey{actor: w.ActorUID, request: portableBootRequest(w.ID, "public-build")}
}

func (r *Registry) beginPublicBuildOperation(ctx context.Context, w PublicBuild) (context.Context, func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	finish, err := r.beginPortableRestoreOperation(ctx, publicBuildWorkKey(w), false, cancel)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	release, err := r.beginMachineState(ctx, w.Review.Target.MachineID)
	if err != nil {
		cancel()
		finish()
		return nil, nil, err
	}
	return ctx, func() { release(); cancel(); finish() }, nil
}

func (r *Registry) cancelPublicBuildOperation(ctx context.Context, machine string) (func(), error) {
	var id string
	err := r.db.QueryRowContext(ctx, "SELECT id FROM public_base_builds WHERE machine_id=?", machine).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	w, err := r.publicBuild(ctx, id)
	if err != nil {
		return nil, err
	}
	return r.beginPortableRestoreOperation(ctx, publicBuildWorkKey(w), true, func() {})
}
