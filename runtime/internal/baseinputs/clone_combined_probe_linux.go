//go:build linux

package baseinputs

import (
	"context"
	"errors"
	"os"
	"reflect"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

// RunCloneProbe checks inherited application state and fixed Git/SQL probes.
// A durable host campaign must separately admit and acknowledge this guest step.
func RunCloneProbe(ctx context.Context, id string) (baseverify.ProbeReceipt, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Minute)
	defer cancel()
	w, err := openCloneWorkspace(ctx, id)
	if err != nil {
		return baseverify.ProbeReceipt{}, err
	}
	defer w.close()
	e := w.envelope
	spec, err := readRepositoryProbe(w.state, e)
	if err != nil {
		return baseverify.ProbeReceipt{}, err
	}
	if err := checkCloneCompanion(w); err != nil {
		return baseverify.ProbeReceipt{}, err
	}
	writeState, write := w.state, spec
	var previous baseverify.ProbeReceipt
	if spec.Phase == "persist" {
		var prior baseverify.Envelope
		writeState, prior, write, err = openProbePredecessor(e, spec)
		if err != nil {
			return baseverify.ProbeReceipt{}, err
		}
		defer func() { _ = writeState.Close() }()
		raw, err := readOwnedSealingFile(writeState, "probe-receipt.json", 0o400, 0, 16384)
		if err != nil || decode(raw, &previous) != nil || previous.Validate(prior, write) != nil {
			return baseverify.ProbeReceipt{}, baseverify.ErrInspection
		}
	}
	if err := clearPending(w.state, "probe-receipt.json"); err != nil {
		return baseverify.ProbeReceipt{}, err
	}
	if raw, err := readOwnedSealingFile(w.state, "probe-receipt.json", 0o400, 0, 16384); err == nil {
		var receipt baseverify.ProbeReceipt
		if decode(raw, &receipt) != nil || receipt.Validate(e, spec) != nil || spec.Phase == "persist" && !sameProbeEffects(receipt, previous) {
			return receipt, baseverify.ErrInspection
		}
		return receipt, syncCloneReceipt(w.state, "probe-receipt.json")
	} else if !errors.Is(err, os.ErrNotExist) {
		return baseverify.ProbeReceipt{}, err
	}
	repositories := ""
	inspection, err := inspectCloneState(ctx, id, w, func() error {
		var err error
		repositories, err = cloneRepositoryChild(ctx, id, w.lease)
		return err
	})
	if err != nil {
		return baseverify.ProbeReceipt{}, err
	}
	oid, digest, err := probeCloneDatabase(ctx, writeState, write, e.Binding.Current.MachineID, spec.Phase == "write", localProbeSQL(e.Recipe.Data.LocalPort, w.lease))
	if err != nil {
		return baseverify.ProbeReceipt{}, err
	}
	volumes, err := probeCloneVolumes(ctx, e, spec, writeState)
	if err != nil {
		return baseverify.ProbeReceipt{}, err
	}
	if err := checkCloneCredentials(ctx, e.Binding.Current.GuestUser, w.lease); err != nil {
		return baseverify.ProbeReceipt{}, err
	}
	if err := checkCloneStorage(ctx, e.Binding.Storage, w.lease); err != nil {
		return baseverify.ProbeReceipt{}, err
	}
	if err := checkCloneIdentity(ctx, e.Binding, w.lease); err != nil {
		return baseverify.ProbeReceipt{}, err
	}
	if err := noGuestLoginProcesses(); err != nil {
		return baseverify.ProbeReceipt{}, err
	}
	if err := checkSealingLease(w.metadata, w.lease); err != nil {
		return baseverify.ProbeReceipt{}, err
	}
	schema := 1
	if spec.VolumePolicy != "" {
		schema = 2
	}
	receipt := baseverify.ProbeReceipt{Volumes: volumes, Schema: schema, Inspection: inspection, SpecSHA256: spec.SHA256(), RepositoriesSHA256: repositories, DatabaseOID: oid, DatabaseSHA256: digest, CheckedAt: time.Now().UTC()}
	if receipt.Validate(e, spec) != nil || spec.Phase == "persist" && !sameProbeEffects(receipt, previous) {
		return receipt, baseverify.ErrInspection
	}
	if err := saveJSON(w.state, "probe-receipt.json", receipt); err != nil {
		return receipt, err
	}
	return receipt, nil
}
func sameProbeEffects(a, b baseverify.ProbeReceipt) bool {
	return reflect.DeepEqual(a.Volumes, b.Volumes) && a.RepositoriesSHA256 == b.RepositoriesSHA256 && a.DatabaseOID == b.DatabaseOID && a.DatabaseSHA256 == b.DatabaseSHA256
}
func checkCloneCompanion(w *cloneWorkspace) error {
	home, err := os.OpenRoot("/home/" + w.envelope.Binding.Current.GuestUser)
	if err != nil {
		return err
	}
	defer func() { _ = home.Close() }()
	companion, err := openSealingCompanion(home, w.plan.Data.Plan.Build)
	if err != nil {
		return err
	}
	return companion.Close()
}
