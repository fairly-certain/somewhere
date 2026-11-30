package machined

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

//go:embed builder_storage.py
var builderStorageProgram string

const builderStorageTimeout = 2*diskPrepareTimeout + 4*launchTimeout

func builderStorageRecipeSHA() string {
	return digest([]byte(builderStorageProgram + "\n" + builderStorageProfileJSON))
}

func (r *Registry) runBuilderStorageGuest(ctx context.Context, b BuilderStorage, attempt LaunchAttempt, action string) (BuilderStorageReceipt, error) {
	input := BuilderStorageReceipt{Binding: builderStorageBinding(b, attempt), OwnerID: b.ID, Action: action, StorageSHA256: layoutDigest(b.Layout), Filesystems: b.Filesystems}
	if current := builderStorageRecipeSHA(); b.RecipeSHA256 != current {
		return input, errors.Join(ErrBuilderStorage, fmt.Errorf("builder storage recipe sha256:%s differs from this runtime's sha256:%s; finish it with the runtime that started it", b.RecipeSHA256, current))
	}
	devices, err := r.checkedGuestStorageDevices(ctx, b.Layout, attempt)
	if err != nil {
		return input, errors.Join(ErrBuilderStorage, err)
	}
	input.Devices = devices
	raw, err := json.Marshal(input)
	if err != nil {
		return input, err
	}
	connection, err := r.launcher.OpenControl(ctx, attempt)
	if err != nil {
		return input, err
	}
	var output, diagnostic preparationOutput
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", ExpectedBootID: input.Binding.GuestBootID, User: "root", Directory: "/", Argv: []string{"/usr/bin/python3", "-I", "-c", builderStorageProgram, string(raw), builderStorageProfileJSON}, Environment: map[string]string{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}}, guestcontrol.Streams{Output: &output, Error: &diagnostic})
	if err != nil || result.ExitCode != 0 || result.Ready.BootID != input.Binding.GuestBootID {
		// Guest stderr is never retained; the exit status and the recipe's
		// refusing line, the one fixed token it may print, name the refusal.
		var cause error
		if err == nil && result.ExitCode != 0 {
			cause = fmt.Errorf("guest builder storage recipe (%s) exited with status %d%s", action, result.ExitCode, builderStorageRefusalLine(diagnostic.Bytes()))
		} else if err == nil {
			cause = errors.New("guest answered from a different boot")
		}
		return input, errors.Join(ErrBuilderStorage, cause, err)
	}
	var receipt BuilderStorageReceipt
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) || !reflect.DeepEqual(receipt, input) {
		return receipt, ErrBuilderStorage
	}
	after, err := r.checkedGuestStorageDevices(ctx, b.Layout, attempt)
	if err != nil || !reflect.DeepEqual(after, devices) {
		return receipt, errors.Join(ErrBuilderStorage, err)
	}
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	current, err := r.launchAttempt(ctx, attempt.ID)
	if err != nil || current.Stage != "running" || current.Desired != "running" || current.Process.GuestBootID != input.Binding.GuestBootID || current.Process.InvocationID != input.Binding.InvocationID || !builderStorageLaunchMatches(b, b.Boots[len(b.Boots)-1], current) {
		return receipt, errors.Join(ErrBuilderStorage, err)
	}
	return receipt, nil
}

func (r *Registry) advanceBuilderStorage(ctx context.Context, b *BuilderStorage, stage string) error {
	changed := b.Stage != stage
	b.Stage, b.ErrorCode, b.UpdatedAt = stage, "", time.Now().UTC()
	if err := r.saveBuilderStorage(ctx, *b); err != nil {
		return err
	}
	if changed {
		r.logStage(ctx, "builder storage", stage, slog.String("builder_id", b.ID), slog.String("machine_id", b.Machine.ID), slog.String("request_id", b.Request.RequestID))
	}
	return nil
}

// An observation timeout never creates a new boot. A new epoch requires a
// positive inactive observation of the preceding attempt, retained by ID.
func (r *Registry) ensureBuilderStorageBoot(ctx context.Context, b *BuilderStorage, action string) (LaunchAttempt, error) {
	reuse := len(b.Boots) > 0 && builderStorageAction(b.Boots[len(b.Boots)-1].Phase) == action && b.Boots[len(b.Boots)-1].Receipt == nil
	if reuse {
		last := &b.Boots[len(b.Boots)-1]
		a, err := scanLaunch(r.db.QueryRowContext(ctx, "SELECT "+launchColumns+" FROM launch_attempts WHERE actor_uid=? AND request_id=?", b.ActorUID, last.RequestID))
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return a, err
		}
		if err == nil {
			if !builderStorageLaunchMatches(*b, *last, a) {
				return a, ErrBuilderStorage
			}
			r.launchMu.Lock()
			a, err = r.observeLaunch(ctx, a)
			r.launchMu.Unlock()
			if err != nil {
				return a, err
			}
			if launchTerminal(a.Stage) {
				observation, err := r.launcher.Observe(ctx, a)
				if err != nil || !observation.Inactive {
					return a, errors.Join(ErrBuilderStorage, err)
				}
				last.AttemptID = a.ID
				reuse = false
			}
		}
	}
	if !reuse {
		if len(b.Boots) >= 64 {
			return LaunchAttempt{}, ErrBuilderStorage
		}
		phase := fmt.Sprintf("%s-%d", action, len(b.Boots))
		b.Boots = append(b.Boots, BuilderStorageBoot{Phase: phase, RequestID: portableBootRequest(b.ID, phase)})
		if err := r.advanceBuilderStorage(ctx, b, b.Stage); err != nil {
			return LaunchAttempt{}, err
		}
	}
	last := &b.Boots[len(b.Boots)-1]
	a, err := r.startIsolatedBoot(ctx, b.Machine, b.ActorUID, b.ID, last.Phase)
	if err != nil {
		return a, err
	}
	last.AttemptID = a.ID
	if !builderStorageLaunchMatches(*b, *last, a) {
		return a, ErrBuilderStorage
	}
	return a, r.advanceBuilderStorage(ctx, b, b.Stage)
}

func (r *Registry) stopBuilderStorageInitialization(ctx context.Context, b BuilderStorage) error {
	last := b.Boots[len(b.Boots)-1]
	a, err := r.launchAttempt(ctx, last.AttemptID)
	if err != nil || last.Receipt == nil || builderStorageAction(last.Phase) != "initialize" || !builderStorageLaunchMatches(b, last, a) {
		return errors.Join(ErrBuilderStorage, err)
	}
	if !launchTerminal(a.Stage) {
		a, err = r.stopMachine(ctx, b.Machine.ID, false, b.ActorUID, portableRestoreMode)
		if err != nil {
			return err
		}
	}
	observation, err := r.launcher.Observe(ctx, a)
	if err != nil || !observation.Inactive {
		return errors.Join(ErrBuilderStorage, err)
	}
	return nil
}

func (r *Registry) finishBuilderStorage(ctx context.Context, b *BuilderStorage) error {
	last := b.Boots[len(b.Boots)-1]
	err := r.stopIsolatedBoot(ctx, b.Machine.ID, b.ActorUID, last.AttemptID)
	if err == nil {
		return r.advanceBuilderStorage(ctx, b, "ready")
	}
	// Preserve the preceding verification receipt. After an unexpected guest
	// exit, a new cold verification can prove the mounts without reformatting.
	a, readErr := r.launchAttempt(ctx, last.AttemptID)
	if readErr != nil || !launchTerminal(a.Stage) {
		return errors.Join(err, readErr)
	}
	observation, observeErr := r.launcher.Observe(ctx, a)
	if observeErr != nil || !observation.Inactive {
		return errors.Join(err, observeErr)
	}
	return errors.Join(err, r.advanceBuilderStorage(ctx, b, "verifying"))
}

func builderStorageWorkKey(b BuilderStorage) portableRestoreKey {
	return portableRestoreKey{b.ActorUID, "builder-storage:" + b.Request.RequestID}
}

// CreateBuilderStorage owns allocation, formatting, a distinct cold mount
// verification and shutdown. Completed replay only returns retained metadata.
func (r *Registry) CreateBuilderStorage(ctx context.Context, q BuilderStorageRequest, actor uint32) (b BuilderStorage, resultErr error) {
	// Each phase sets its step before acting, so any refusal names the phase it
	// stopped in. A step named further in, such as image-admission, keeps precedence.
	step := builderStepRequest
	defer func() { resultErr = failedAt(step, resultErr) }()
	if len(q.Data) == 0 {
		q.Data = nil
	}
	if err := validateBuilderStorageRequest(q); err != nil {
		return b, err
	}
	step = builderStepOperation
	ctx, cancel := context.WithTimeout(ctx, builderStorageTimeout)
	defer cancel()
	finish, err := r.beginPortableRestoreOperation(ctx, portableRestoreKey{actor, "builder-storage:" + q.RequestID}, false, cancel)
	if err != nil {
		return b, err
	}
	defer finish()
	step = builderStepReserve
	b, err = r.reserveBuilderStorage(ctx, q, actor)
	if err != nil || b.Stage == "ready" {
		return b, err
	}
	state, err := r.beginMachineState(ctx, b.Machine.ID)
	if err != nil {
		return b, err
	}
	defer state()
	defer func() {
		if resultErr == nil {
			return
		}
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		current, err := r.builderStorage(cleanup, b.ID)
		if err != nil {
			resultErr = errors.Join(resultErr, err)
			return
		}
		current.ErrorCode, current.UpdatedAt = "builder-storage-incomplete", time.Now().UTC()
		resultErr = errors.Join(resultErr, r.saveBuilderStorage(cleanup, current))
		b = current
	}()
	step = builderStepAllocate
	if err := r.preparationBusy(ctx, b.Machine.ID); err != nil {
		return b, err
	}
	b, err = r.allocateBuilderStorage(ctx, b)
	if err != nil {
		return b, err
	}
	if b.Stage == "initializing" {
		step = builderStepInitializeBoot
		a, err := r.ensureBuilderStorageBoot(ctx, &b, "initialize")
		if err != nil {
			return b, err
		}
		step = builderStepInitialize
		receipt, err := r.runBuilderStorageGuest(ctx, b, a, "initialize")
		if err != nil {
			return b, err
		}
		b.Boots[len(b.Boots)-1].Receipt = &receipt
		if err := r.advanceBuilderStorage(ctx, &b, "rebooting"); err != nil {
			return b, err
		}
	}
	if b.Stage == "rebooting" {
		step = builderStepReboot
		if err := r.stopBuilderStorageInitialization(ctx, b); err != nil {
			return b, err
		}
		if err := r.advanceBuilderStorage(ctx, &b, "verifying"); err != nil {
			return b, err
		}
	}
	if b.Stage == "verifying" {
		step = builderStepVerifyBoot
		a, err := r.ensureBuilderStorageBoot(ctx, &b, "verify")
		if err != nil {
			return b, err
		}
		step = builderStepVerify
		receipt, err := r.runBuilderStorageGuest(ctx, b, a, "verify")
		if err != nil {
			return b, err
		}
		b.Boots[len(b.Boots)-1].Receipt = &receipt
		if err := r.advanceBuilderStorage(ctx, &b, "stopping"); err != nil {
			return b, err
		}
	}
	if b.Stage == "stopping" {
		step = builderStepStop
		if err := r.finishBuilderStorage(ctx, &b); err != nil {
			return b, err
		}
	}
	return b, nil
}

// builderStorageRefusalLine reads the one diagnostic the recipe prints, the
// line of builder_storage.py whose check refused, as " at builder_storage.py
// line N". Anything else on stderr is dropped unread.
func builderStorageRefusalLine(data []byte) string {
	line, ok := strings.CutPrefix(strings.TrimSuffix(string(data), "\n"), "builder storage refused at line ")
	if !ok || line == "" || len(line) > 5 || strings.Trim(line, "0123456789") != "" {
		return ""
	}
	return " at builder_storage.py line " + line
}
