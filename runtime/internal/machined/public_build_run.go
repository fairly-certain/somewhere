package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

const publicBuildTimeout = 90 * time.Minute

// publicBuildLogTail bounds the guest build log the runtime keeps in memory.
const publicBuildLogTail = 64 << 10

// tailBuffer keeps the last limit bytes written to it.
type tailBuffer struct {
	limit     int
	data      []byte
	truncated bool
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.data = append(t.data, p...)
	if len(t.data) > t.limit {
		t.data = append([]byte(nil), t.data[len(t.data)-t.limit:]...)
		t.truncated = true
	}
	return len(p), nil
}

func (t *tailBuffer) String() string { return strings.ToValidUTF8(string(t.data), "?") }

// LastLines returns the last n non-empty lines, joined with "; ".
func (t *tailBuffer) LastLines(n int) string {
	var lines []string
	for line := range strings.SplitSeq(t.String(), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "; ")
}

type publicBuildResultOutput struct{ bytes.Buffer }

func (w *publicBuildResultOutput) Write(data []byte) (int, error) {
	// JSON base64 expands the bounded producer receipt. Leave room for its
	// execution binding without widening other guest acknowledgement limits.
	if w.Len()+len(data) > 2*basework.MaxReceiptBytes {
		return 0, ErrPublicBuild
	}
	return w.Buffer.Write(data)
}

func (r *Registry) publicBuildExecutionBoot(ctx context.Context, w PublicBuild, boot string) error {
	rows, err := r.db.QueryContext(ctx, "SELECT attempt_id,created_at FROM public_base_build_runs WHERE build_id=? AND guest_boot_id=?", w.ID, boot)
	if err != nil {
		return err
	}
	var attempts []string
	for rows.Next() {
		var id, created string
		if err := rows.Scan(&id, &created); err != nil {
			_ = rows.Close()
			return err
		}
		when, err := time.Parse(time.RFC3339Nano, created)
		if err != nil || when.Before(w.CreatedAt) || !importIDPattern.MatchString(id) {
			_ = rows.Close()
			return ErrPublicBuild
		}
		attempts = append(attempts, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	if len(attempts) == 0 {
		return ErrPublicBuild
	}
	for _, id := range attempts {
		a, err := r.launchAttempt(ctx, id)
		if err != nil || a.MachineID != w.Review.Target.MachineID || a.Plan.Root.ID != w.Review.Target.RootID || a.Plan.Root.GUID != w.Review.Target.RootGUID || layoutDigest(a.Plan.StorageLayout) != w.LayoutSHA256 || a.Process.GuestBootID != boot {
			return errors.Join(ErrPublicBuild, err)
		}
	}
	return nil
}

func (r *Registry) publicBuildReadyInputs(ctx context.Context, w PublicBuild) error {
	files, err := r.publicBuildFiles(ctx, w)
	if err != nil {
		return err
	}
	for _, f := range files {
		if f.AttemptID == "" {
			return ErrPublicBuild
		}
	}
	pin, err := r.publicBuildPin(ctx, w)
	if err != nil || pin == nil {
		return errors.Join(ErrPublicBuild, err)
	}
	return nil
}

func (r *Registry) retainPublicBuildRun(ctx context.Context, w *PublicBuild, attempt LaunchAttempt) error {
	w.Stage, w.UpdatedAt = "building", time.Now().UTC()
	raw, err := json.Marshal(w)
	if err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, "UPDATE public_base_builds SET stage=?,record=? WHERE id=? AND stage IN ('planned','building')", w.Stage, raw, w.ID)
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO public_base_build_runs(build_id,attempt_id,guest_boot_id,created_at) VALUES(?,?,?,?) ON CONFLICT(build_id,attempt_id) DO NOTHING", w.ID, attempt.ID, attempt.Process.GuestBootID, w.UpdatedAt.Format(time.RFC3339Nano)); err != nil {
		return err
	}
	var boot string
	if err := tx.QueryRowContext(ctx, "SELECT guest_boot_id FROM public_base_build_runs WHERE build_id=? AND attempt_id=?", w.ID, attempt.ID).Scan(&boot); err != nil || boot != attempt.Process.GuestBootID {
		return errors.Join(ErrPublicBuild, err)
	}
	return tx.Commit()
}

// RunPublicBuild selects its complete command from retained metadata. It never
// accepts caller arguments, environment, stdin, executable or success fields.
func (r *Registry) RunPublicBuild(ctx context.Context, id string, actor uint32) (PublicBuild, error) {
	ctx, cancel := context.WithTimeout(ctx, publicBuildTimeout)
	defer cancel()
	w, err := r.publicBuild(ctx, id)
	if err != nil || w.ActorUID != actor {
		return w, errors.Join(ErrPublicBuild, err)
	}
	if w.Stage == "ready" {
		return w, nil
	}
	ctx, finish, err := r.beginPublicBuildOperation(ctx, w)
	if err != nil {
		return w, err
	}
	defer finish()
	w, err = r.publicBuild(ctx, id)
	if err != nil || w.Stage == "ready" {
		return w, err
	}
	if err := r.publicBuildReadyInputs(ctx, w); err != nil {
		return w, err
	}
	r.storageMu.Lock()
	b, err := r.reusableBuilderSource(ctx, w.Review.Target.MachineID, w.LayoutID, actor)
	r.storageMu.Unlock()
	if err != nil {
		return w, err
	}
	opening := time.Now()
	connection, attempt, err := r.openPublicBuildGuest(ctx, b)
	if err != nil {
		return w, err
	}
	opened := time.Since(opening)
	if err := r.retainPublicBuildRun(ctx, &w, attempt); err != nil {
		_ = connection.Close()
		return w, err
	}
	binary := filepath.Join("/var/lib/forge-base-build", w.ID, "forge")
	var output publicBuildResultOutput
	// The guest build's stderr is its provisioning log. Its tail is journalled
	// and its last lines reach the refusal; the receipt alone is retained.
	log := &tailBuffer{limit: publicBuildLogTail}
	phases := &guestPhaseLines{}
	started := time.Now()
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", User: "root", ExpectedBootID: attempt.Process.GuestBootID, Directory: "/", Argv: []string{binary, "internal", "execute-public-base-build", w.ID, "--expected-boot-id", attempt.Process.GuestBootID}, Environment: map[string]string{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/root"}}, guestcontrol.Streams{Output: &output, Error: io.MultiWriter(log, phases)})
	if err != nil || result.ExitCode != 0 || result.Ready.BootID != attempt.Process.GuestBootID {
		slog.Warn("public build guest execution failed", "build_id", w.ID, "machine_id", w.Review.Target.MachineID, "attempt_id", attempt.ID, "exit_code", result.ExitCode, "open_guest", opened.Round(time.Second), "duration", time.Since(started).Round(time.Second), "phases", phases.String(), "error", err, "log_tail", log.String())
		cause := fmt.Errorf("guest build exited with status %d after %s", result.ExitCode, time.Since(started).Round(time.Second))
		if err == nil && result.Ready.BootID != attempt.Process.GuestBootID {
			cause = errors.New("guest answered from a different boot")
		}
		return w, failedAt(publicStepRun, errors.Join(ErrPublicBuild, cause, errors.New(log.LastLines(3)), err))
	}
	var receipt basework.Result
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) || receipt.Validate(w.Review) != nil {
		return w, failedAt(publicStepReceipt, errors.Join(ErrPublicBuild, errors.New("the guest build's receipt does not decode or does not bind the reviewed inputs")))
	}
	if err := r.publicBuildExecutionBoot(ctx, w, receipt.GuestBootID); err != nil {
		return w, err
	}
	w.Stage, w.Result, w.UpdatedAt = "ready", &receipt, time.Now().UTC()
	if err := validatePublicBuild(w); err != nil {
		return w, err
	}
	raw, err := json.Marshal(w)
	if err != nil {
		return w, err
	}
	ack, err := r.db.ExecContext(ctx, "UPDATE public_base_builds SET stage=?,record=? WHERE id=? AND stage='building'", w.Stage, raw, w.ID)
	if err := diskJournalResult(ack, err); err != nil {
		return w, err
	}
	slog.Info("public build guest execution completed", "build_id", w.ID, "machine_id", w.Review.Target.MachineID, "attempt_id", attempt.ID, "open_guest", opened.Round(time.Second), "duration", time.Since(started).Round(time.Second), "phases", phases.String())
	return w, nil
}

// guestPhaseLines keeps the guest build's phase timing lines, which the
// bounded log tail can lose behind provisioning output.
type guestPhaseLines struct {
	partial []byte
	lines   []string
}

func (g *guestPhaseLines) Write(p []byte) (int, error) {
	g.partial = append(g.partial, p...)
	for {
		end := bytes.IndexByte(g.partial, '\n')
		if end < 0 {
			break
		}
		line := string(g.partial[:end])
		g.partial = g.partial[end+1:]
		if phase, ok := strings.CutPrefix(line, baseinputs.PhasePrefix); ok && len(g.lines) < 32 {
			g.lines = append(g.lines, strings.ToValidUTF8(phase, "?"))
		}
	}
	if len(g.partial) > 4096 {
		g.partial = g.partial[len(g.partial)-4096:]
	}
	return len(p), nil
}

func (g *guestPhaseLines) String() string { return strings.Join(g.lines, "; ") }
