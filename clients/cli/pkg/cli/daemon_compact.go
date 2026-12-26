package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

const (
	daemonCompactLockWait           = 5 * time.Second
	daemonCompactRecoveryTimeout    = 15 * time.Second
	daemonCompactRecoveryUnloadWait = 5 * time.Second
)

// DaemonCompactOptions configures an offline store reclamation run.
type DaemonCompactOptions struct {
	MaxAgeDays int
	MaxMB      int
}

// DaemonCompact is the JSON output of `swd --reclaim-store` plus restart status.
type DaemonCompact struct {
	Store                string `json:"store" yaml:"store"`
	ArtifactsDeleted     int    `json:"artifacts_deleted" yaml:"artifacts_deleted"`
	ArtifactBytesDeleted uint64 `json:"artifact_bytes_deleted" yaml:"artifact_bytes_deleted"`
	OutboxPruned         int    `json:"outbox_pruned" yaml:"outbox_pruned"`
	AutoVacuumBefore     int64  `json:"auto_vacuum_before" yaml:"auto_vacuum_before"`
	AutoVacuumAfter      int64  `json:"auto_vacuum_after" yaml:"auto_vacuum_after"`
	BytesBefore          uint64 `json:"bytes_before" yaml:"bytes_before"`
	BytesAfter           uint64 `json:"bytes_after" yaml:"bytes_after"`
	ReclaimedBytes       uint64 `json:"reclaimed_bytes" yaml:"reclaimed_bytes"`
	Restarted            bool   `json:"restarted" yaml:"restarted"`
}

func newDaemonCompactCommand(options *globalOptions) *cobra.Command {
	var opts DaemonCompactOptions
	command := &cobra.Command{
		Use:   "compact",
		Short: "Stop swd briefly, prune expired artifacts and outbox rows, and reclaim SQLite space",
		Long: `Pause the daemon supervisor so socket activation cannot respawn swd mid-VACUUM,
run swd --reclaim-store against the SQLite store without allocating a new epoch,
and restart the supervisor afterwards.`,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			setup, err := newDaemonSetup()
			if err != nil {
				return err
			}
			result, err := setup.compact(cmd.Context(), opts)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, result)
			}
			return writeDaemonCompact(cmd.OutOrStdout(), result)
		},
	}
	command.Flags().IntVar(&opts.MaxAgeDays, "artifact-max-age-days", -1, "Delete eligible settled artifacts older than DAYS (-1 uses swd default 7; 0 disables age cutoff)")
	command.Flags().IntVar(&opts.MaxMB, "artifact-max-mb", -1, "Cap remaining eligible settled artifacts at MB MiB (-1 uses swd default 256; 0 disables byte cap)")
	return command
}

func (s daemonSetup) compact(ctx context.Context, opts DaemonCompactOptions) (result DaemonCompact, retErr error) {
	if opts.MaxAgeDays < -1 {
		return result, clierror.New("SW_DAEMON_COMPACT_ARGS", fmt.Sprintf("--artifact-max-age-days must be >= -1, got %d", opts.MaxAgeDays))
	}
	if opts.MaxMB < -1 {
		return result, clierror.New("SW_DAEMON_COMPACT_ARGS", fmt.Sprintf("--artifact-max-mb must be >= -1, got %d", opts.MaxMB))
	}

	swdPath := s.link()
	info, err := os.Stat(swdPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return result, clierror.New("SW_DAEMON_BUILD_MISSING", "no executable swd at "+swdPath).
			WithHint("Run `sw daemon install` first.")
	}
	storePath := s.store()
	storeInfo, err := os.Stat(storePath)
	if err != nil || !storeInfo.Mode().IsRegular() {
		return result, clierror.New("SW_STORE_MISSING", "no store database at "+storePath)
	}

	stopFn, restoreFn, shouldPause := s.compactSupervisorPlan(ctx)
	stopAttempted := false
	restarted := false
	defer func() {
		if stopAttempted && !restarted && restoreFn != nil {
			rctx, cancel := context.WithTimeout(context.Background(), daemonCompactRecoveryTimeout)
			defer cancel()
			if rerr := restoreFn(rctx); rerr != nil {
				retErr = errors.Join(retErr, rerr)
			}
		}
	}()
	if shouldPause {
		stopAttempted = true
		if err := stopFn(ctx); err != nil {
			return result, err
		}
	}

	args := []string{"--reclaim-store", "--store", storePath}
	if opts.MaxAgeDays >= 0 {
		args = append(args, "--artifact-max-age-days", strconv.Itoa(opts.MaxAgeDays))
	}
	if opts.MaxMB >= 0 {
		args = append(args, "--artifact-max-mb", strconv.Itoa(opts.MaxMB))
	}

	stdout, err := s.runReclaimWithLockRetry(ctx, swdPath, args)
	if err != nil {
		return result, err
	}
	if err := json.Unmarshal(stdout, &result); err != nil {
		return result, clierror.New("SW_DAEMON_COMPACT_FAILED", "swd --reclaim-store did not print valid JSON").WithCause(err)
	}

	if shouldPause && restoreFn != nil {
		if err := restoreFn(ctx); err != nil {
			return result, err
		}
		restarted = true
		result.Restarted = true
		if err := s.waitForCompactRestart(ctx); err != nil {
			return result, err
		}
	}
	return result, nil
}

func (s daemonSetup) compactSupervisorPlan(ctx context.Context) (func(context.Context) error, func(context.Context) error, bool) {
	switch s.goos {
	case "linux":
		socketWasActive := s.unitState(ctx, "is-active", daemonSocketUnit) == "active"
		serviceWasActive := s.unitState(ctx, "is-active", daemonServiceUnit) == "active"
		var unitsToRestore []string
		if socketWasActive {
			unitsToRestore = append(unitsToRestore, daemonSocketUnit)
		}
		if serviceWasActive {
			unitsToRestore = append(unitsToRestore, daemonServiceUnit)
		}
		if len(unitsToRestore) == 0 {
			return nil, nil, false
		}
		stopFn := func(sctx context.Context) error {
			if _, stderr, err := s.systemctlOutput(sctx, "stop", daemonSocketUnit, daemonServiceUnit); err != nil {
				msg := "systemctl --user stop " + daemonSocketUnit + " " + daemonServiceUnit + " failed"
				if stderr != "" {
					msg += ": " + stderr
				}
				return clierror.New("SW_DAEMON_COMPACT_FAILED", msg).WithCause(err)
			}
			return nil
		}
		restoreFn := func(rctx context.Context) error {
			startArgs := append([]string{"start"}, unitsToRestore...)
			if _, stderr, err := s.systemctlOutput(rctx, startArgs...); err != nil {
				msg := "systemctl --user start " + strings.Join(unitsToRestore, " ") + " failed"
				if stderr != "" {
					msg += ": " + stderr
				}
				return clierror.New("SW_DAEMON_COMPACT_RESTART_FAILED", msg).WithCause(err)
			}
			return nil
		}
		return stopFn, restoreFn, true
	case "darwin":
		agent := launchdAgent{s}
		plistPath := agent.plistPath()
		if _, err := os.Stat(plistPath); err != nil {
			return nil, nil, false
		}
		if !agent.managed(ctx) {
			return nil, nil, false
		}
		bootoutAttempted := false
		unloadConfirmed := false
		stopFn := func(sctx context.Context) error {
			bootoutAttempted = true
			if out, err := agent.launchctl(sctx, "bootout", agent.service()); err != nil {
				return clierror.New("SW_DAEMON_COMPACT_FAILED", "launchctl bootout "+agent.service()+" failed: "+out).WithCause(err)
			}
			if err := agent.unloaded(sctx); err != nil {
				return err
			}
			// A cancelled launchctl print makes agent.managed return false; never mark
			// unload confirmed unless sctx is still live.
			if err := sctx.Err(); err != nil {
				return err
			}
			unloadConfirmed = true
			return nil
		}
		restoreFn := func(rctx context.Context) error {
			if bootoutAttempted && !unloadConfirmed {
				waitForLaunchdUnload(rctx, agent, daemonCompactRecoveryUnloadWait)
			}
			if err := agent.bootstrap(rctx, plistPath); err != nil {
				return err
			}
			if out, err := agent.launchctl(rctx, "kickstart", agent.service()); err != nil {
				return clierror.New("SW_DAEMON_COMPACT_RESTART_FAILED", "launchctl kickstart "+agent.service()+" failed: "+out).WithCause(err)
			}
			return nil
		}
		return stopFn, restoreFn, true
	default:
		return nil, nil, false
	}
}

func waitForLaunchdUnload(ctx context.Context, agent launchdAgent, maxWait time.Duration) {
	deadline := agent.s.timeNow().Add(maxWait)
	for agent.managed(ctx) {
		if !agent.s.timeNow().Before(deadline) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-agent.s.timeAfter(agent.s.poll):
		}
	}
}

func (s daemonSetup) runReclaimWithLockRetry(ctx context.Context, swdPath string, args []string) ([]byte, error) {
	deadline := s.timeNow().Add(daemonCompactLockWait)
	for {
		res, err := s.run.Run(ctx, runner.Command{Name: swdPath, Args: args})
		if err == nil {
			return res.Stdout, nil
		}
		stderr := strings.TrimSpace(string(res.Stderr))
		if isStoreLockedOutput(stderr, err) && s.timeNow().Before(deadline) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-s.timeAfter(s.poll):
				continue
			}
		}
		msg := "swd --reclaim-store failed"
		if stderr != "" {
			msg += ": " + stderr
		}
		return nil, clierror.New("SW_DAEMON_COMPACT_FAILED", msg).WithCause(err)
	}
}

func isStoreLockedOutput(stderr string, err error) bool {
	combined := stderr
	if err != nil {
		if combined != "" {
			combined += " "
		}
		combined += err.Error()
	}
	return strings.Contains(combined, "SW_STORE_LOCKED") ||
		strings.Contains(combined, "locked by another process") ||
		strings.Contains(combined, "StoreBusy")
}

func (s daemonSetup) waitForCompactRestart(ctx context.Context) error {
	deadline := s.timeNow().Add(s.wait)
	var lastErr error
	for {
		if _, err := s.running(ctx); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if !s.timeNow().Before(deadline) {
			return clierror.New("SW_DAEMON_COMPACT_RESTART_FAILED", "restarted swd did not answer within "+s.wait.String()).WithCause(lastErr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.timeAfter(s.poll):
		}
	}
}

func writeDaemonCompact(out io.Writer, r DaemonCompact) error {
	lines := []string{
		fmt.Sprintf("Store:       %s", r.Store),
		fmt.Sprintf("Size:        %d -> %d bytes (reclaimed %d bytes)", r.BytesBefore, r.BytesAfter, r.ReclaimedBytes),
		fmt.Sprintf("Artifacts:   deleted %d (%d bytes)", r.ArtifactsDeleted, r.ArtifactBytesDeleted),
		fmt.Sprintf("Outbox:      pruned %d rows", r.OutboxPruned),
		fmt.Sprintf("Auto-vacuum: %d -> %d", r.AutoVacuumBefore, r.AutoVacuumAfter),
	}
	if r.Restarted {
		lines = append(lines, "Daemon:      restarted and answering")
	}
	_, err := io.WriteString(out, strings.Join(lines, "\n")+"\n")
	return err
}
