package helper

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// reloadPhase names where a reload of the helper's LaunchDaemon stands. launchctl bootout
// returns while launchd is still removing the job, and a bootstrap in that window fails
// with error 5 and leaves the helper unloaded (F46), so the reload waits for the old
// labels to go and asks again after a transient refusal.
type reloadPhase int

const (
	// reloadBootout asks launchd to drop each label. A label it does not hold is no error.
	reloadBootout reloadPhase = iota
	// reloadDraining waits until launchctl print no longer finds the labels, up to drainWait.
	reloadDraining
	// reloadBootstrap asks launchd to load the plist.
	reloadBootstrap
	// reloadBackoff waits after a transient refusal before the next bootstrap.
	reloadBackoff
	// reloadLoaded is the end where launchd took the plist.
	reloadLoaded
	// reloadFailed is the end where err says why and names the command that loads it by hand.
	reloadFailed
)

// transientBootstrap are the launchctl exit codes that mean launchd has not finished
// removing the job a bootout asked to go: 5 (EIO), which it answered on 9 November 2026
// and answers for a label it still holds, and 37 (EALREADY), which it answers for a job
// it has not let go. After a bootout both pass on their own, so the bootstrap is asked
// again. Any other code, such as a plist it cannot read, would fail again and ends the
// reload.
var transientBootstrap = []int{5, 37}

// reload swaps the helper's LaunchDaemon: it boots out labels, waits for launchd to let
// them go, and bootstraps plist, asking again after each wait in backoff.
type reload struct {
	run    runner.Runner
	labels []string
	plist  string
	// drainWait bounds reloadDraining and poll spaces its checks. A label still held at
	// the end does not stop the reload: the bootstrap and its retries are the second guard.
	drainWait, poll time.Duration
	// backoff is the wait before each retry, so a reload asks at most len(backoff)+1 times.
	backoff []time.Duration

	deadline  time.Time
	lingering []string
	attempts  int
	refusal   string
	err       error
}

// ReloadLaunchDaemon swaps a LaunchDaemon safely by running bootout, polling
// `launchctl print` until launchd releases the job, and retrying `bootstrap` on
// transient error 5/37 refusals.
func ReloadLaunchDaemon(ctx context.Context, run runner.Runner, plist string, labels ...string) error {
	return newReload(run, plist, labels...).apply(ctx)
}

// newReload is the reload Install runs: up to ten seconds for the old helper to go, then
// up to four bootstraps over about three and a half seconds.
func newReload(run runner.Runner, plist string, labels ...string) *reload {
	return &reload{
		run: run, labels: labels, plist: plist,
		drainWait: 10 * time.Second, poll: 200 * time.Millisecond,
		backoff: []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second},
	}
}

// apply runs the reload from reloadBootout to one of its two ends.
func (r *reload) apply(ctx context.Context) error {
	phase := reloadBootout
	for {
		switch phase {
		case reloadLoaded:
			return nil
		case reloadFailed:
			return r.err
		case reloadBootout, reloadDraining, reloadBootstrap, reloadBackoff:
			phase = r.step(ctx, phase)
		}
	}
}

// step makes one transition from phase and returns the next phase.
func (r *reload) step(ctx context.Context, phase reloadPhase) reloadPhase {
	switch phase {
	case reloadBootout:
		for _, label := range r.labels {
			_, _ = r.run.Run(ctx, runner.Command{Name: "/bin/launchctl", Args: []string{"bootout", "system/" + label}, DiscardOutput: true})
		}
		r.lingering = slices.Clone(r.labels)
		r.deadline = time.Now().Add(r.drainWait)
		return reloadDraining
	case reloadDraining:
		r.lingering = slices.DeleteFunc(r.lingering, func(label string) bool { return !r.held(ctx, label) })
		switch {
		case len(r.lingering) == 0, !time.Now().Before(r.deadline):
			return reloadBootstrap
		case !r.wait(ctx, r.poll):
			return reloadFailed
		default:
			return reloadDraining
		}
	case reloadBootstrap:
		r.attempts++
		result, err := r.run.Run(ctx, runner.Command{Name: "/bin/launchctl", Args: []string{"bootstrap", "system", r.plist}})
		if err == nil {
			return reloadLoaded
		}
		r.refusal = err.Error()
		if detail := strings.TrimSpace(string(result.Stderr)); detail != "" {
			r.refusal += ": " + detail
		}
		if slices.Contains(transientBootstrap, result.ExitCode) && r.attempts <= len(r.backoff) && ctx.Err() == nil {
			return reloadBackoff
		}
		r.fail(nil)
		return reloadFailed
	case reloadBackoff:
		if !r.wait(ctx, r.backoff[r.attempts-1]) {
			return reloadFailed
		}
		return reloadBootstrap
	case reloadLoaded, reloadFailed:
	}
	return phase
}

// held reports whether launchd still knows label.
func (r *reload) held(ctx context.Context, label string) bool {
	_, err := r.run.Run(ctx, runner.Command{Name: "/bin/launchctl", Args: []string{"print", "system/" + label}, DiscardOutput: true})
	return err == nil
}

// wait sleeps for d, or records the context's end and reports false.
func (r *reload) wait(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		r.fail(ctx.Err())
		return false
	case <-timer.C:
		return true
	}
}

// fail records why the reload ended without the helper loaded, naming what is in place
// and the command that loads it.
func (r *reload) fail(cause error) {
	why := "launchctl could not load the helper: " + r.refusal
	switch {
	case cause != nil:
		why = "the helper's load stopped: " + cause.Error()
	case r.attempts > 1:
		why = fmt.Sprintf("launchctl could not load the helper in %d tries: %s", r.attempts, r.refusal)
	}
	if len(r.lingering) > 0 {
		why += fmt.Sprintf("; launchd still held %s %s after the bootout", strings.Join(r.lingering, " and "), r.drainWait)
	}
	r.err = fmt.Errorf("%s. The helper's files and %s are in place; load it with: sudo launchctl bootstrap system %s", why, r.plist, r.plist)
}
