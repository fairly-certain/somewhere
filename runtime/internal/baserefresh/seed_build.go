package baserefresh

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/build"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

func (o *seedOperator) outputs(ctx context.Context, c machined.GenerationClone) (map[string]string, error) {
	raw, err := o.guest(ctx, c.Machine.ID, c.Machine.GuestUser, "outputs", baseinputs.RefreshTargets())
	if err != nil {
		return nil, err
	}
	var values map[string]string
	err = json.Unmarshal(raw, &values)
	return values, err
}

// refreshEnvironment is the environment a build receipt holds for: the toolchain
// digest the builder computes (seed_guest.py toolchains). With the target's own
// and declared library revisions it is the whole fingerprint. The companion,
// the provisioning bundle and its guides, and the guest settings are left out,
// so a guide edit or a Forge release no longer rebuilds every target.
func refreshEnvironment(toolchains string) string { return "toolchains:" + toolchains }

// buildLane names the targets that must not build at the same time. Targets
// that depend on shared libraries serialize in one lane so concurrent builds do
// not race while publishing them; self-contained targets build in their own lane.
func buildLane(target baseinputs.RefreshTarget) string {
	if len(target.Libraries) == 0 && target.Name != "" {
		return target.Name
	}
	return "services"
}

// lockedWriter keeps concurrent builds' progress lines whole.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(data []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(data)
}

func (o *seedOperator) buildTargets(ctx context.Context, c machined.GenerationClone) error {
	changed := []string{}
	for _, r := range o.state().Repositories {
		i := slices.IndexFunc(o.state().Installed, func(v baseinputs.Revision) bool { return v.Path == r.Path })
		if i < 0 || o.state().Installed[i] != r.Revision {
			changed = append(changed, r.Path)
		}
	}
	previous, err := ReadSummary(o.home, o.intent.Settings.Retained.GenerationID, "imported", time.Hour)
	if err != nil {
		return err
	}
	var receipts []baseinputs.BuildReceipt
	if previous.Manifest != nil {
		receipts = previous.Manifest.Builds
	}
	outputs, err := o.outputs(ctx, c)
	if err != nil {
		return err
	}
	identity, err := o.guest(ctx, c.Machine.ID, c.Machine.GuestUser, "toolchains", nil)
	if err != nil {
		return err
	}
	o.state().ToolchainSHA256 = strings.TrimSpace(string(identity))
	plan := baseinputs.PlanRefreshBuilds(o.state().Repositories, changed, refreshEnvironment(o.state().ToolchainSHA256), receipts, outputs)
	var order []string
	lanes := map[string][]baseinputs.RefreshTarget{}
	for _, target := range plan {
		lane := buildLane(target)
		if lanes[lane] == nil {
			order = append(order, lane)
		}
		lanes[lane] = append(lanes[lane], target)
	}
	// As many lanes at once as the guest's build runner has slots for this
	// builder's memory: two from 11 GiB, otherwise one.
	slots := build.SlotsFor(int(o.intent.Settings.Builder.MemoryMiB))
	output := o.output
	o.output = &lockedWriter{w: output}
	defer func() { o.output = output }()
	running, cancel := context.WithCancel(ctx)
	defer cancel()
	var bookkeeping sync.Mutex
	errs := make([]error, len(order))
	free := make(chan struct{}, slots)
	var group sync.WaitGroup
	for i, lane := range order {
		free <- struct{}{}
		group.Go(func() {
			defer func() { <-free }()
			for _, target := range lanes[lane] {
				if err := o.buildTarget(running, c, target, &bookkeeping); err != nil {
					errs[i] = err
					cancel()
					return
				}
			}
		})
	}
	group.Wait()
	return errors.Join(errs...)
}

// buildTarget is one target's step. Lanes run it concurrently, so the progress
// journal and receipts change only under bookkeeping.
func (o *seedOperator) buildTarget(ctx context.Context, c machined.GenerationClone, target baseinputs.RefreshTarget, bookkeeping *sync.Mutex) error {
	name := "seed-build-" + target.Name
	bookkeeping.Lock()
	index := slices.IndexFunc(o.state().Builds, func(r baseinputs.BuildReceipt) bool { return r.Target == target.Name })
	if index >= 0 && o.state().Builds[index].Fingerprint != target.Fingerprint {
		delete(o.progress.Done, name)
	}
	done := o.progress.Done[name]
	bookkeeping.Unlock()
	if done {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	effect := func() (baseinputs.BuildReceipt, error) {
		if target.Action != "reuse" {
			bounded, cancel := context.WithTimeout(ctx, 45*time.Minute)
			defer cancel()
			if _, err := o.execute(bounded, c.Machine.ID, c.Machine.GuestUser, "/bin/bash", "-lc", target.Command); err != nil {
				return baseinputs.BuildReceipt{}, err
			}
		}
		actual, err := o.outputs(ctx, c)
		if err != nil {
			return baseinputs.BuildReceipt{}, err
		}
		if actual[target.Name] == "" {
			return baseinputs.BuildReceipt{}, errors.New("successful refresh build has no required output")
		}
		return baseinputs.BuildReceipt{Target: target.Name, Fingerprint: target.Fingerprint, Outcome: "ok", Output: actual[target.Name]}, nil
	}
	receipt, err := effect()
	if err != nil {
		return o.retained(name, err)
	}
	bookkeeping.Lock()
	defer bookkeeping.Unlock()
	if index := slices.IndexFunc(o.state().Builds, func(r baseinputs.BuildReceipt) bool { return r.Target == target.Name }); index >= 0 {
		o.state().Builds[index] = receipt
	} else {
		o.state().Builds = append(o.state().Builds, receipt)
	}
	o.progress.Done[name] = true
	if err := o.save(); err != nil {
		delete(o.progress.Done, name)
		return err
	}
	return nil
}
