package baseinputs

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sync"
)

type BuildReceipt struct {
	Target      string `json:"target" yaml:"target"`
	Fingerprint string `json:"fingerprint" yaml:"fingerprint"`
	Outcome     string `json:"outcome" yaml:"outcome"`
	Output      string `json:"output" yaml:"output"`
}

type RefreshTarget struct {
	Name       string `json:"name" yaml:"name"`
	Repository string `json:"repository" yaml:"repository"`
	// Libraries are the repositories of the libraries the target declares in
	// the workload pack's service table, the only other repositories it builds from.
	Libraries   []string `json:"libraries,omitempty" yaml:"libraries,omitempty"`
	Command     string   `json:"command" yaml:"command"`
	Outputs     []string `json:"outputs" yaml:"outputs"`
	Fingerprint string   `json:"fingerprint" yaml:"fingerprint"`
	Action      string   `json:"action" yaml:"action"`
	Reason      string   `json:"reason" yaml:"reason"`
	// AlwaysSelect marks primary targets that are included in refresh plans
	// even when neither their repository nor their declared libraries changed.
	AlwaysSelect bool `json:"always_select,omitempty" yaml:"always_select,omitempty"`
}

var (
	refreshTargetsMu       sync.RWMutex
	refreshTargetsProvider func() []RefreshTarget
)

// RegisterRefreshTargets registers the active workload pack's refresh build
// targets. Passing nil restores the default empty target table.
func RegisterRefreshTargets(fn func() []RefreshTarget) {
	refreshTargetsMu.Lock()
	refreshTargetsProvider = fn
	refreshTargetsMu.Unlock()
}

// RefreshTargets returns the currently registered workload pack's refresh build
// targets, or nil when no pack has registered targets.
func RefreshTargets() []RefreshTarget {
	refreshTargetsMu.RLock()
	fn := refreshTargetsProvider
	refreshTargetsMu.RUnlock()
	if fn == nil {
		return nil
	}
	return slices.Clone(fn())
}

// PlanRefreshBuilds is shared by preview and execution, planning over the
// currently registered RefreshTargets().
func PlanRefreshBuilds(revisions []RemoteRevision, changed []string, environment string, previous []BuildReceipt, outputs map[string]string) []RefreshTarget {
	return PlanRefreshBuildsForTargets(RefreshTargets(), revisions, changed, environment, previous, outputs)
}

// PlanRefreshBuildsForTargets computes build/reuse decisions for explicit targets.
// A successful receipt needs matching inputs and observed outputs before it can
// suppress work. A target's inputs are the toolchain environment, its own
// repository, and the libraries it declares.
func PlanRefreshBuildsForTargets(targets []RefreshTarget, revisions []RemoteRevision, changed []string, environment string, previous []BuildReceipt, outputs map[string]string) []RefreshTarget {
	var planned []RefreshTarget
	for _, target := range targets {
		sources := append([]string{target.Repository}, target.Libraries...)
		prior := slices.IndexFunc(previous, func(r BuildReceipt) bool { return r.Target == target.Name })
		selected := target.AlwaysSelect || slices.ContainsFunc(sources, func(path string) bool { return slices.Contains(changed, path) }) || outputs[target.Name] != "" || prior >= 0
		if !selected {
			continue
		}
		inputs := []Revision{}
		for _, r := range revisions {
			if slices.Contains(sources, r.Path) {
				inputs = append(inputs, r.Revision)
			}
		}
		raw, _ := json.Marshal(struct {
			Environment string     `json:"Environment"`
			Inputs      []Revision `json:"Inputs"`
		}{environment, inputs})
		digest := sha256.Sum256(raw)
		target.Fingerprint = hex.EncodeToString(digest[:])
		target.Action, target.Reason = "build", "no matching successful receipt"
		if outputs[target.Name] == "" {
			target.Reason = "required output is absent or has not been inspected"
		}
		if prior >= 0 && previous[prior].Fingerprint == target.Fingerprint && previous[prior].Outcome == "ok" && outputs[target.Name] != "" && previous[prior].Output == outputs[target.Name] {
			target.Action, target.Reason = "reuse", "matching inputs and observed output digest"
		}
		planned = append(planned, target)
	}
	return planned
}
