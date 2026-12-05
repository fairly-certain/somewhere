package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/spf13/cobra"
)

const workspaceCheckoutClaimType = "workspace.checkout"

// resolveExpectedCheckoutRoots computes the guest checkout root(s) that MUST be
// observed clean before destroying `row` without `--force`:
//  1. Active non-ended, non-stale `workspace.checkout` claims on `row` (`object.root` / `object.value.root`).
//  2. The current directory / `--dir` project sync root when a project manifest (`somewhere.toml`)
//     is present (never cleared merely because an explicit machine name was passed!), unless active
//     `workspace.checkout` claims on `row` explicitly name a different root.
func resolveExpectedCheckoutRoots(ctx context.Context, access daemonAccess, dir, targetArg string, row viewMachine) ([]string, error) {
	claimedRoots, err := readActiveWorkspaceCheckoutClaimRoots(ctx, access, row)
	if err != nil {
		return nil, err
	}
	localRoot, hasProjectManifest, projectMachine := inferLocalProjectCheckoutRoot(dir)

	out := make([]string, 0, len(claimedRoots)+1)
	addRoot := func(r string) {
		r = strings.TrimSpace(r)
		if r == "" {
			return
		}
		clean := path.Clean(r)
		if !slices.Contains(out, clean) {
			out = append(out, clean)
		}
	}
	for _, r := range claimedRoots {
		addRoot(r)
	}

	explicitDir := strings.TrimSpace(dir) != ""
	if localRoot != "" {
		switch {
		case explicitDir:
			if len(claimedRoots) == 0 {
				addRoot(localRoot)
			}
		case hasProjectManifest:
			// Never drop the local project's syncDir on explicit `down <name> --destroy`
			// unless an active workspace.checkout claim on the target explicitly names a different root.
			if len(claimedRoots) == 0 {
				addRoot(localRoot)
			}
		case strings.TrimSpace(targetArg) == "":
			if len(claimedRoots) == 0 {
				addRoot(localRoot)
			}
		case projectMachine != "" && rowMatchesMachineExact(map[string]any{"machine": projectMachine}, row):
			if len(claimedRoots) == 0 {
				addRoot(localRoot)
			}
		}
	}
	return out, nil
}

func readActiveWorkspaceCheckoutClaimRoots(ctx context.Context, access daemonAccess, row viewMachine) ([]string, error) {
	view, err := access.client.view(ctx, "claims")
	if err != nil {
		return nil, err
	}
	var roots []string
	for _, raw := range view.Rows {
		var obj map[string]any
		if json.Unmarshal(raw, &obj) != nil {
			continue
		}
		if curr, ok := obj["current"].(map[string]any); ok {
			obj = curr
		}
		if isStaleOrEndedClaim(obj) {
			continue
		}
		if claimType, _ := obj["type"].(string); claimType != workspaceCheckoutClaimType {
			continue
		}
		if !rowMatchesMachineExact(obj, row) {
			continue
		}
		if root := extractWorkspaceCheckoutRoot(obj["object"]); root != "" {
			clean := path.Clean(root)
			if !slices.Contains(roots, clean) {
				roots = append(roots, clean)
			}
		}
	}
	return roots, nil
}

func extractWorkspaceCheckoutRoot(val any) string {
	if s, ok := val.(string); ok {
		return strings.TrimSpace(s)
	}
	m, ok := val.(map[string]any)
	if !ok {
		return ""
	}
	if r, ok := m["root"].(string); ok && strings.TrimSpace(r) != "" {
		return strings.TrimSpace(r)
	}
	if inner, ok := m["value"].(map[string]any); ok {
		if r, ok := inner["root"].(string); ok && strings.TrimSpace(r) != "" {
			return strings.TrimSpace(r)
		}
	}
	if s, ok := m["value"].(string); ok && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	return ""
}

func inferLocalProjectCheckoutRoot(dir string) (syncDir string, hasManifest bool, projectMachine string) {
	workDir := strings.TrimSpace(dir)
	if workDir == "" {
		workDir, _ = os.Getwd()
	}
	if workDir == "" || config.IsForbiddenProjectRoot(workDir) {
		return "", false, ""
	}
	if discovered, err := config.DiscoverProjectManifest(workDir); err == nil && discovered != nil {
		var manifest *config.ProjectManifest
		if discovered.Kind == config.ProjectSourceTOML {
			if loaded, loadErr := config.LoadProjectManifest(discovered.Path); loadErr == nil {
				manifest = &loaded
			}
		}
		projectMachine = resolveProjectMachineName(discovered.Root, manifest)
		syncDir, _ = resolveGuestProjectDirs(manifest, discovered.Root)
		return syncDir, true, projectMachine
	}
	if root, err := findSafeGitRoot(workDir); err == nil && root != "" {
		projectMachine = resolveProjectMachineName(root, nil)
		return "/workspace/" + projectMachine, false, projectMachine
	}
	return "", false, ""
}

// verifyRemoteWorkspaceClean enforces strict fail-closed protection before
// destroying a remote workspace without --force. Deletion is allowed ONLY when
// live `workspace.git.observe.v1` succeeds on the exact target machine with
// non-overlapping workspace roots, zero probe_errors, and affirmatively confirms
// every observed checkout has exact integer dirty == 0, ahead == 0, and a live
// checked_out branch claim (plus a matching clean checkout for every required root).
func verifyRemoteWorkspaceClean(cmd *cobra.Command, options *globalOptions, access daemonAccess, row viewMachine, expectedRoots []string) error {
	ctx := cmd.Context()
	if row.Observed != "" && row.Observed != "running" {
		return stoppedWorkspaceDestroyError(row.Machine, row.Observed)
	}
	if !daemonOffersCapability(ctx, access, capability.WorkspaceGitObserveV1) {
		return clierror.New(
			"SW_DOWN_DIRTY_WORKSPACE",
			fmt.Sprintf("refusing to destroy remote workspace %s because workspace.git.observe.v1 is unavailable; sync your work or re-run with --force", row.Machine),
		).WithHint("Sync or commit/push remote edits, or pass `--force` to destroy anyway.")
	}
	// Collapse ancestor-descendant overlaps while preserving /workspace sibling
	// coverage and any expected roots outside /workspace.
	candidates := make([]string, 0, 1+len(expectedRoots))
	candidates = append(candidates, "/workspace")
	candidates = append(candidates, expectedRoots...)
	roots := collapseOverlappingRoots(candidates)
	if len(roots) == 0 {
		roots = []string{"/workspace"}
	}
	op, err := submitAndFollowUp(cmd, options, access, capability.WorkspaceGitObserveV1, "", false, map[string]any{
		"machine": row.Machine,
		"roots":   roots,
	})
	if err != nil {
		if isStoppedMachineError(err) {
			return stoppedWorkspaceDestroyError(row.Machine, "stopped")
		}
		return clierror.New(
			"SW_DOWN_DIRTY_WORKSPACE",
			fmt.Sprintf("refusing to destroy remote workspace %s because workspace.git.observe.v1 failed (%v); sync your work or re-run with --force", row.Machine, err),
		).WithHint("Sync or commit/push remote edits, or pass `--force` to destroy anyway.")
	}
	op, err = access.client.hydrateSpilledOpResult(cmd.Context(), capability.WorkspaceGitObserveV1, op)
	if err != nil {
		return clierror.New(
			"SW_DOWN_DIRTY_WORKSPACE",
			fmt.Sprintf("refusing to destroy remote workspace %s because workspace.git.observe.v1 output hydration failed (%v); sync your work or re-run with --force", row.Machine, err),
		).WithHint("Sync or commit/push remote edits, or pass `--force` to destroy anyway.")
	}
	return inspectStrictGitObserveResult(op.Result, row, expectedRoots)
}

func stoppedWorkspaceDestroyError(machine, state string) error {
	return clierror.New(
		"SW_DOWN_WORKSPACE_STOPPED",
		fmt.Sprintf("cannot inspect workspace %s for unsynced changes because it is %s; wake it first or re-run with --force to destroy it", machine, state),
	).WithHint("Wake the machine to verify clean git status before destroying, or pass `--force` to destroy the stopped workspace anyway.")
}

func cliErrorCode(err error) string {
	var typed *clierror.Error
	if errors.As(err, &typed) {
		return typed.Code
	}
	return ""
}

func isStoppedMachineError(err error) bool {
	if err == nil {
		return false
	}
	switch cliErrorCode(err) {
	case "SW_MACHINE_NOT_RUNNING", "SW_MACHINE_STOPPED", "SW_OUTPUT_STOPPED":
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "is stopped") || strings.Contains(lower, "not running")
}

func dirtyWorkspaceError(machine, detail string) error {
	return clierror.New(
		"SW_DOWN_DIRTY_WORKSPACE",
		fmt.Sprintf("refusing to destroy remote workspace %s with unsynced changes (%s); commit/sync or re-run with --force", machine, detail),
	).WithHint("Sync or commit/push remote edits, or pass `--force` to destroy anyway.")
}

type checkoutCleanState struct {
	hasDirty            bool
	dirtyCount          int
	hasAhead            bool
	aheadCount          int
	hasCheckedOutBranch bool
	detachedHead        bool
	checkoutPath        string
}

func inspectStrictGitObserveResult(result *map[string]any, row viewMachine, expectedRoots []string) error {
	if result == nil {
		return dirtyWorkspaceError(row.Machine, "workspace.git.observe.v1 returned empty result")
	}
	if probeErrs, ok := (*result)["probe_errors"].([]any); ok && len(probeErrs) > 0 {
		return dirtyWorkspaceError(row.Machine, fmt.Sprintf("git probe reported %d error(s)", len(probeErrs)))
	}
	machinesObserved, okObs := parseNonNegativeExactInt((*result)["machines_observed"])
	if !okObs || machinesObserved < 1 {
		return dirtyWorkspaceError(row.Machine, "workspace.git.observe.v1 observed 0 machines")
	}

	rawClaims, _ := (*result)["claims"].([]any)
	checkouts := make(map[string]*checkoutCleanState)
	for _, item := range rawClaims {
		b, err := json.Marshal(item)
		if err != nil {
			continue
		}
		var obj map[string]any
		if json.Unmarshal(b, &obj) != nil {
			continue
		}
		if curr, ok := obj["current"].(map[string]any); ok {
			obj = curr
		}
		if isStaleOrEndedClaim(obj) {
			continue
		}
		if !rowMatchesMachineExact(obj, row) {
			continue
		}
		subj, _ := obj["subject"].(string)
		claimType, _ := obj["type"].(string)
		if subj == "" {
			continue
		}
		ensureCheckout := func() *checkoutCleanState {
			st, ok := checkouts[subj]
			if !ok {
				st = &checkoutCleanState{}
				checkouts[subj] = st
			}
			return st
		}
		switch claimType {
		case "dirty":
			n, ok := extractClaimIntValue(obj["object"])
			if !ok {
				return dirtyWorkspaceError(row.Machine, "malformed dirty claim for "+subj)
			}
			if n > 0 {
				return dirtyWorkspaceError(row.Machine, fmt.Sprintf("%s has %d dirty file(s)", subj, n))
			}
			st := ensureCheckout()
			st.hasDirty = true
			st.dirtyCount = n
		case "ahead":
			n, ok := extractClaimIntValue(obj["object"])
			if !ok {
				return dirtyWorkspaceError(row.Machine, "malformed ahead claim for "+subj)
			}
			if n > 0 {
				return dirtyWorkspaceError(row.Machine, fmt.Sprintf("%s has %d unpushed commit(s) ahead", subj, n))
			}
			st := ensureCheckout()
			st.hasAhead = true
			st.aheadCount = n
		case "checked_out":
			st := ensureCheckout()
			target := extractClaimSubjectValue(obj["object"])
			if strings.Contains(target, "/commit/") {
				st.detachedHead = true
			} else if strings.Contains(target, "/branch/") {
				st.hasCheckedOutBranch = true
			}
		case "path":
			if p := strings.TrimSpace(extractClaimSubjectValue(obj["object"])); p != "" {
				st := ensureCheckout()
				st.checkoutPath = path.Clean(p)
			}
		}
	}

	if len(checkouts) == 0 {
		return dirtyWorkspaceError(row.Machine, "no git checkouts observed on target machine (pass --force to destroy a non-git or unobserved workspace)")
	}
	for subj, st := range checkouts {
		if !st.hasDirty || st.dirtyCount != 0 {
			return dirtyWorkspaceError(row.Machine, fmt.Sprintf("%s missing clean dirty=0 confirmation", subj))
		}
		if st.detachedHead {
			return dirtyWorkspaceError(row.Machine, fmt.Sprintf("%s is on a detached HEAD that may contain unpushed commits", subj))
		}
		if !st.hasCheckedOutBranch {
			return dirtyWorkspaceError(row.Machine, fmt.Sprintf("%s missing live checked_out branch claim", subj))
		}
		if !st.hasAhead || st.aheadCount != 0 {
			return dirtyWorkspaceError(row.Machine, fmt.Sprintf("%s missing clean ahead=0 upstream confirmation", subj))
		}
	}
	for _, reqRoot := range expectedRoots {
		cleanExpected := path.Clean(strings.TrimSpace(reqRoot))
		if cleanExpected == "" {
			continue
		}
		matched := false
		for subj, st := range checkouts {
			if checkoutMatchesExpectedRoot(subj, st.checkoutPath, cleanExpected) {
				matched = true
				break
			}
		}
		if !matched {
			return dirtyWorkspaceError(row.Machine, fmt.Sprintf("expected project checkout %s was not observed clean", cleanExpected))
		}
	}
	return nil
}

func checkoutMatchesExpectedRoot(subj, checkoutPath, expectedRoot string) bool {
	if checkoutPath != "" {
		return path.Clean(checkoutPath) == expectedRoot
	}
	relExpected, ok := strings.CutPrefix(expectedRoot, "/workspace/")
	if !ok || relExpected == "" {
		return false
	}
	_, afterRepo, hasRepo := strings.Cut(subj, "/repo/")
	if !hasRepo {
		return false
	}
	repoRel, _, _ := strings.Cut(afterRepo, "/checkout/")
	return path.Clean(repoRel) == path.Clean(relExpected)
}

func isStaleOrEndedClaim(obj map[string]any) bool {
	if ended, _ := obj["ended_at"].(string); strings.TrimSpace(ended) != "" {
		return true
	}
	if stale, _ := obj["stale_at"].(string); strings.TrimSpace(stale) != "" {
		if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(stale)); err == nil && ts.Before(time.Now()) {
			return true
		}
	}
	return false
}

func extractClaimSubjectValue(val any) string {
	if s, ok := val.(string); ok {
		return s
	}
	if m, ok := val.(map[string]any); ok {
		if s, ok := m["subject"].(string); ok {
			return s
		}
		if s, ok := m["value"].(string); ok {
			return s
		}
	}
	return ""
}

// extractClaimIntValue strictly parses non-negative exact integers for dirty/ahead
// counts, rejecting negative numbers, fractions (e.g. 0.5), strings, bools, and null.
func extractClaimIntValue(val any) (int, bool) {
	if n, ok := parseNonNegativeExactInt(val); ok {
		return n, true
	}
	if m, ok := val.(map[string]any); ok {
		if n, ok := parseNonNegativeExactInt(m["value"]); ok {
			return n, true
		}
	}
	return 0, false
}

func parseNonNegativeExactInt(val any) (int, bool) {
	switch n := val.(type) {
	case int:
		return n, n >= 0
	case int64:
		if n < 0 || n > math.MaxInt {
			return 0, false
		}
		return int(n), true
	case uint64:
		if n > math.MaxInt {
			return 0, false
		}
		return int(n), true
	case float64:
		// math.Ldexp(1, strconv.IntSize-1) is exact 2^63 on 64-bit (2^31 on 32-bit);
		// every IEEE-754 float64 strictly below it converts cleanly to int without overflow.
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || math.Trunc(n) != n || n >= math.Ldexp(1, strconv.IntSize-1) {
			return 0, false
		}
		return int(n), true
	case json.Number:
		i, err := strconv.ParseInt(strings.TrimSpace(n.String()), 10, 64)
		if err != nil || i < 0 || i > math.MaxInt {
			return 0, false
		}
		return int(i), true
	default:
		return 0, false
	}
}

func jsonNumber(val any) (float64, bool) {
	switch n := val.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

// rowMatchesMachineExact strictly matches a claim/fact row to row.Machine,
// row.Fleet.Name, or row.Resource.ID without substring matching and never
// matches rows with an empty machine identity.
func rowMatchesMachineExact(obj map[string]any, row viewMachine) bool {
	exactTargets := make([]string, 0, 4)
	addTarget := func(v string) {
		v = strings.TrimSpace(v)
		if v != "" && !slices.Contains(exactTargets, v) {
			exactTargets = append(exactTargets, v)
		}
	}
	addTarget(row.Machine)
	addTarget(row.Fleet.Name)
	addTarget(row.Resource.ID)
	if row.ProviderInstance != "" && row.Fleet.Name != "" {
		addTarget(row.ProviderInstance + "/" + row.Fleet.Name)
	}
	if _, bare, ok := strings.Cut(row.Machine, "/"); ok && bare != "" {
		addTarget(bare)
	}

	if m, _ := obj["machine"].(string); strings.TrimSpace(m) != "" {
		return slices.Contains(exactTargets, strings.TrimSpace(m))
	}
	if subj, _ := obj["subject"].(string); strings.TrimSpace(subj) != "" {
		return matchMachineSubjectPrefix(strings.TrimSpace(subj), exactTargets)
	}
	if res, _ := obj["resource"].(string); strings.TrimSpace(res) != "" {
		return matchMachineResourceToken(strings.TrimSpace(res), exactTargets)
	}
	return false
}

// collapseOverlappingRoots cleans, sorts, and deduplicates guest scan roots while
// dropping any descendant already covered by an ancestor root (so git_observer
// never scans a directory twice while still covering all /workspace siblings).
func collapseOverlappingRoots(candidates []string) []string {
	cleaned := make([]string, 0, len(candidates))
	for _, raw := range candidates {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		c := path.Clean(trimmed)
		if c == "" || c == "." {
			continue
		}
		cleaned = append(cleaned, c)
	}
	slices.Sort(cleaned)
	out := make([]string, 0, len(cleaned))
	for _, cand := range cleaned {
		covered := false
		for _, ancestor := range out {
			if ancestor == cand || ancestor == "/" || strings.HasPrefix(cand, ancestor+"/") {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, cand)
		}
	}
	return out
}

func matchMachineResourceToken(res string, exactTargets []string) bool {
	if slices.Contains(exactTargets, res) {
		return true
	}
	if after, ok := strings.CutPrefix(res, "machine/"); ok {
		return slices.Contains(exactTargets, after)
	}
	return false
}

func matchMachineSubjectPrefix(subj string, exactTargets []string) bool {
	if before, _, ok := strings.Cut(subj, "/repo/"); ok {
		return matchMachineResourceToken(before, exactTargets)
	}
	return matchMachineResourceToken(subj, exactTargets)
}
