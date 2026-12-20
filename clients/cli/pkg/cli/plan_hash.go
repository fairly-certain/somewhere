package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// mutationPlan is the canonical, deterministic read-only plan returned by --plan on
// high-stakes mutating verbs and verified by --apply-plan <hash> before any mutation.
type mutationPlan struct {
	ContractVersion contract.ContractVersion `json:"contract_version" yaml:"contract_version"`
	Mode            string                   `json:"mode" yaml:"mode"`
	Verb            string                   `json:"verb" yaml:"verb"`
	Capability      string                   `json:"capability,omitempty" yaml:"capability,omitempty"`
	ResolvedTarget  string                   `json:"resolved_target" yaml:"resolved_target"`
	Params          map[string]any           `json:"params" yaml:"params"`
	PlanHash        string                   `json:"plan_hash" yaml:"plan_hash"`
	ApplyCommand    string                   `json:"apply_command" yaml:"apply_command"`
	Details         map[string]any           `json:"details,omitempty" yaml:"details,omitempty"`
}

// canonicalPlanInput defines the exact fields hashed for plan drift detection.
// Go's encoding/json sorts all map keys lexicographically at every nesting level,
// making the marshaled JSON deterministic across runs.
type canonicalPlanInput struct {
	Verb           string         `json:"verb"`
	ResolvedTarget string         `json:"resolved_target"`
	Params         map[string]any `json:"params"`
}

// computePlanHash computes a deterministic SHA-256 digest (`sha256:<64-hex>`) over
// (verb, resolved_target, canonical_params).
func computePlanHash(verb, resolvedTarget string, params map[string]any) (string, error) {
	if params == nil {
		params = map[string]any{}
	}
	raw, err := json.Marshal(canonicalPlanInput{
		Verb:           strings.TrimSpace(verb),
		ResolvedTarget: strings.TrimSpace(resolvedTarget),
		Params:         params,
	})
	if err != nil {
		return "", fmt.Errorf("marshal canonical plan: %w", err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// validatePlanFlags enforces mutual exclusion between --plan and --apply-plan and
// rejects an empty --apply-plan value before any daemon call is made.
func validatePlanFlags(cmd *cobra.Command, planOnly bool, applyPlan string) (string, error) {
	trimmed := strings.TrimSpace(applyPlan)
	applyChanged := cmd != nil && cmd.Flags().Changed("apply-plan")
	if planOnly && (applyChanged || trimmed != "") {
		return "", clierror.New("SW_USAGE", "--plan and --apply-plan cannot be used together").
			WithHint("Run with --plan first to compute a plan_hash, then re-run with --apply-plan <hash>.")
	}
	if applyChanged && trimmed == "" {
		return "", clierror.New("SW_USAGE", "--apply-plan requires a non-empty plan hash").
			WithHint("Run with --plan first to obtain a plan_hash.")
	}
	return trimmed, nil
}

// buildMutationPlan constructs a canonical mutationPlan with its deterministic plan_hash
// and exact copy-pasteable apply_command.
func buildMutationPlan(
	verb, capabilityName, resolvedTarget string,
	params map[string]any,
	applyCommandBase string,
	details map[string]any,
) (mutationPlan, error) {
	if params == nil {
		params = map[string]any{}
	}
	hash, err := computePlanHash(verb, resolvedTarget, params)
	if err != nil {
		return mutationPlan{}, err
	}
	applyCmd := strings.TrimSpace(applyCommandBase)
	if applyCmd != "" {
		applyCmd += " --apply-plan " + hash
	}
	return mutationPlan{
		ContractVersion: contract.ContractVersionV9,
		Mode:            "plan",
		Verb:            strings.TrimSpace(verb),
		Capability:      strings.TrimSpace(capabilityName),
		ResolvedTarget:  strings.TrimSpace(resolvedTarget),
		Params:          params,
		PlanHash:        hash,
		ApplyCommand:    applyCmd,
		Details:         details,
	}, nil
}

// verifyPlanHash checks expectedHash against the freshly computed plan's hash and
// returns a non-retryable SW_PLAN_DRIFT error when they differ.
func verifyPlanHash(plan mutationPlan, expectedHash, replanCommand string) error {
	expected := strings.TrimSpace(expectedHash)
	if strings.EqualFold(expected, plan.PlanHash) {
		return nil
	}
	hint := "Re-run with --plan to inspect the current plan and pass its new plan_hash to --apply-plan."
	if trimmed := strings.TrimSpace(replanCommand); trimmed != "" {
		hint = fmt.Sprintf("Re-run `%s` to inspect the current plan, then re-run with its new --apply-plan hash.", trimmed)
	}
	return clierror.New(
		"SW_PLAN_DRIFT",
		fmt.Sprintf("plan hash mismatch for %s on %s: expected %s, current plan is %s", plan.Verb, plan.ResolvedTarget, expected, plan.PlanHash),
	).WithHint(hint)
}

// renderMutationPlan writes the canonical plan in JSON/YAML or human-readable text.
// Quiet output writes 0 bytes to stdout.
func renderMutationPlan(cmd *cobra.Command, format output.Format, plan mutationPlan) error {
	if format == output.Quiet {
		return nil
	}
	if structured(format) {
		return encodeOutput(cmd.OutOrStdout(), format, plan)
	}
	return renderMutationPlanText(cmd.OutOrStdout(), plan)
}

func renderMutationPlanText(w io.Writer, plan mutationPlan) error {
	if _, err := fmt.Fprintf(w, "Plan:       %s\n", plan.Verb); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Target:     %s\n", plan.ResolvedTarget); err != nil {
		return err
	}
	if plan.Capability != "" {
		if _, err := fmt.Fprintf(w, "Capability: %s\n", plan.Capability); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "Plan hash:  %s\n", plan.PlanHash); err != nil {
		return err
	}
	if len(plan.Params) > 0 {
		if _, err := fmt.Fprintln(w, "Parameters:"); err != nil {
			return err
		}
		if err := renderPlanKVMap(w, plan.Params); err != nil {
			return err
		}
	}
	if len(plan.Details) > 0 {
		if _, err := fmt.Fprintln(w, "Details:"); err != nil {
			return err
		}
		if err := renderPlanKVMap(w, plan.Details); err != nil {
			return err
		}
	}
	if plan.ApplyCommand != "" {
		if _, err := fmt.Fprintf(w, "Apply:      %s\n", plan.ApplyCommand); err != nil {
			return err
		}
	}
	return nil
}

func renderPlanKVMap(w io.Writer, values map[string]any) error {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		formatted := formatPlanValue(values[k])
		if _, err := fmt.Fprintf(w, "  %s: %s\n", k, formatted); err != nil {
			return err
		}
	}
	return nil
}

func formatPlanValue(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case bool, int, int64, float64:
		return fmt.Sprint(val)
	default:
		raw, err := json.Marshal(val)
		if err != nil {
			return fmt.Sprint(val)
		}
		return string(raw)
	}
}

func cliBinaryName(cmd *cobra.Command) string {
	if cmd != nil && cmd.Root() != nil {
		if name := strings.TrimSpace(cmd.Root().Name()); name != "" {
			return name
		}
	}
	return "sw"
}

func shellQuoteArg(value string) string {
	if value == "" {
		return "''"
	}
	safe := true
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			strings.ContainsRune("_./:@=+-", r) {
			continue
		}
		safe = false
		break
	}
	if safe {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}
