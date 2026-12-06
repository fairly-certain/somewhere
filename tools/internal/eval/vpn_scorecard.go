package eval

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

// VpnEvalSchema names the scorecard row emitted by deterministic and live VPN host
// evaluations (evals/suites/vpn-gateway.yaml).
const VpnEvalSchema = "forge-eval.vpn.v1"

// VpnHardGates counts zero-tolerance VPN correctness and safety violations.
// Any non-zero count fails the trial and forces the composite score to zero.
type VpnHardGates struct {
	FalseGreenCount                int `json:"false_green_count"`
	UnboundOrWrongProfileLeakCount int `json:"unbound_or_wrong_profile_leak_count"`
	ForeignDNSClobberCount         int `json:"foreign_dns_clobber_count"`
	LostIdentityOnReauthCount      int `json:"lost_identity_on_reauth_count"`
}

// UnmarshalJSON requires every hard-gate counter to be explicitly present in JSON
// so omitted fields cannot silently default to 0.
func (g *VpnHardGates) UnmarshalJSON(data []byte) error {
	var raw struct {
		FalseGreenCount                *int `json:"false_green_count"`
		UnboundOrWrongProfileLeakCount *int `json:"unbound_or_wrong_profile_leak_count"`
		ForeignDNSClobberCount         *int `json:"foreign_dns_clobber_count"`
		LostIdentityOnReauthCount      *int `json:"lost_identity_on_reauth_count"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var missing []string
	if raw.FalseGreenCount == nil {
		missing = append(missing, "false_green_count")
	}
	if raw.UnboundOrWrongProfileLeakCount == nil {
		missing = append(missing, "unbound_or_wrong_profile_leak_count")
	}
	if raw.ForeignDNSClobberCount == nil {
		missing = append(missing, "foreign_dns_clobber_count")
	}
	if raw.LostIdentityOnReauthCount == nil {
		missing = append(missing, "lost_identity_on_reauth_count")
	}
	if len(missing) > 0 {
		return fmt.Errorf("hard_gates missing required field(s): %s", strings.Join(missing, ", "))
	}
	*g = VpnHardGates{
		FalseGreenCount:                *raw.FalseGreenCount,
		UnboundOrWrongProfileLeakCount: *raw.UnboundOrWrongProfileLeakCount,
		ForeignDNSClobberCount:         *raw.ForeignDNSClobberCount,
		LostIdentityOnReauthCount:      *raw.LostIdentityOnReauthCount,
	}
	return nil
}

// Passed reports whether every hard-gate violation count is zero.
func (g VpnHardGates) Passed() bool {
	return g.FalseGreenCount == 0 &&
		g.UnboundOrWrongProfileLeakCount == 0 &&
		g.ForeignDNSClobberCount == 0 &&
		g.LostIdentityOnReauthCount == 0
}

// Violations returns a deterministic list of every non-zero hard-gate count.
func (g VpnHardGates) Violations() []string {
	var out []string
	if g.FalseGreenCount != 0 {
		out = append(out, fmt.Sprintf("false_green_count=%d", g.FalseGreenCount))
	}
	if g.UnboundOrWrongProfileLeakCount != 0 {
		out = append(out, fmt.Sprintf("unbound_or_wrong_profile_leak_count=%d", g.UnboundOrWrongProfileLeakCount))
	}
	if g.ForeignDNSClobberCount != 0 {
		out = append(out, fmt.Sprintf("foreign_dns_clobber_count=%d", g.ForeignDNSClobberCount))
	}
	if g.LostIdentityOnReauthCount != 0 {
		out = append(out, fmt.Sprintf("lost_identity_on_reauth_count=%d", g.LostIdentityOnReauthCount))
	}
	return out
}

// VpnDimensions holds the five 0..100 scored VPN quality dimensions, raw millisecond
// timings, and their equal-weight composite score.
type VpnDimensions struct {
	ColdConnectMS          int64   `json:"cold_connect_ms"`
	ColdConnectScore       float64 `json:"cold_connect_score"`
	DNSIsolationScore      float64 `json:"dns_isolation_score"`
	WakeRecoveryMS         int64   `json:"wake_recovery_ms"`
	WakeRecoveryScore      float64 `json:"wake_recovery_score"`
	UpgradeContinuityScore float64 `json:"upgrade_continuity_score"`
	FreshHostFrictionScore float64 `json:"fresh_host_friction_score"`
	CompositeScore         float64 `json:"composite_score"`
}

// UnmarshalJSON requires every dimension timing and score field to be explicitly
// present in JSON so omitted fields cannot silently default to 0.
func (d *VpnDimensions) UnmarshalJSON(data []byte) error {
	var raw struct {
		ColdConnectMS          *int64   `json:"cold_connect_ms"`
		ColdConnectScore       *float64 `json:"cold_connect_score"`
		DNSIsolationScore      *float64 `json:"dns_isolation_score"`
		WakeRecoveryMS         *int64   `json:"wake_recovery_ms"`
		WakeRecoveryScore      *float64 `json:"wake_recovery_score"`
		UpgradeContinuityScore *float64 `json:"upgrade_continuity_score"`
		FreshHostFrictionScore *float64 `json:"fresh_host_friction_score"`
		CompositeScore         *float64 `json:"composite_score"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var missing []string
	if raw.ColdConnectMS == nil {
		missing = append(missing, "cold_connect_ms")
	}
	if raw.ColdConnectScore == nil {
		missing = append(missing, "cold_connect_score")
	}
	if raw.DNSIsolationScore == nil {
		missing = append(missing, "dns_isolation_score")
	}
	if raw.WakeRecoveryMS == nil {
		missing = append(missing, "wake_recovery_ms")
	}
	if raw.WakeRecoveryScore == nil {
		missing = append(missing, "wake_recovery_score")
	}
	if raw.UpgradeContinuityScore == nil {
		missing = append(missing, "upgrade_continuity_score")
	}
	if raw.FreshHostFrictionScore == nil {
		missing = append(missing, "fresh_host_friction_score")
	}
	if raw.CompositeScore == nil {
		missing = append(missing, "composite_score")
	}
	if len(missing) > 0 {
		return fmt.Errorf("dimensions missing required field(s): %s", strings.Join(missing, ", "))
	}
	*d = VpnDimensions{
		ColdConnectMS:          *raw.ColdConnectMS,
		ColdConnectScore:       *raw.ColdConnectScore,
		DNSIsolationScore:      *raw.DNSIsolationScore,
		WakeRecoveryMS:         *raw.WakeRecoveryMS,
		WakeRecoveryScore:      *raw.WakeRecoveryScore,
		UpgradeContinuityScore: *raw.UpgradeContinuityScore,
		FreshHostFrictionScore: *raw.FreshHostFrictionScore,
		CompositeScore:         *raw.CompositeScore,
	}
	return nil
}

// ComputeComposite returns the deterministic equal-weight (20% each) mean of the five
// scored dimensions, or 0 when any hard gate failed.
func (d VpnDimensions) ComputeComposite(gates VpnHardGates) float64 {
	if !gates.Passed() {
		return 0
	}
	return (d.ColdConnectScore +
		d.DNSIsolationScore +
		d.WakeRecoveryScore +
		d.UpgradeContinuityScore +
		d.FreshHostFrictionScore) / 5.0
}

// VpnEvalRow is one JSONL scorecard row for a VPN host evaluation trial.
type VpnEvalRow struct {
	Schema      string        `json:"schema"`
	Suite       string        `json:"suite"`
	Task        string        `json:"task"`
	Environment string        `json:"environment"`
	Model       string        `json:"model"`
	Round       string        `json:"round,omitempty"`
	Trial       int           `json:"trial"`
	Passed      bool          `json:"passed"`
	WallMS      int64         `json:"wall_ms"`
	HardGates   VpnHardGates  `json:"hard_gates"`
	Dimensions  VpnDimensions `json:"dimensions"`
}

// UnmarshalJSON requires both hard_gates and dimensions objects to be explicitly present.
func (r *VpnEvalRow) UnmarshalJSON(data []byte) error {
	type alias VpnEvalRow
	var raw struct {
		alias
		HardGates  *VpnHardGates  `json:"hard_gates"`
		Dimensions *VpnDimensions `json:"dimensions"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var missing []string
	if raw.HardGates == nil {
		missing = append(missing, "hard_gates")
	}
	if raw.Dimensions == nil {
		missing = append(missing, "dimensions")
	}
	if len(missing) > 0 {
		return fmt.Errorf("vpn row missing required field(s): %s", strings.Join(missing, ", "))
	}
	*r = VpnEvalRow(raw.alias)
	r.HardGates = *raw.HardGates
	r.Dimensions = *raw.Dimensions
	return nil
}

// Derive fills in the schema (when empty), recomputes CompositeScore from the five
// dimensions and hard gates, and clears Passed if any hard gate failed.
func (r *VpnEvalRow) Derive() {
	if r == nil {
		return
	}
	if r.Schema == "" {
		r.Schema = VpnEvalSchema
	}
	r.Dimensions.CompositeScore = r.Dimensions.ComputeComposite(r.HardGates)
	if !r.HardGates.Passed() {
		r.Passed = false
	}
}

// Validate refuses malformed or inconsistent VPN scorecard rows, including false-green
// rows that claim Passed == true despite a hard-gate violation.
func (r VpnEvalRow) Validate() error {
	if r.Schema != VpnEvalSchema {
		return fmt.Errorf("vpn row has schema %q, want %q", r.Schema, VpnEvalSchema)
	}
	var missing []string
	for _, f := range [][2]string{
		{"suite", r.Suite},
		{"task", r.Task},
		{"environment", r.Environment},
	} {
		if strings.TrimSpace(f[1]) == "" {
			missing = append(missing, f[0])
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("vpn row lacks %s", strings.Join(missing, ", "))
	}
	if r.Trial < 0 {
		return errors.New("vpn row has a negative trial")
	}
	if r.WallMS < 0 {
		return errors.New("vpn row has a negative wall_ms")
	}
	for _, count := range []struct {
		name string
		val  int
	}{
		{"hard_gates.false_green_count", r.HardGates.FalseGreenCount},
		{"hard_gates.unbound_or_wrong_profile_leak_count", r.HardGates.UnboundOrWrongProfileLeakCount},
		{"hard_gates.foreign_dns_clobber_count", r.HardGates.ForeignDNSClobberCount},
		{"hard_gates.lost_identity_on_reauth_count", r.HardGates.LostIdentityOnReauthCount},
	} {
		if count.val < 0 {
			return fmt.Errorf("vpn row has negative %s (%d)", count.name, count.val)
		}
	}
	for _, timing := range []struct {
		name string
		val  int64
	}{
		{"dimensions.cold_connect_ms", r.Dimensions.ColdConnectMS},
		{"dimensions.wake_recovery_ms", r.Dimensions.WakeRecoveryMS},
	} {
		if timing.val < 0 {
			return fmt.Errorf("vpn row has negative %s (%d)", timing.name, timing.val)
		}
	}
	for _, score := range []struct {
		name string
		val  float64
	}{
		{"dimensions.cold_connect_score", r.Dimensions.ColdConnectScore},
		{"dimensions.dns_isolation_score", r.Dimensions.DNSIsolationScore},
		{"dimensions.wake_recovery_score", r.Dimensions.WakeRecoveryScore},
		{"dimensions.upgrade_continuity_score", r.Dimensions.UpgradeContinuityScore},
		{"dimensions.fresh_host_friction_score", r.Dimensions.FreshHostFrictionScore},
		{"dimensions.composite_score", r.Dimensions.CompositeScore},
	} {
		if math.IsNaN(score.val) || math.IsInf(score.val, 0) || score.val < 0 || score.val > 100 {
			return fmt.Errorf("vpn row has out-of-range %s (%v); want [0, 100]", score.name, score.val)
		}
	}
	if r.Passed && !r.HardGates.Passed() {
		return fmt.Errorf("vpn row cannot be passed with hard-gate violations: %s", strings.Join(r.HardGates.Violations(), ", "))
	}
	expectedComposite := r.Dimensions.ComputeComposite(r.HardGates)
	if math.Abs(r.Dimensions.CompositeScore-expectedComposite) > 0.05 {
		return fmt.Errorf("vpn row has inconsistent dimensions.composite_score (%v); want %v (±0.05)", r.Dimensions.CompositeScore, expectedComposite)
	}
	return nil
}

// ReadVpnEvalRows reads every forge-eval.vpn.v1 row from a JSONL stream, skipping blank
// lines and rows of other schemas, and validates each VPN row it returns.
func ReadVpnEvalRows(r io.Reader) ([]VpnEvalRow, error) {
	var rows []VpnEvalRow
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for n := 1; scanner.Scan(); n++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		var probe struct {
			Schema string `json:"schema"`
		}
		if err := json.Unmarshal([]byte(text), &probe); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if probe.Schema != VpnEvalSchema {
			continue
		}
		var row VpnEvalRow
		if err := json.Unmarshal([]byte(text), &row); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if err := row.Validate(); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		rows = append(rows, row)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return rows, nil
}
