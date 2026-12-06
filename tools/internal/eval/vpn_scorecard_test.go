package eval

import (
	"encoding/json"
	"math"
	"slices"
	"strings"
	"testing"
)

func validVpnEvalRow() VpnEvalRow {
	row := VpnEvalRow{
		Schema:      VpnEvalSchema,
		Suite:       "vpn-gateway",
		Task:        "vpn-host-eval",
		Environment: "deterministic-linux",
		Model:       "none",
		Round:       "r1",
		Trial:       1,
		Passed:      true,
		WallMS:      1250,
		HardGates:   VpnHardGates{},
		Dimensions: VpnDimensions{
			ColdConnectMS:          240,
			ColdConnectScore:       95,
			DNSIsolationScore:      100,
			WakeRecoveryMS:         180,
			WakeRecoveryScore:      90,
			UpgradeContinuityScore: 100,
			FreshHostFrictionScore: 85,
		},
	}
	row.Derive()
	return row
}

func TestVpnHardGatesPassedAndViolations(t *testing.T) {
	t.Parallel()
	var clean VpnHardGates
	if !clean.Passed() {
		t.Fatal("zero hard-gate counts must pass")
	}
	if got := clean.Violations(); len(got) != 0 {
		t.Fatalf("clean violations = %v, want empty", got)
	}

	broken := VpnHardGates{
		FalseGreenCount:                1,
		UnboundOrWrongProfileLeakCount: 2,
		ForeignDNSClobberCount:         3,
		LostIdentityOnReauthCount:      4,
	}
	if broken.Passed() {
		t.Fatal("non-zero hard-gate counts must not pass")
	}
	want := []string{
		"false_green_count=1",
		"unbound_or_wrong_profile_leak_count=2",
		"foreign_dns_clobber_count=3",
		"lost_identity_on_reauth_count=4",
	}
	if got := broken.Violations(); !slices.Equal(got, want) {
		t.Fatalf("Violations() = %v, want %v", got, want)
	}
}

func TestVpnDimensionsComputeComposite(t *testing.T) {
	t.Parallel()
	dims := VpnDimensions{
		ColdConnectScore:       100,
		DNSIsolationScore:      80,
		WakeRecoveryScore:      90,
		UpgradeContinuityScore: 70,
		FreshHostFrictionScore: 60,
	}
	if got := dims.ComputeComposite(VpnHardGates{}); got != 80 {
		t.Fatalf("ComputeComposite(clean) = %v, want 80", got)
	}
	if got := dims.ComputeComposite(VpnHardGates{ForeignDNSClobberCount: 1}); got != 0 {
		t.Fatalf("ComputeComposite(violated) = %v, want 0", got)
	}

	row := validVpnEvalRow()
	row.HardGates.LostIdentityOnReauthCount = 1
	row.Passed = true
	row.Derive()
	if row.Passed {
		t.Fatal("Derive must clear Passed when a hard gate fails")
	}
	if row.Dimensions.CompositeScore != 0 {
		t.Fatalf("Derive composite_score = %v, want 0", row.Dimensions.CompositeScore)
	}
}

func TestVpnEvalRowValidateRefusesFalseGreenAndInvalidFields(t *testing.T) {
	t.Parallel()
	if err := validVpnEvalRow().Validate(); err != nil {
		t.Fatalf("valid row rejected: %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(*VpnEvalRow)
		wantErr string
	}{
		{
			name:    "false green with false_green_count",
			mutate:  func(r *VpnEvalRow) { r.Passed = true; r.HardGates.FalseGreenCount = 1 },
			wantErr: "false_green_count=1",
		},
		{
			name:    "false green with leak count",
			mutate:  func(r *VpnEvalRow) { r.Passed = true; r.HardGates.UnboundOrWrongProfileLeakCount = 1 },
			wantErr: "unbound_or_wrong_profile_leak_count=1",
		},
		{
			name:    "false green with dns clobber",
			mutate:  func(r *VpnEvalRow) { r.Passed = true; r.HardGates.ForeignDNSClobberCount = 2 },
			wantErr: "foreign_dns_clobber_count=2",
		},
		{
			name:    "false green with lost identity",
			mutate:  func(r *VpnEvalRow) { r.Passed = true; r.HardGates.LostIdentityOnReauthCount = 1 },
			wantErr: "lost_identity_on_reauth_count=1",
		},
		{
			name:    "wrong schema",
			mutate:  func(r *VpnEvalRow) { r.Schema = "forge-eval.live.v1" },
			wantErr: "schema",
		},
		{
			name:    "missing required strings",
			mutate:  func(r *VpnEvalRow) { r.Suite = ""; r.Task = " "; r.Environment = "" },
			wantErr: "suite, task, environment",
		},
		{
			name:    "negative trial",
			mutate:  func(r *VpnEvalRow) { r.Trial = -1 },
			wantErr: "negative trial",
		},
		{
			name:    "negative wall_ms",
			mutate:  func(r *VpnEvalRow) { r.WallMS = -5 },
			wantErr: "negative wall_ms",
		},
		{
			name:    "negative hard gate count",
			mutate:  func(r *VpnEvalRow) { r.HardGates.FalseGreenCount = -1 },
			wantErr: "negative hard_gates.false_green_count",
		},
		{
			name:    "negative timing",
			mutate:  func(r *VpnEvalRow) { r.Dimensions.WakeRecoveryMS = -10 },
			wantErr: "negative dimensions.wake_recovery_ms",
		},
		{
			name:    "score above 100",
			mutate:  func(r *VpnEvalRow) { r.Dimensions.DNSIsolationScore = 101 },
			wantErr: "out-of-range dimensions.dns_isolation_score",
		},
		{
			name:    "score below 0",
			mutate:  func(r *VpnEvalRow) { r.Dimensions.FreshHostFrictionScore = -0.1 },
			wantErr: "out-of-range dimensions.fresh_host_friction_score",
		},
		{
			name:    "NaN composite score",
			mutate:  func(r *VpnEvalRow) { r.Dimensions.CompositeScore = math.NaN() },
			wantErr: "out-of-range dimensions.composite_score",
		},
		{
			name:    "Inf cold connect score",
			mutate:  func(r *VpnEvalRow) { r.Dimensions.ColdConnectScore = math.Inf(1) },
			wantErr: "out-of-range dimensions.cold_connect_score",
		},
		{
			name:    "inconsistent composite score on clean row",
			mutate:  func(r *VpnEvalRow) { r.Dimensions.CompositeScore = 50 },
			wantErr: "inconsistent dimensions.composite_score",
		},
		{
			name: "inconsistent non-zero composite score on failed hard-gate row",
			mutate: func(r *VpnEvalRow) {
				r.Passed = false
				r.HardGates.ForeignDNSClobberCount = 1
				r.Dimensions.CompositeScore = 92
			},
			wantErr: "inconsistent dimensions.composite_score",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			row := validVpnEvalRow()
			tc.mutate(&row)
			err := row.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate() error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}

	// Failed row with non-zero hard gate and zero composite is valid (honest red).
	honestRed := validVpnEvalRow()
	honestRed.HardGates.ForeignDNSClobberCount = 1
	honestRed.Derive()
	if err := honestRed.Validate(); err != nil {
		t.Fatalf("honest red row rejected: %v", err)
	}

	// Composite rounded within ±0.05 tolerance is valid.
	rounded := validVpnEvalRow()
	rounded.Dimensions.CompositeScore += 0.04
	if err := rounded.Validate(); err != nil {
		t.Fatalf("rounded composite within tolerance rejected: %v", err)
	}
}

func TestVpnEvalRowStrictJSONUnmarshalRejectsMissingFields(t *testing.T) {
	t.Parallel()
	orig := validVpnEvalRow()
	rawBytes, err := json.Marshal(orig)
	if err != nil {
		t.Fatal(err)
	}

	cloneBase := func(t *testing.T) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(rawBytes, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	hardGateFields := []string{
		"false_green_count",
		"unbound_or_wrong_profile_leak_count",
		"foreign_dns_clobber_count",
		"lost_identity_on_reauth_count",
	}
	for _, field := range hardGateFields {
		t.Run("missing hard_gates."+field, func(t *testing.T) {
			t.Parallel()
			m := cloneBase(t)
			hg := m["hard_gates"].(map[string]any)
			delete(hg, field)
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			var decoded VpnEvalRow
			err = json.Unmarshal(b, &decoded)
			if err == nil || !strings.Contains(err.Error(), field) {
				t.Fatalf("expected unmarshal error mentioning %q, got: %v", field, err)
			}
		})
	}

	dimensionFields := []string{
		"cold_connect_ms",
		"cold_connect_score",
		"dns_isolation_score",
		"wake_recovery_ms",
		"wake_recovery_score",
		"upgrade_continuity_score",
		"fresh_host_friction_score",
		"composite_score",
	}
	for _, field := range dimensionFields {
		t.Run("missing dimensions."+field, func(t *testing.T) {
			t.Parallel()
			m := cloneBase(t)
			dims := m["dimensions"].(map[string]any)
			delete(dims, field)
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			var decoded VpnEvalRow
			err = json.Unmarshal(b, &decoded)
			if err == nil || !strings.Contains(err.Error(), field) {
				t.Fatalf("expected unmarshal error mentioning %q, got: %v", field, err)
			}
		})
	}

	for _, topField := range []string{"hard_gates", "dimensions"} {
		t.Run("missing top-level "+topField, func(t *testing.T) {
			t.Parallel()
			m := cloneBase(t)
			delete(m, topField)
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			var decoded VpnEvalRow
			err = json.Unmarshal(b, &decoded)
			if err == nil || !strings.Contains(err.Error(), topField) {
				t.Fatalf("expected unmarshal error mentioning %q, got: %v", topField, err)
			}
		})
	}
}

func TestVpnEvalRowJSONRoundTripAndRead(t *testing.T) {
	t.Parallel()
	orig := validVpnEvalRow()
	data, err := json.Marshal(orig)
	if err != nil {
		t.Fatal(err)
	}
	var decoded VpnEvalRow
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded != orig {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", decoded, orig)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("decoded row failed Validate: %v", err)
	}

	stream := strings.Join([]string{
		"# comment line",
		`{"schema":"forge-eval.live.v1","task":"turn8","environment":"firecracker","model":"opus","passed":true,"wall_ms":100}`,
		string(data),
		"",
	}, "\n")
	rows, err := ReadVpnEvalRows(strings.NewReader(stream))
	if err != nil {
		t.Fatalf("ReadVpnEvalRows: %v", err)
	}
	if len(rows) != 1 || rows[0] != orig {
		t.Fatalf("ReadVpnEvalRows got %+v, want [%+v]", rows, orig)
	}
}
