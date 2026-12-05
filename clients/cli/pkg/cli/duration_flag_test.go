package cli

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestParseDurationSeconds(t *testing.T) {
	valid := []struct {
		in   string
		want int
	}{
		{"30", 30},
		{"900", 900},
		{"0", 0},
		{"0s", 0},
		{"3s", 3},
		{"1m30s", 90},
		{"2m", 120},
		{"500ms", 1},
		{"1500ms", 2},
		{"250ms", 1},
		{" 45s ", 45},
	}
	for _, tc := range valid {
		got, err := parseDurationSeconds(tc.in, false)
		if err != nil {
			t.Fatalf("parseDurationSeconds(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("parseDurationSeconds(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"", "   ", "-1", "-3s", "abc", "3x", "1.5",
		// Values too large for either int or time.Duration.
		"9999999999999999999999999999",
		"9999999999999999999999999999s",
	}
	for _, raw := range invalid {
		if _, err := parseDurationSeconds(raw, false); err == nil {
			t.Fatalf("parseDurationSeconds(%q) expected error, got nil", raw)
		}
	}
}

// TestDurationSecondsFlagKeepsAnIntVarsReadingOfNegatives pins that converting a flag
// changed its syntax and nothing else: where an IntVar parsed a negative and left the
// command's range check to refuse it under its own code, the duration flag does too.
func TestDurationSecondsFlagKeepsAnIntVarsReadingOfNegatives(t *testing.T) {
	for raw, want := range map[string]int{
		"-5": -5, "-5s": -5, "-500ms": -1, "-1500ms": -2, "-1m": -60,
		// The most negative duration has no positive counterpart to round through.
		"-9223372036854775808ns": -9223372037,
	} {
		got, err := parseDurationSeconds(raw, true)
		if err != nil || got != want {
			t.Fatalf("parseDurationSeconds(%q, allowNegative) = %d, %v; want %d", raw, got, err, want)
		}
		lenient := newDurationSecondsFlag(0, "")
		if err := lenient.Set(raw); err != nil || lenient.seconds() != want {
			t.Fatalf("lenient Set(%q) = %d, %v; want %d", raw, lenient.seconds(), err, want)
		}
		strict := newDurationSecondsFlag(7, "SW_FS_RUN_INVALID")
		var typed *clierror.Error
		if err := strict.Set(raw); !errors.As(err, &typed) || typed.Code != "SW_FS_RUN_INVALID" || strict.seconds() != 7 {
			t.Fatalf("strict Set(%q) = %d, %v; want SW_FS_RUN_INVALID and the default kept", raw, strict.seconds(), err)
		}
	}
}

// TestDurationSecondsFlagReadsIntegersAsItsIntVarDid pins that no integer a converted
// flag took before means something else now. A pflag IntVar parsed with base 0.
func TestDurationSecondsFlagReadsIntegersAsItsIntVarDid(t *testing.T) {
	for raw, want := range map[string]int{"90": 90, "0x10": 16, "010": 8, "0b101": 5, "0o17": 15, "1_000": 1000, "+5": 5, "-0x10": -16} {
		viaIntVar, err := strconv.ParseInt(raw, 0, 64)
		if err != nil || int(viaIntVar) != want {
			t.Fatalf("the test's own expectation for %q is wrong: IntVar read %d, %v", raw, viaIntVar, err)
		}
		flag := newDurationSecondsFlag(0, "")
		if err := flag.Set(raw); err != nil || flag.seconds() != want {
			t.Fatalf("Set(%q) = %d, %v; an IntVar read %d", raw, flag.seconds(), err, want)
		}
	}
	// fs run never was an IntVar: it read decimal integers and Go durations, and still does.
	for raw, want := range map[string]int{"010": 10, "90": 90} {
		if got, err := parseDurationSeconds(raw, false); err != nil || got != want {
			t.Fatalf("parseDurationSeconds(%q) = %d, %v; want %d", raw, got, err, want)
		}
	}
	if _, err := parseDurationSeconds("0x10", false); err == nil {
		t.Fatal("fs run's reading took a hexadecimal integer")
	}
}

func TestDurationSecondsFlagValue(t *testing.T) {
	// Defaults surface through String until Set runs.
	f := newDurationSecondsFlag(120, "")
	if f.Type() != "duration" {
		t.Fatalf("Type() = %q, want %q", f.Type(), "duration")
	}
	if f.String() != "120" || f.seconds() != 120 {
		t.Fatalf("default = String()=%q seconds()=%d, want 120", f.String(), f.seconds())
	}
	if err := f.Set("1m30s"); err != nil {
		t.Fatalf("Set(1m30s): %v", err)
	}
	if f.seconds() != 90 || f.String() != "90" {
		t.Fatalf("after Set(1m30s): seconds()=%d String()=%q, want 90", f.seconds(), f.String())
	}

	// A flag without an errCode returns a plain error (which the CLI's flag-error
	// handling wraps as SW_USAGE); a flag with one returns that typed code.
	plain := newDurationSecondsFlag(0, "")
	if err := plain.Set("not-a-duration"); err == nil {
		t.Fatal("plain Set(not-a-duration) expected error")
	} else {
		var plainErr *clierror.Error
		if errors.As(err, &plainErr) {
			t.Fatalf("plain Set returned a typed clierror: %v", err)
		}
	}
	typed := newDurationSecondsFlag(0, "SW_FS_RUN_INVALID")
	err := typed.Set("not-a-duration")
	var cliErr *clierror.Error
	if err == nil || !errors.As(err, &cliErr) || cliErr.Code != "SW_FS_RUN_INVALID" {
		t.Fatalf("typed Set(not-a-duration) = %v, want SW_FS_RUN_INVALID", err)
	}
}

func TestExecTimeoutAcceptsDurationAndSeconds(t *testing.T) {
	for _, tc := range []struct {
		flag string
		want float64
	}{
		{"90", 90},
		{"1m30s", 90},
	} {
		f := startExecFakeDaemon(t)
		f.execHandler = func(map[string]any) (int, string, string, *contract.ErrorDetail) { return 0, "", "", nil }
		if _, _, err := f.run("", "exec", "9054", "--timeout", tc.flag, "--", "echo", "ok"); err != nil {
			t.Fatalf("exec --timeout %s: %v", tc.flag, err)
		}
		if len(f.sent) != 1 {
			t.Fatalf("exec --timeout %s: expected 1 intent, got %d", tc.flag, len(f.sent))
		}
		if got := f.sent[0].Arguments["timeout_seconds"]; got != tc.want {
			t.Fatalf("exec --timeout %s timeout_seconds = %v (%T), want %v", tc.flag, got, got, tc.want)
		}
	}
}

func TestMachineCPTimeoutAcceptsDurationAndSeconds(t *testing.T) {
	src := t.TempDir() + "/small.txt"
	if err := os.WriteFile(src, []byte("small"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		flag string
		want float64
	}{
		{"90", 90},
		{"1m30s", 90},
	} {
		f := startExecFakeDaemon(t)
		f.execHandler = func(map[string]any) (int, string, string, *contract.ErrorDetail) { return 0, "", "", nil }
		if _, _, err := f.run("", "machine", "cp", "--timeout", tc.flag, src, "9054:/tmp/small.txt"); err != nil {
			t.Fatalf("machine cp --timeout %s: %v", tc.flag, err)
		}
		if len(f.sent) != 1 {
			t.Fatalf("machine cp --timeout %s: expected 1 intent, got %d", tc.flag, len(f.sent))
		}
		if got := f.sent[0].Arguments["timeout_seconds"]; got != tc.want {
			t.Fatalf("machine cp --timeout %s timeout_seconds = %v (%T), want %v", tc.flag, got, got, tc.want)
		}
	}

	// A duration that converts above the 86400 bound is rejected like the integer was.
	f := startExecFakeDaemon(t)
	if _, _, err := f.run("", "machine", "cp", "--timeout", "24h1s", src, "9054:/tmp/small.txt"); err == nil || !strings.Contains(err.Error(), "SW_CP_TIMEOUT_INVALID") {
		t.Fatalf("machine cp --timeout 24h1s: expected SW_CP_TIMEOUT_INVALID, got %v", err)
	}
}

func TestMachineWaitTimeoutAcceptsDurationAndSeconds(t *testing.T) {
	newF := func() *execFakeDaemon {
		f := startExecFakeDaemon(t)
		f.rows = []viewMachine{{
			Source:           "boat-app-small",
			Host:             "maybe",
			Machine:          "boat/ui-check",
			ProviderInstance: "boat-app-small",
			ExternalID:       "bx_1",
			Observed:         "running",
			Fleet:            dashboard.FleetMachine{Name: "ui-check", Provider: "boat", State: "running"},
		}}
		f.machinesCoverage = []contract.CoverageEntry{
			{Source: "boat-app-small", Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent},
		}
		f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
			return 0, "http://127.0.0.1:30000/ 200\n", "", nil
		}
		return f
	}
	for _, tc := range []struct {
		flag string
		want float64
	}{
		{"90", 105},
		{"1m30s", 105},
	} {
		f := newF()
		if _, _, err := f.run("", "machine", "wait", "boat-app-small/ui-check", "--timeout", tc.flag); err != nil {
			t.Fatalf("machine wait --timeout %s: %v", tc.flag, err)
		}
		if len(f.sent) != 1 {
			t.Fatalf("machine wait --timeout %s: expected 1 intent, got %d", tc.flag, len(f.sent))
		}
		if got := f.sent[0].Arguments["timeout_seconds"]; got != tc.want {
			t.Fatalf("machine wait --timeout %s timeout_seconds = %v (%T), want %v", tc.flag, got, got, tc.want)
		}
	}

	// A duration converting above 600 is rejected like an integer was.
	f := newF()
	if _, _, err := f.run("", "machine", "wait", "boat-app-small/ui-check", "--timeout", "10m1s"); err == nil || !strings.Contains(err.Error(), "SW_MACHINE_WAIT_TIMEOUT_INVALID") {
		t.Fatalf("machine wait --timeout 10m1s: expected SW_MACHINE_WAIT_TIMEOUT_INVALID, got %v", err)
	}
}

func TestFSEvalTimeoutAcceptsDurationAndSeconds(t *testing.T) {
	for _, tc := range []struct {
		flag string
		want float64
	}{
		{"90", 90},
		{"1m30s", 90},
	} {
		f := startWorkspaceIntentFakeDaemon(t)
		var seen map[string]any
		f.intentFn = func(in contract.Intent) (contract.OperationState, map[string]any) {
			seen = in.Arguments
			return contract.OperationStateSucceeded, map[string]any{
				"machine": "firecracker/int-9054", "root": in.Arguments["root"],
				"ok": true, "result": map[string]any{"count": 1},
				"stdout": "ok\n", "stderr": "", "touched": []any{}, "after_digests": []any{}, "rolled_back": false, "duration_ms": 5,
			}
		}
		if _, _, err := f.run("", "eval", "9054", "--code", "return 1", "--timeout", tc.flag); err != nil {
			t.Fatalf("fs eval --timeout %s: %v", tc.flag, err)
		}
		if seen == nil {
			t.Fatalf("fs eval --timeout %s: no workspace.eval.v1 intent", tc.flag)
		}
		if got := seen["timeout_seconds"]; got != tc.want {
			t.Fatalf("fs eval --timeout %s timeout_seconds = %v (%T), want %v", tc.flag, got, got, tc.want)
		}
	}
}

func TestBoundedTimeoutFlagsKeepTheirRangeErrorCodes(t *testing.T) {
	src := t.TempDir() + "/small.txt"
	if err := os.WriteFile(src, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		code string
		args []string
	}{
		{"SW_CP_TIMEOUT_INVALID", []string{"machine", "cp", src, "9054:/tmp/small.txt"}},
		{"SW_MACHINE_WAIT_TIMEOUT_INVALID", []string{"machine", "wait", "9054"}},
		{"SW_FS_SYNC_INVALID", []string{"fs", "sync", "9054", src, "/tmp/dest"}},
	} {
		// Out of range as an integer and as a duration, below and above, and zero when
		// it is set: each is the command's own typed refusal, as it was with an IntVar.
		for _, value := range []string{"-5", "-5s", "0", "0s", "86401", "24h1s", "100000h"} {
			f := startExecFakeDaemon(t)
			args := append(append([]string{}, tc.args...), "--timeout", value)
			_, _, err := f.run("", args...)
			if errorCode(err) != tc.code {
				t.Fatalf("%s --timeout %s: error = %v, want %s", strings.Join(tc.args[:2], " "), value, err, tc.code)
			}
			if len(f.sent) != 0 {
				t.Fatalf("%s --timeout %s reached the daemon %d times before it was refused", strings.Join(tc.args[:2], " "), value, len(f.sent))
			}
		}
	}
}

// TestUnboundedTimeoutFlagsIgnoreANegativeAsBefore pins the other half: a flag whose
// command never range-checked it sends no timeout for a negative, as its IntVar did.
func TestUnboundedTimeoutFlagsIgnoreANegativeAsBefore(t *testing.T) {
	for _, value := range []string{"-5", "-5s"} {
		f := startExecFakeDaemon(t)
		f.execHandler = func(map[string]any) (int, string, string, *contract.ErrorDetail) { return 0, "", "", nil }
		if _, _, err := f.run("", "exec", "9054", "--timeout", value, "--", "echo", "ok"); err != nil {
			t.Fatalf("exec --timeout %s: %v", value, err)
		}
		if len(f.sent) != 1 {
			t.Fatalf("exec --timeout %s: %d intents, want 1", value, len(f.sent))
		}
		if got, sent := f.sent[0].Arguments["timeout_seconds"]; sent {
			t.Fatalf("exec --timeout %s sent timeout_seconds=%v", value, got)
		}
	}
}
