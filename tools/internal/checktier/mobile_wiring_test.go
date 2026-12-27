package checktier

import (
	"slices"
	"strings"
	"testing"
)

func TestSmokeWiringForMobileBridgeAndAndroidScripts(t *testing.T) {
	in := Inputs{
		Base: "HEAD",
		Changed: []string{
			"guest/sw-emu-bridge/src/main.rs",
		},
		Exists: func(string) bool { return true },
		Crates: []Crate{
			{Name: "sw-emu-bridge", Dir: "guest/sw-emu-bridge", Lib: true},
		},
		GOOS: "linux",
		Tools: Tools{
			GolangciLint: "2.1.6",
			Typos:        "1",
			AstGrep:      "0.51.1",
			Shellcheck:   true,
		},
	}

	bridgePlan := Choose(Smoke, in)
	hasBridgeTest := slices.ContainsFunc(bridgePlan.Steps, func(s Step) bool {
		cmd := s.Command()
		return strings.Contains(cmd, "rust-test.sh") && strings.Contains(cmd, "-p sw-emu-bridge")
	})
	if !hasBridgeTest {
		t.Fatalf("expected smoke plan for guest/sw-emu-bridge/src/main.rs to run sw-emu-bridge tests, got steps:\n%s", formatSteps(bridgePlan.Steps))
	}

	in.Changed = []string{
		"clients/cli/pkg/assets/provision/guest/sw-android-emu.sh",
		"clients/cli/pkg/assets/provision/guest/sw-android-provision.sh",
	}
	scriptPlan := Choose(Smoke, in)
	for _, script := range in.Changed {
		hasSyntax := slices.ContainsFunc(scriptPlan.Steps, func(s Step) bool {
			return s.Command() == "bash -n "+script
		})
		if !hasSyntax {
			t.Fatalf("expected smoke plan to run bash -n %s, got steps:\n%s", script, formatSteps(scriptPlan.Steps))
		}
	}
	hasShellcheck := slices.ContainsFunc(scriptPlan.Steps, func(s Step) bool {
		cmd := s.Command()
		return strings.HasPrefix(cmd, "shellcheck -x") &&
			strings.Contains(cmd, "sw-android-emu.sh") &&
			strings.Contains(cmd, "sw-android-provision.sh")
	})
	if !hasShellcheck {
		t.Fatalf("expected smoke plan to run shellcheck on sw-android-*.sh, got steps:\n%s", formatSteps(scriptPlan.Steps))
	}
}

func formatSteps(steps []Step) string {
	var b strings.Builder
	for _, s := range steps {
		b.WriteString("  ")
		b.WriteString(s.Command())
		b.WriteByte('\n')
	}
	return b.String()
}
