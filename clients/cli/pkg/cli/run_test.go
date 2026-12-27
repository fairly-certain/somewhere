package cli

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/internal/tui/repositorypicker"
	"github.com/fairly-certain/somewhere/clients/cli/internal/tui/scriptpicker"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/spf13/cobra"
)

func setupRunDaemon(t *testing.T, depMissing bool) (*execFakeDaemon, *[][]string) {
	t.Helper()
	stubRepoManifest(t, testRepoManifest)
	f := startExecFakeDaemon(t)
	var appleRow viewMachine
	appleRow.Host, appleRow.Machine, appleRow.ProviderInstance, appleRow.Observed = "lab", "apple/int-9054", "local", "running"
	appleRow.Resource.ID, appleRow.Resource.Generation = "res_apple_9054", 1
	appleRow.Fleet = dashboard.FleetMachine{Name: "int-9054", Provider: "apple", State: "running"}
	var m8920 viewMachine
	m8920.Host, m8920.Machine, m8920.ProviderInstance, m8920.Observed = "lab", "firecracker/int-8920", "local", "running"
	m8920.Resource.ID, m8920.Resource.Generation = "res_fc_8920", 1
	m8920.Fleet = dashboard.FleetMachine{Name: "int-8920", Provider: "firecracker", State: "running"}
	f.rows = append(f.rows, appleRow, m8920)

	var execs [][]string
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		rawArgv, _ := args["argv"].([]any)
		argv := make([]string, 0, len(rawArgv))
		for _, a := range rawArgv {
			s, _ := a.(string)
			argv = append(argv, s)
		}
		execs = append(execs, argv)
		if len(argv) == 0 {
			return 1, "", "empty", nil
		}
		switch argv[0] {
		case "stat":
			lines := []string{
				"1700000000 41ed /home/dev/stack/frontends/frontend",
				"1700000000 81a4 /home/dev/stack/frontends/frontend/package.json",
				"1700000000 81a4 /home/dev/stack/frontends/frontend/pnpm-lock.yaml",
			}
			if !depMissing {
				lines = append(lines, "1700000100 41ed /home/dev/stack/frontends/frontend/node_modules")
			}
			return 0, strings.Join(lines, "\n") + "\n", "", nil
		case "head":
			return 0, `{"packageManager":"pnpm@9.0.0","scripts":{"dev":"vite","build":"vite build"}}`, "", nil
		case "pnpm":
			return 0, "ok\n", "", nil
		default:
			return 0, fmt.Sprintf("ran %v", argv), "", nil
		}
	}
	return f, &execs
}

func TestRunPackageScriptDirectWithPassthrough(t *testing.T) {
	f, execs := setupRunDaemon(t, true)
	stdout, stderr, err := f.run("", "run", "8920", "frontend", "dev", "--install-if-needed", "--", "--host", "0.0.0.0")
	if err != nil {
		t.Fatal(err)
	}
	foundInstall, foundRun := false, false
	for _, argv := range *execs {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "pnpm --dir /home/dev/stack/frontends/frontend install") {
			foundInstall = true
		}
		if strings.Contains(joined, "pnpm --dir /home/dev/stack/frontends/frontend run dev --host 0.0.0.0") {
			foundRun = true
		}
	}
	if !foundInstall || !foundRun {
		t.Fatalf("execs=%v", *execs)
	}
	if !strings.Contains(stderr, "sw: int-8920 frontends/frontend dev") || strings.Contains(stdout, "forge:") {
		t.Fatalf("stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestRunListsScriptsWithLargePackageJSON(t *testing.T) {
	f, _ := setupRunDaemon(t, false)
	// Build a >20 KiB package.json that spills into an evidence artifact on the daemon.
	var deps []string
	for i := range 400 {
		deps = append(deps, fmt.Sprintf(`"@scope/pkg-%03d":"^1.2.3"`, i))
	}
	bigPkg := fmt.Sprintf(`{"packageManager":"pnpm@9.0.0","scripts":{"dev":"vite","typecheck":"tsc --noEmit"},"dependencies":{%s}}`, strings.Join(deps, ","))
	orig := f.execHandler
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		rawArgv, _ := args["argv"].([]any)
		if len(rawArgv) > 0 && rawArgv[0] == "head" {
			return 0, bigPkg, "", nil
		}
		return orig(args)
	}
	stdout, _, err := f.run("", "run", "8920", "frontend", "--list")
	if err != nil {
		t.Fatalf("forge run --list on large package.json failed: %v", err)
	}
	if !strings.Contains(stdout, "typecheck") || !strings.Contains(stdout, "tsc --noEmit") {
		t.Fatalf("stdout=%q", stdout)
	}
}

// TestRunKeepsTheProviderQualifier pins that the provider-qualified machine
// reaches forged as typed when two providers share a name.
func TestRunKeepsTheProviderQualifier(t *testing.T) {
	f, _ := setupRunDaemon(t, false)
	if _, _, err := f.run("", "run", "apple/int-9054", "frontend", "dev"); err != nil {
		t.Fatal(err)
	}
	last := f.sent[len(f.sent)-1]
	if last.Arguments["machine"] != "apple/int-9054" {
		t.Fatalf("machine=%v", last.Arguments["machine"])
	}
}

func TestRunPackageScriptStructuredOutputStaysParseable(t *testing.T) {
	f, _ := setupRunDaemon(t, false)
	stdout, _, err := f.run("", "run", "8920", "frontend", "dev", "--output", "json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stdout, "{\n") || !strings.Contains(stdout, `"script": "dev"`) || !strings.Contains(stdout, `"status": "completed"`) {
		t.Fatalf("stdout=%q", stdout)
	}
}

func TestRunListsScriptsWithoutExecution(t *testing.T) {
	f, execs := setupRunDaemon(t, false)
	stdout, _, err := f.run("", "run", "8920", "frontend", "scripts")
	if err != nil {
		t.Fatal(err)
	}
	for _, argv := range *execs {
		if len(argv) > 0 && argv[0] == "pnpm" {
			t.Fatalf("scripts listing must not execute pnpm: %v", argv)
		}
	}
	if !strings.Contains(stdout, "SCRIPT") || !strings.Contains(stdout, "dev") || !strings.Contains(stdout, "vite build") {
		t.Fatalf("stdout=%q", stdout)
	}
}

func TestRunRequiresTTYOrUsesPlainPicker(t *testing.T) {
	f, _ := setupRunDaemon(t, false)
	_, _, err := f.run("", "run", "8920", "frontend")
	if err == nil || !strings.Contains(err.Error(), "SW_SCRIPT_TTY_REQUIRED") {
		t.Fatalf("error=%v", err)
	}
	f, execs := setupRunDaemon(t, false)
	_, stderr, err := f.run("dev\n1\n", "run", "8920", "frontend", "--plain")
	if err != nil {
		t.Fatal(err)
	}
	ranDev := false
	for _, argv := range *execs {
		if strings.Contains(strings.Join(argv, " "), "run dev") {
			ranDev = true
		}
	}
	if !ranDev || !strings.Contains(stderr, "script filter") {
		t.Fatalf("execs=%v stderr=%q", *execs, stderr)
	}
}

func TestRootHelpIncludesRunCommand(t *testing.T) {
	stdout, _, err := execute(t, "--help")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "run") || !strings.Contains(stdout, "package.json") {
		t.Fatalf("help=%q", stdout)
	}
}

func TestPlainScriptSelectionCancelIsQuietWithStatus130(t *testing.T) {
	f, _ := setupRunDaemon(t, false)
	_, _, err := f.run("q\n", "run", "8920", "frontend", "--plain")
	if err == nil || !clierror.IsQuiet(err) || clierror.ExitCode(err) != 130 || !strings.Contains(err.Error(), "SW_SCRIPT_CANCELLED") {
		t.Fatalf("err=%v quiet=%t exit=%d", err, clierror.IsQuiet(err), clierror.ExitCode(err))
	}
}

// TestCompletionOfASleepingMachineOffersStaticSuggestions pins that Tab on a
// stopped machine still answers, with the repository aliases and the scripts
// listing, instead of failing the completion or waking the machine.
func TestCompletionOfASleepingMachineOffersStaticSuggestions(t *testing.T) {
	stubRepoManifest(t, testRepoManifest)
	f := startExecFakeDaemon(t)
	f.rows[0].Observed = "stopped"
	f.rows[0].Fleet.State = "stopped"
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"__complete", "run", "int-9054", ""}, "frontend\tfrontends/frontend"},
		{[]string{"__complete", "run", "int-9054", "frontend", ""}, "scripts\tlist available scripts"},
		{[]string{"__complete", "machine", "open", "int-9054", ""}, ""},
	} {
		stdout, _, err := f.run("", tc.args...)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(stdout, tc.want) || !strings.HasSuffix(strings.TrimSpace(stdout), ":4") {
			t.Fatalf("%v: completion=%q", tc.args, stdout)
		}
	}
	if len(f.sent) != 0 {
		t.Fatalf("completion on a stopped machine must not submit Intents: %+v", f.sent)
	}
}

func TestSelectOpenAndScriptNonTTYStdinFailFastWithoutHanging(t *testing.T) {
	newIdlePipeCmd := func(t *testing.T) *cobra.Command {
		t.Helper()
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = pw.Close()
			_ = pr.Close()
		})
		cmd := &cobra.Command{}
		cmd.SetIn(pr)
		return cmd
	}

	t.Run("selectOpenTarget", func(t *testing.T) {
		cmd := newIdlePipeCmd(t)
		_, _, err := selectOpenTarget(cmd, []repositorypicker.Repository{{Repository: "frontends/frontend"}})
		if errorCode(err) != "SW_MACHINE_OPEN_SELECTION_REQUIRED" {
			t.Fatalf("expected SW_MACHINE_OPEN_SELECTION_REQUIRED, got %v", err)
		}
	})

	t.Run("selectPackageScript", func(t *testing.T) {
		cmd := newIdlePipeCmd(t)
		_, err := selectPackageScript(cmd, []scriptpicker.Script{{Name: "dev", Command: "vite"}})
		if errorCode(err) != "SW_SCRIPT_SELECTION_REQUIRED" {
			t.Fatalf("expected SW_SCRIPT_SELECTION_REQUIRED, got %v", err)
		}
	})
}
