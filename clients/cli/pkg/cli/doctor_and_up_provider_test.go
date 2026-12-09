package cli

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
)

func TestDoctorReadsGuestdVersionAndNormalizesPrefix(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{
		{
			"key":    "firecracker/int-9739",
			"source": "local",
			"current": map[string]any{
				"host":              "local",
				"machine":           "firecracker/int-9739",
				"provider_instance": "local",
				"external_id":       "int-9739",
				"platform":          "linux-amd64",
				"observed":          "running",
				"guestd_version":    "somewhere version dev",
				"fleet": map[string]any{
					"name":     "int-9739",
					"provider": "firecracker",
					"state":    "running",
				},
			},
		},
	}

	access := daemonAccess{
		client: newDaemonClient(f.socket),
	}
	res, err := collectDaemonDoctor(context.Background(), access, "workstation", "dev", role.Host)
	if err != nil {
		t.Fatalf("collectDaemonDoctor: %v", err)
	}
	if len(res.Machines) != 1 {
		t.Fatalf("expected 1 machine, got %d: %+v", len(res.Machines), res.Machines)
	}
	mv := res.Machines[0]
	if mv.Version != "dev" || !mv.Available || mv.Drift || mv.Status != "current" {
		t.Fatalf("expected current/dev/available=true, got %+v", mv)
	}

	out, _, err := f.run(nil, "doctor")
	if err != nil {
		t.Fatalf("doctor command: %v", err)
	}
	if !strings.Contains(out, "SW VERSION") {
		t.Fatalf("expected SW VERSION table header in doctor output:\n%s", out)
	}
}

func TestDoctorLabelsCloudWithoutGuestSwAsExecFallbackAndLocalAsMissing(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{
		{
			"key": "boat/ml-lab", "source": "boat",
			"current": map[string]any{
				"host": "local", "machine": "boat/ml-lab", "provider_instance": "boat",
				"observed": "running", "guestd_version": "",
				"fleet": map[string]any{"name": "ml-lab", "provider": "boat", "state": "running"},
			},
		},
		{
			"key": "daytona/eval-1", "source": "daytona",
			"current": map[string]any{
				"host": "local", "machine": "daytona/eval-1", "provider_instance": "daytona",
				"observed": "running", "guestd_version": "",
				"fleet": map[string]any{"name": "eval-1", "provider": "daytona", "state": "running"},
			},
		},
		{
			"key": "boat/with-sw", "source": "boat",
			"current": map[string]any{
				"host": "local", "machine": "boat/with-sw", "provider_instance": "boat",
				"observed": "running", "guestd_version": "somewhere version dev",
				"fleet": map[string]any{"name": "with-sw", "provider": "boat", "state": "running"},
			},
		},
		{
			"key": "firecracker/int-9054", "source": "local",
			"current": map[string]any{
				"host": "local", "machine": "firecracker/int-9054", "provider_instance": "local",
				"observed": "running", "guestd_version": "",
				"fleet": map[string]any{"name": "int-9054", "provider": "firecracker", "state": "running"},
			},
		},
		{
			"key": "apple/int-9313", "source": "local",
			"current": map[string]any{
				"host": "local", "machine": "apple/int-9313", "provider_instance": "local",
				"observed": "running", "guestd_version": "",
				"fleet": map[string]any{"name": "int-9313", "provider": "apple", "state": "running"},
			},
		},
	}

	access := daemonAccess{client: newDaemonClient(f.socket)}
	res, err := collectDaemonDoctor(context.Background(), access, "workstation", "dev", role.Host)
	if err != nil {
		t.Fatalf("collectDaemonDoctor: %v", err)
	}
	byName := map[string]cliMachineVersion{}
	for _, m := range res.Machines {
		byName[m.Name] = m
	}
	want := map[string]string{
		"boat/ml-lab":    "exec-fallback",
		"daytona/eval-1": "exec-fallback",
		"boat/with-sw":   "current",
		"int-9054":       "missing",
		"int-9313":       "missing",
	}
	for name, wantStatus := range want {
		got, ok := byName[name]
		if !ok {
			t.Fatalf("missing machine %q in doctor result: %+v", name, res.Machines)
		}
		if got.Status != wantStatus {
			t.Errorf("machine %q status = %q, want %q (full=%+v)", name, got.Status, wantStatus, got)
		}
	}
}

func TestUpWorkspacePrefersDockerOverFirecrackerAndRefusesMissingExplicitProvider(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["providers"] = []map[string]any{
		{
			"current": map[string]any{
				"instance": "local",
				"kind":     "firecracker",
				"primary":  true,
				"health":   "ok",
				"economics": map[string]any{
					"billing_model": "local_free",
				},
			},
		},
		{
			"current": map[string]any{
				"instance": "docker-local",
				"kind":     "docker",
				"primary":  false,
				"health":   "ok",
				"economics": map[string]any{
					"billing_model": "local_free",
				},
			},
		},
	}
	access := daemonAccess{
		client: newDaemonClient(f.socket),
	}

	chosen, err := selectLocalFreeProvider(context.Background(), access)
	if err != nil {
		t.Fatalf("selectLocalFreeProvider: %v", err)
	}
	if chosen.Instance != "docker-local" {
		t.Fatalf("expected docker-local preferred over primary firecracker, got %q", chosen.Instance)
	}

	inst, rate, matched := resolveWorkspaceProvider(context.Background(), access, "")
	if !matched || inst != "docker-local" || rate != 0 {
		t.Fatalf("resolveWorkspaceProvider(auto) = (%q, %v, %v), want (docker-local, 0, true)", inst, rate, matched)
	}

	// Explicit missing provider must report matched=false instead of silently falling back to firecracker.
	f.views["providers"] = f.views["providers"][:1]
	_, _, matched = resolveWorkspaceProvider(context.Background(), access, "docker")
	if matched {
		t.Fatalf("expected matched=false when explicit provider docker is absent")
	}
}

func TestDoctorPrintsSingleOSAccurateDaemonNotInstalledMessageOnCleanHome(t *testing.T) {
	dir := t.TempDir()
	missingSock := filepath.Join(dir, "swd.sock")

	var stdout, stderr bytes.Buffer
	cmd := NewRootCommand(Dependencies{
		Out:          &stdout,
		ErrOut:       &stderr,
		DaemonSocket: missingSock,
		IntentDir:    filepath.Join(dir, "intents"),
		LoadConfig:   func(config.Options) (config.Config, error) { return config.Config{}, nil },
	})
	cmd.SetArgs([]string{"doctor"})
	err := cmd.Execute()
	if errorCode(err) != "SW_DAEMON_NOT_INSTALLED" {
		t.Fatalf("doctor on clean home returned %q (%v), want SW_DAEMON_NOT_INSTALLED", errorCode(err), err)
	}
	combined := stdout.String() + "\n" + stderr.String() + "\n" + err.Error()
	if count := strings.Count(combined, "SW_DAEMON_NOT_INSTALLED"); count != 1 {
		t.Fatalf("expected SW_DAEMON_NOT_INSTALLED once (not 4x), got %d occurrences:\n%s", count, combined)
	}

	// Verify collectDaemonDoctor itself produces zero redundant readiness/aws warnings.
	access := daemonAccess{client: newDaemonClient(missingSock)}
	res, colErr := collectDaemonDoctor(context.Background(), access, "fresh-host", "dev", role.Host)
	if errorCode(colErr) != "SW_DAEMON_NOT_INSTALLED" {
		t.Fatalf("collectDaemonDoctor returned %v, want SW_DAEMON_NOT_INSTALLED", colErr)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("expected no duplicate warnings when daemon is not installed, got: %v", res.Warnings)
	}

	// Verify OS-accurate init system hints for Linux (systemd) and macOS (launchd).
	for goos, wantInit := range map[string]string{"linux": "systemd", "darwin": "launchd"} {
		osErr := doctorDaemonNotInstalledError(errDaemonNotInstalled(missingSock), goos)
		var typed *clierror.Error
		if !errors.As(osErr, &typed) {
			t.Fatalf("expected *clierror.Error for %s, got %T", goos, osErr)
		}
		if !strings.Contains(typed.Hint, "Run `sw daemon install` first") || !strings.Contains(typed.Hint, wantInit) {
			t.Errorf("hint for %s = %q, want 'Run `sw daemon install` first' and %q", goos, typed.Hint, wantInit)
		}
	}
}

func TestDoctorSurfacesFailedModulesInReadinessChecks(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{}
	f.views["modules"] = []map[string]any{
		{
			"bundle":       "broken-pack",
			"state":        "failed",
			"reason":       "SW_EXTENSION_MANIFEST",
			"detail":       "manifest.json: invalid JSON",
			"boot_failure": true,
		},
		{
			"bundle":  "tampered-pack",
			"state":   "failed",
			"reason":  "SW_EXTENSION_DIGEST",
			"detail":  "executable sha256 mismatch",
			"context": "org-b",
		},
	}

	access := daemonAccess{client: newDaemonClient(f.socket)}
	res, err := collectDaemonDoctor(context.Background(), access, "workstation", "dev", role.Host)
	if err != nil {
		t.Fatalf("collectDaemonDoctor: %v", err)
	}
	if !doctorHasNonTrivialFault(res) {
		t.Fatalf("expected failed modules to trigger doctorHasNonTrivialFault")
	}

	foundBroken := false
	foundTampered := false
	for _, check := range res.HostChecks {
		if check.Subject == "module" && check.Name == "broken-pack" && check.Level == "fail" && strings.Contains(check.Message, "SW_EXTENSION_MANIFEST") {
			foundBroken = true
		}
		if check.Subject == "module" && check.Name == "tampered-pack [org-b]" && check.Level == "fail" && strings.Contains(check.Fix, "sw admin bundle update tampered-pack") {
			foundTampered = true
		}
	}
	if !foundBroken || !foundTampered {
		t.Fatalf("expected failed module checks in doctor HostChecks, got: %+v", res.HostChecks)
	}

	out, _, err := f.run(nil, "doctor")
	if err != nil {
		t.Fatalf("doctor command: %v", err)
	}
	for _, want := range []string{"module/broken-pack", "SW_EXTENSION_MANIFEST", "module/tampered-pack [org-b]", "sw admin bundle update tampered-pack"} {
		if !strings.Contains(out, want) {
			t.Fatalf("doctor output missing %q:\n%s", want, out)
		}
	}
}
