package cli

import (
	"context"
	"strings"
	"testing"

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
