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
