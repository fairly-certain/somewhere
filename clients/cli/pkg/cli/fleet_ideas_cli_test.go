package cli

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestDashboardDemoFlagCheckAndOuterRouterGuard(t *testing.T) {
	listen := func(network, _ string) (net.Listener, error) {
		return net.Listen(network, "127.0.0.1:0")
	}
	// --demo must work without any FleetFactory or live daemon.
	stdout, _, err := executeFleet(t, nil, listen, config.Config{}, "dashboard", "--demo", "--check")
	if err != nil {
		t.Fatalf("dashboard --demo --check failed: %v", err)
	}
	if !strings.Contains(stdout, "demo mode") {
		t.Fatalf("expected demo mode notice in output:\n%s", stdout)
	}

	jsonOut, _, err := executeFleet(t, nil, listen, config.Config{}, "dashboard", "--demo", "--check", "-o", "json")
	if err != nil {
		t.Fatalf("dashboard --demo --check -o json failed: %v", err)
	}
	var started dashboardStart
	if err := json.Unmarshal([]byte(jsonOut), &started); err != nil || !started.Demo {
		t.Fatalf("expected demo=true in dashboardStart JSON, got %q err=%v", jsonOut, err)
	}

	if _, _, err := executeFleet(t, nil, listen, config.Config{}, "dashboard", "--demo", "--local", "--check"); err == nil || !strings.Contains(err.Error(), "SW_DASHBOARD_DEMO_CONFLICT") {
		t.Fatalf("expected SW_DASHBOARD_DEMO_CONFLICT, got %v", err)
	}

	// Outer dashboard router must enforce 409 demo_mode across all non-GET/HEAD routes,
	// including workbench routes.
	srv, err := dashboard.New(dashboard.Options{
		Fleet:   dashboard.NewDemoSnapshotter("v0.25.0", time.Now),
		Version: "v0.25.0",
		Demo:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7070/api/workbench/mac-studio/api-dev/wake", nil)
	req.Header.Set("X-Sw-Action", "1")
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"demo_mode"`) {
		t.Fatalf("expected outer router 409 demo_mode on workbench POST, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestStatusAndDashboardPropagateAlertsGuestUpdatesAndPressureBands(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{
		{"source": "local", "current": map[string]any{
			"host": "local", "machine": "firecracker/dev-1", "provider_instance": "local", "observed": "running",
			"guestd_version": "0.43.0", "guest_update_available": true,
			"fleet": map[string]any{"name": "dev-1", "provider": "firecracker", "state": "running"},
		}},
	}
	f.views["providers"] = []map[string]any{
		{"current": map[string]any{
			"instance": "local", "kind": "firecracker", "health": "ok", "primary": true,
			"host_pressure": map[string]any{"band": string(contract.PressureBandSaturated), "cpu_load_ratio": 0.96, "mem_available_mib": 512, "active_heavy_jobs": 4},
			"economics":     map[string]any{"billing_model": "local_free"},
		}},
	}
	f.views["notifications"] = []map[string]any{
		{
			"alert":   true,
			"rule":    "SW_BILLING_UNMANAGEABLE",
			"subject": "boat",
			"current": map[string]any{
				"reason":  "SW_BILLING_UNMANAGEABLE",
				"summary": "boat credentials expired while 2 sandboxes are running",
			},
		},
	}

	out, _, err := f.run(nil, "status")
	if err != nil {
		t.Fatalf("status failed: %v", err)
	}
	for _, want := range []string{"Attention (", "host pressure saturated", "guest daemon update available", "sw fleet converge", "SW_BILLING_UNMANAGEABLE"} {
		if !strings.Contains(out, want) {
			t.Fatalf("status output missing %q:\n%s", want, out)
		}
	}

	jsonOut, _, err := f.run(nil, "status", "-o", "json")
	if err != nil {
		t.Fatalf("status -o json failed: %v", err)
	}
	var report statusReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, jsonOut)
	}
	var sawCriticalPressure, sawGuestUpdate, sawAlert bool
	for _, issue := range report.Issues {
		switch {
		case issue.ID == "status:host-pressure" && issue.Severity == dashboard.SeverityCritical:
			sawCriticalPressure = true
		case strings.HasSuffix(issue.ID, ":guest-update") && issue.Hint == "sw fleet converge":
			sawGuestUpdate = true
		case issue.Category == dashboard.IssueCategoryAlert && strings.Contains(issue.Title, "SW_BILLING_UNMANAGEABLE"):
			sawAlert = true
		}
	}
	if !sawCriticalPressure || !sawGuestUpdate || !sawAlert {
		t.Fatalf("missing expected issues (pressure=%v guestUpdate=%v alert=%v): %+v", sawCriticalPressure, sawGuestUpdate, sawAlert, report.Issues)
	}

	// Verify dashboardFleet also includes active daemon alerts and guest_update_available.
	snap, err := (dashboardFleet{
		daemon:    daemonPaths{socket: f.socket, intents: f.intentsDir},
		localName: "workstation",
		version:   "v0.25.0",
		now:       time.Now,
	}).Snapshot(context.Background())
	if err != nil {
		t.Fatalf("dashboardFleet.Snapshot failed: %v", err)
	}
	var dashAlert, dashGuestUpd bool
	for _, issue := range snap.Issues {
		if issue.Category == dashboard.IssueCategoryAlert && strings.Contains(issue.Title, "SW_BILLING_UNMANAGEABLE") {
			dashAlert = true
		}
		if strings.HasSuffix(issue.ID, ":guest-update") {
			dashGuestUpd = true
		}
	}
	if !dashAlert || !dashGuestUpd {
		t.Fatalf("dashboard snapshot missing alert=%v or guestUpdate=%v: %+v", dashAlert, dashGuestUpd, snap.Issues)
	}
}

func TestStatusAndDashboardConsumeCommonDaemonIssuesView(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{
		{
			"key":    "firecracker/dev-1",
			"source": "firecracker",
			"current": map[string]any{
				"host":              "workstation",
				"machine":           "dev-1",
				"provider_instance": "firecracker",
				"observed":          "running",
				"fleet": map[string]any{
					"name":           "dev-1",
					"provider":       "firecracker",
					"state":          "running",
					"version_status": "current",
				},
			},
		},
	}
	f.views["issues"] = []map[string]any{
		{
			"id":       "readiness:daemon:clock sync",
			"category": "diagnostic",
			"severity": "warn",
			"title":    "host: clock sync",
			"detail":   "System clock offset is 2.400s (chrony).",
			"hint":     "sudo timedatectl set-ntp true",
		},
	}

	jsonOut, _, err := f.run(nil, "status", "-o", "json")
	if err != nil {
		t.Fatalf("status -o json failed: %v", err)
	}
	var report statusReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, jsonOut)
	}
	foundClock := false
	for _, issue := range report.Issues {
		if issue.ID == "readiness:daemon:clock sync" && issue.Category == dashboard.IssueCategoryDiagnostic {
			foundClock = true
		}
	}
	if !foundClock {
		t.Fatalf("expected sw status to consume common issues View row, got %+v", report.Issues)
	}

	dash := dashboardFleet{
		daemon:    daemonPaths{socket: f.socket, intents: f.intentsDir},
		report:    io.Discard,
		localName: "workstation",
		version:   "v0.25.0",
		now:       time.Now,
	}
	snap, err := dash.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("dashboardFleet.Snapshot: %v", err)
	}
	if len(snap.Issues) != 1 || snap.Issues[0].ID != "readiness:daemon:clock sync" {
		t.Fatalf("expected dashboardFleet to consume common issues View, got %+v", snap.Issues)
	}
}

func TestDoctorPrefersDaemonReadinessHostDiagnosticsOverLocalFallback(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{}
	f.views["readiness"] = []map[string]any{
		{
			"key":     "daemon#tailscale",
			"subject": "daemon",
			"step":    "tailscale",
			"holds":   true,
			"detail":  "Tailscale running (v1.82.0); key healthy and default route normal.",
		},
		{
			"key":     "daemon#clock sync",
			"subject": "daemon",
			"step":    "clock sync",
			"holds":   false,
			"detail":  "System clock offset is 2.400s (chrony).",
			"fix":     map[string]any{"kind": "settings", "args": []string{"sudo timedatectl set-ntp true"}},
		},
		{
			"key":     "daemon#power policy",
			"subject": "daemon",
			"step":    "power policy",
			"holds":   true,
			"detail":  "System sleep targets are masked and logind idle suspend is off.",
		},
	}

	access := newDaemonAccess(f.socket, f.intentsDir, io.Discard)
	// Confirm fallback dedupes against daemon readiness even if invoked directly.
	access.hostDiagCollect = func(context.Context) hostDiagFacts {
		return hostDiagFacts{
			OS:                    "linux",
			TailscalePresent:      true,
			TailscaleStatusRead:   true,
			TailscaleBackendState: "Running",
			ClockProbed:           true,
			TimeSynced:            "yes",
			PowerProbed:           true,
		}
	}

	result, err := collectDaemonDoctor(context.Background(), access, "workstation", "v0.25.0", "operator")
	if err != nil {
		t.Fatalf("collectDaemonDoctor: %v", err)
	}
	var sawDaemonClock, sawFallbackClock, sawFallbackTS, sawFallbackPower bool
	for _, c := range result.HostChecks {
		if c.Subject == "daemon" && c.Name == "clock sync" && c.Level == "fail" {
			sawDaemonClock = true
		}
		if c.Subject == "host" && c.Name == "clock" {
			sawFallbackClock = true
		}
		if c.Subject == "host" && c.Name == "tailscale-state" {
			sawFallbackTS = true
		}
		if c.Subject == "host" && c.Name == "power-policy" {
			sawFallbackPower = true
		}
	}
	if !sawDaemonClock {
		t.Fatalf("expected daemon clock sync check in result: %+v", result.HostChecks)
	}
	if sawFallbackClock || sawFallbackTS || sawFallbackPower {
		t.Fatalf("expected fallback host checks to be skipped when swd readiness provides them: %+v", result.HostChecks)
	}
}
