package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"gopkg.in/yaml.v3"
)

func TestFleetFreshAndMaxAgeForwardQueryParameters(t *testing.T) {
	t.Parallel()

	t.Run("default omits max_age and wait", func(t *testing.T) {
		t.Parallel()
		f := newFakeForged(t)
		if _, _, err := f.run(t, "fleet", "--no-color"); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		queries := append([]map[string][]string(nil), func() []map[string][]string {
			out := make([]map[string][]string, len(f.machinesQueries))
			for i, q := range f.machinesQueries {
				out[i] = q
			}
			return out
		}()...)
		f.mu.Unlock()
		if len(queries) < 2 {
			t.Fatalf("expected paginated machines View reads (>=2), got %d", len(queries))
		}
		for i, q := range queries {
			if q["max_age"] != nil || q["wait"] != nil {
				t.Fatalf("default fleet page %d unexpectedly sent freshness params: %v", i, q)
			}
		}
	})

	t.Run("--fresh sends max_age=0 and wait=15 on initial page only", func(t *testing.T) {
		t.Parallel()
		f := newFakeForged(t)
		if _, _, err := f.run(t, "fleet", "--fresh", "--no-color"); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		queries := append([]map[string][]string(nil), func() []map[string][]string {
			out := make([]map[string][]string, len(f.machinesQueries))
			for i, q := range f.machinesQueries {
				out[i] = q
			}
			return out
		}()...)
		f.mu.Unlock()
		if len(queries) < 2 {
			t.Fatalf("expected paginated machines View reads (>=2), got %d", len(queries))
		}
		if got := queries[0]["max_age"]; len(got) != 1 || got[0] != "0" {
			t.Fatalf("page 0 max_age = %v, want [0]", got)
		}
		if got := queries[0]["wait"]; len(got) != 1 || got[0] != "15" {
			t.Fatalf("page 0 wait = %v, want [15]", got)
		}
		for i := 1; i < len(queries); i++ {
			if queries[i]["max_age"] != nil || queries[i]["wait"] != nil {
				t.Fatalf("continuation page %d must not re-send max_age/wait: %v", i, queries[i])
			}
		}
	})

	t.Run("--max-age 15s sends max_age=15 and wait=15", func(t *testing.T) {
		t.Parallel()
		f := newFakeForged(t)
		if _, _, err := f.run(t, "fleet", "--max-age", "15s", "-o", "json"); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		first := f.machinesQueries[0]
		f.mu.Unlock()
		if first.Get("max_age") != "15" || first.Get("wait") != "15" {
			t.Fatalf("first query = %v, want max_age=15&wait=15", first)
		}
	})

	t.Run("--max-age 0s and 5m", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			flag    string
			wantSec string
		}{
			{flag: "0s", wantSec: "0"},
			{flag: "5m", wantSec: "300"},
		} {
			f := newFakeForged(t)
			if _, _, err := f.run(t, "fleet", "--max-age", tc.flag, "-o", "json"); err != nil {
				t.Fatalf("--max-age %s: %v", tc.flag, err)
			}
			f.mu.Lock()
			first := f.machinesQueries[0]
			f.mu.Unlock()
			if first.Get("max_age") != tc.wantSec || first.Get("wait") != "15" {
				t.Fatalf("--max-age %s query = %v, want max_age=%s&wait=15", tc.flag, first, tc.wantSec)
			}
		}
	})

	t.Run("validation errors", func(t *testing.T) {
		t.Parallel()
		f := newFakeForged(t)
		for _, args := range [][]string{
			{"fleet", "--max-age", "soon"},
			{"fleet", "--max-age", "-5s"},
		} {
			if _, _, err := f.run(t, args...); errorCode(err) != "SW_FLEET_MAX_AGE_INVALID" {
				t.Fatalf("%v: got code=%q err=%v, want SW_FLEET_MAX_AGE_INVALID", args, errorCode(err), err)
			}
		}
		if _, _, err := f.run(t, "fleet", "--fresh", "--max-age", "30s"); errorCode(err) != "SW_FLEET_FRESH_CONFLICT" {
			t.Fatalf("--fresh --max-age conflict: got code=%q err=%v, want SW_FLEET_FRESH_CONFLICT", errorCode(err), err)
		}
	})
}

func TestFleetStaleCoverageIndicatorsAndCleanJSON(t *testing.T) {
	t.Parallel()
	f := newFakeForged(t)
	fiveMinAgo := time.Now().Add(-5 * time.Minute).UTC()
	for i := range f.coverage {
		if f.coverage[i].Source == "local" {
			f.coverage[i].Freshness = contract.CoverageEntryFreshnessStale
			f.coverage[i].ObservedAt = &fiveMinAgo
		}
	}

	stdout, _, err := f.run(t, "fleet", "--no-color")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"mac (this host): apple, sw v0.32.0, gateway direct, 1 running, 2 stopped [stale, verified 5m ago]",
		"maybe: firecracker, sw v0.31.9, 0 running, 1 stopped [stale, unavailable, verified ",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q in human output:\n%s", want, stdout)
		}
	}

	jsonOut, stderr, err := f.run(t, "fleet", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	if stderr != "" {
		t.Fatalf("unexpected stderr on -o json: %q", stderr)
	}
	var parsed contract.Fleet
	if err := json.Unmarshal([]byte(jsonOut), &parsed); err != nil {
		t.Fatalf("fleet -o json invalid: %v\n%s", err, jsonOut)
	}
	if len(parsed.Hosts) != 2 || parsed.Hosts[0].Name != "mac" {
		t.Fatalf("unexpected fleet json hosts: %+v", parsed.Hosts)
	}
}

func TestFleetSurfacesBillingAndDriftAlertsInHumanModeOnly(t *testing.T) {
	t.Parallel()
	f := newFakeForged(t)
	msgUntracked := "2 untracked cloud VMs found on boat (boat/orphan-1, boat/orphan-2)."
	msgBilling := "exe account has no programmatic spend cap; check billing console."
	msgResurrected := "boat/rdev-old reappeared in provider inventory after delete."
	msgUnrelated := "frontend pipeline 418223 passed."
	msgInactive := "stale untracked notice that is no longer alerting."

	f.notifications = []contract.NotificationRow{
		{
			Alert:   true,
			Rule:    "inventory-drift",
			Subject: "provider:boat",
			Message: &msgUntracked,
			Current: map[string]any{"reason": "SW_UNTRACKED_CLOUD_RESOURCES"},
		},
		{
			Alert:   true,
			Rule:    "billing-unmanageable",
			Subject: "provider:exe",
			Message: &msgBilling,
			Current: map[string]any{"provider": "exe"},
		},
		{
			Alert:   true,
			Rule:    "SW_DELETE_RESURRECTED",
			Subject: "machine:boat/rdev-old",
			Message: &msgResurrected,
			Current: map[string]any{"machine": "boat/rdev-old"},
		},
		{
			Alert:   true,
			Rule:    "pipeline-finished",
			Subject: "gitlab:frontend:pipeline:418223",
			Message: &msgUnrelated,
			Current: map[string]any{"status": "success"},
		},
		{
			Alert:   false,
			Rule:    "inventory-drift",
			Subject: "provider:boat",
			Message: &msgInactive,
			Current: map[string]any{"reason": "SW_UNTRACKED_CLOUD_RESOURCES"},
		},
	}

	stdout, _, err := f.run(t, "fleet", "--no-color")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ALERT [SW_UNTRACKED_CLOUD_RESOURCES]: " + msgUntracked + " (provider:boat)",
		"ALERT [SW_BILLING_UNMANAGEABLE]: " + msgBilling + " (provider:exe)",
		"ALERT [SW_DELETE_RESURRECTED]: " + msgResurrected + " (machine:boat/rdev-old)",
		"action: Inspect untracked resources on the provider account",
		"action: Automatic cost management cannot control this provider's billing or quota",
		"action: A previously deleted machine reappeared in provider inventory",
		"mac (this host):",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q in fleet alert output:\n%s", want, stdout)
		}
	}
	for _, forbidden := range []string{msgUnrelated, msgInactive} {
		if strings.Contains(stdout, forbidden) {
			t.Fatalf("unexpected non-alert/unrelated notice %q in output:\n%s", forbidden, stdout)
		}
	}

	// -o json must remain strictly valid JSON with no banner text on stdout or stderr.
	jsonOut, jsonErr, err := f.run(t, "fleet", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	if jsonErr != "" {
		t.Fatalf("fleet -o json wrote to stderr: %q", jsonErr)
	}
	if strings.Contains(jsonOut, "ALERT [") {
		t.Fatalf("fleet -o json polluted with human alert banner:\n%s", jsonOut)
	}
	var parsed contract.Fleet
	if err := json.Unmarshal([]byte(jsonOut), &parsed); err != nil {
		t.Fatalf("fleet -o json invalid with active alerts: %v\n%s", err, jsonOut)
	}

	// -o yaml must remain strictly valid YAML with no banner text on stdout or stderr.
	yamlOut, yamlErr, err := f.run(t, "fleet", "-o", "yaml")
	if err != nil {
		t.Fatal(err)
	}
	if yamlErr != "" {
		t.Fatalf("fleet -o yaml wrote to stderr: %q", yamlErr)
	}
	if strings.Contains(yamlOut, "ALERT [") {
		t.Fatalf("fleet -o yaml polluted with human alert banner:\n%s", yamlOut)
	}
	var parsedYAML map[string]any
	if err := yaml.Unmarshal([]byte(yamlOut), &parsedYAML); err != nil {
		t.Fatalf("fleet -o yaml invalid with active alerts: %v\n%s", err, yamlOut)
	}
}

func TestFleetIgnoresMissingNotificationsView(t *testing.T) {
	t.Parallel()
	f := newFakeForged(t)
	f.noNotificationsView = true
	stdout, _, err := f.run(t, "fleet", "--no-color")
	if err != nil {
		t.Fatalf("fleet should succeed when notifications View is absent: %v", err)
	}
	if !strings.Contains(stdout, "mac (this host):") || strings.Contains(stdout, "ALERT [") {
		t.Fatalf("unexpected stdout:\n%s", stdout)
	}
}
