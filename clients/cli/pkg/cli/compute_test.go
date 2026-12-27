package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func float64Ptr(v float64) *float64 { return &v }

func TestComputeBriefJSONYAMLTableRefreshAndWorkloads(t *testing.T) {
	repoDir, _ := initDevTestRepo(t)
	if err := os.MkdirAll(filepath.Join(repoDir, ".somewhere"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifestYAML := `version: 1
workloads:
  check:
    description: Fast local/remote checks
    command: make check
    memory_mib: 4096
    tags: [somewhere-dev, go]
  android-apk:
    command: ./gradlew assembleRelease
    strategy: sync
    memory_mib: 16384
    tags: [android]
`
	if err := os.WriteFile(filepath.Join(repoDir, ".somewhere", "workloads.yaml"), []byte(manifestYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(repoDir)

	f := newFakeForged(t)
	briefPayload := computeBrief{
		Host: hostPressure{
			Band:            "saturated",
			CPULoadRatio:    0.88,
			MemAvailableMiB: 11240,
			MemTotalMiB:     65536,
			ActiveHeavyJobs: 2,
		},
		Policy: briefPolicy{
			AutoOffloadTiers:    []string{"included_pool"},
			PaygRequiresApprove: true,
		},
		ActivePools: []briefPool{
			{
				Pool:         "local",
				Kind:         "firecracker",
				BillingModel: "local_free",
				Residency:    "local",
				AvailableMiB: 57344,
				Profiles:     []briefProfile{{ID: "local", MemMiB: 57344}},
			},
			{
				Pool:                  "boat",
				AccountScope:          "boat:team-a",
				Kind:                  "boat",
				BillingModel:          "included_pool",
				Residency:             "us",
				AllowanceRemainingUSD: float64Ptr(19.12),
				AllowanceLimitUSD:     float64Ptr(20.0),
				Running:               "0/100",
				Starts24h:             "114/200",
				Profiles: []briefProfile{
					{ID: "boat-dev", MemMiB: 32768, UsdH: 0.036, Tags: []string{"forge-dev", "rust", "go"}},
				},
			},
			{
				Pool:         "exe",
				Kind:         "exe",
				BillingModel: "included_pool",
				Residency:    "eu",
				Running:      "0/25",
				PausedUsdH:   float64Ptr(0.0),
				Profiles: []briefProfile{
					{ID: "exe-dev", MemMiB: 65536, UsdH: 0.0, Tags: []string{"forge-dev"}},
				},
			},
		},
		Alerts: []string{"SW_BILLING_UNMANAGEABLE: old-pool"},
		PaygSummary: &briefPaygSummary{
			Count:     4,
			Instances: []string{"daytona", "e2b", "modal", "vercel"},
			Note:      "PAYG only; ask user before spending.",
		},
		CatalogOmitted: 136,
		NextActions: []briefAction{
			{Capability: "compute.advise.v1", When: "Decide local vs remote"},
		},
	}

	var briefQueries []url.Values
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/views/compute-brief" {
			f.mu.Lock()
			briefQueries = append(briefQueries, r.URL.Query())
			f.mu.Unlock()
			f.write(w, http.StatusOK, map[string]any{
				"contract_version": 8,
				"view":             "compute-brief",
				"cursor":           f.authority + ":1:42",
				"coverage":         []any{},
				"rows":             []any{briefPayload},
				"omissions":        map[string]any{"rows": 0},
			})
			return true
		}
		return false
	}

	stdout, _, err := f.run(t, "compute", "brief")
	if err != nil {
		t.Fatalf("forge compute brief: %v", err)
	}
	for _, want := range []string{
		"HOST: band=saturated cpu_load=0.88 mem_available=11240MiB/65536MiB heavy_jobs=2",
		"boat",
		"$19.12/$20.00",
		"starts_24h=114/200",
		"ALERT: SW_BILLING_UNMANAGEABLE: old-pool",
		"PAYG: 4 (daytona, e2b, modal, vercel)",
		"CATALOG OMITTED: 136",
		"NEXT ACTIONS: compute.advise.v1",
		"LOCAL WORKLOADS (",
		"android-apk",
		"./gradlew assembleRelease",
		"check",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("table output missing %q:\n%s", want, stdout)
		}
	}

	jsonOut, _, err := f.run(t, "compute", "brief", "-o", "json")
	if err != nil {
		t.Fatalf("forge compute brief -o json: %v", err)
	}
	var rawView struct {
		View   string         `json:"view"`
		Cursor string         `json:"cursor"`
		Rows   []computeBrief `json:"rows"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &rawView); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, jsonOut)
	}
	if rawView.View != "compute-brief" || rawView.Cursor != f.authority+":1:42" || len(rawView.Rows) != 1 {
		t.Fatalf("unexpected compute-brief JSON view: %+v", rawView)
	}
	if rawView.Rows[0].Host.Band != "saturated" || rawView.Rows[0].CatalogOmitted != 136 {
		t.Fatalf("unexpected decoded brief row: %+v", rawView.Rows[0])
	}

	yamlOut, _, err := f.run(t, "compute", "brief", "-o", "yaml")
	if err != nil {
		t.Fatalf("forge compute brief -o yaml: %v", err)
	}
	if !strings.Contains(yamlOut, "view: compute-brief") || !strings.Contains(yamlOut, "catalog_omitted: 136") {
		t.Fatalf("unexpected yaml output:\n%s", yamlOut)
	}

	if _, _, err := f.run(t, "compute", "brief", "--refresh"); err != nil {
		t.Fatalf("forge compute brief --refresh: %v", err)
	}
	f.mu.Lock()
	lastQ := briefQueries[len(briefQueries)-1]
	f.mu.Unlock()
	if lastQ.Get("max_age") != "0" || lastQ.Get("wait") != "15" {
		t.Fatalf("expected --refresh query max_age=0&wait=15, got %v", lastQ)
	}
}

func TestComputeBriefDaemonMissingPrintsRefusal(t *testing.T) {
	var out, errOut bytes.Buffer
	root := NewRootCommand(Dependencies{
		Out:          &out,
		ErrOut:       &errOut,
		DaemonSocket: filepath.Join(t.TempDir(), "missing.sock"),
		IntentDir:    filepath.Join(t.TempDir(), "intents"),
	})
	root.SetArgs([]string{"compute", "brief", "-o", "json"})
	err := root.Execute()
	if errorCode(err) != "SW_DAEMON_NOT_INSTALLED" {
		t.Fatalf("got errorCode=%q err=%v", errorCode(err), err)
	}
	if !strings.Contains(out.String(), "SW_DAEMON_NOT_INSTALLED") {
		t.Fatalf("expected structured error JSON on stdout, got %q", out.String())
	}
}

func boolPtr(v bool) *bool { return &v }

func TestComputeBriefOwnerContextAndInaccessiblePools(t *testing.T) {
	t.Run("inaccessible remote pool owned by another context", func(t *testing.T) {
		brief := computeBrief{
			Host: hostPressure{Band: "quiet", CPULoadRatio: 0.1, MemAvailableMiB: 16384},
			Policy: briefPolicy{
				AutoOffloadTiers:    []string{"included_pool"},
				PaygRequiresApprove: true,
			},
			ActivePools: []briefPool{
				{
					Pool:         "local",
					Kind:         "firecracker",
					BillingModel: "local_free",
					Residency:    "local",
					AvailableMiB: 16384,
				},
				{
					Pool:         "boat",
					OwnerContext: "team-alpha",
					Accessible:   boolPtr(false),
					Kind:         "boat",
					BillingModel: "included_pool",
					Residency:    "us",
					Running:      "0/10",
				},
			},
			NextActions: []briefAction{
				{Capability: "sw dev up --provider boat"},
				{Capability: "compute.advise.v1"},
			},
		}
		var buf bytes.Buffer
		if err := renderComputeBriefTable(&buf, "", []computeBrief{brief}, "", nil, nil, "default", false); err != nil {
			t.Fatalf("renderComputeBriefTable: %v", err)
		}
		got := buf.String()
		for _, want := range []string{
			"OWNER",
			"team-alpha (inaccessible)",
			"NOTE: pools owned by 'team-alpha' require --context team-alpha (or 'sw context use team-alpha')",
			"sw --context team-alpha dev up --provider boat",
			"compute.advise.v1 (requires --context team-alpha)",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("output missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("unbound non-default context with pool owned by another context", func(t *testing.T) {
		brief := computeBrief{
			Host: hostPressure{Band: "quiet", CPULoadRatio: 0.1, MemAvailableMiB: 16384},
			Policy: briefPolicy{
				AutoOffloadTiers:    []string{"included_pool"},
				PaygRequiresApprove: true,
			},
			ActivePools: []briefPool{
				{
					Pool:         "boat",
					OwnerContext: "team-beta",
					Kind:         "boat",
					BillingModel: "included_pool",
				},
			},
			NextActions: []briefAction{
				{Capability: "sw dev up --provider boat"},
			},
		}
		var buf bytes.Buffer
		if err := renderComputeBriefTable(&buf, "", []computeBrief{brief}, "", nil, nil, "team-alpha", true); err != nil {
			t.Fatalf("renderComputeBriefTable: %v", err)
		}
		got := buf.String()
		for _, want := range []string{
			"CONTEXT: team-alpha (non-default context active in unbound repo; switch with 'sw context use default' if unintended)",
			"team-beta",
			"NOTE: pools owned by 'team-beta' require --context team-beta (or 'sw context use team-beta')",
			"sw --context team-beta dev up --provider boat",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("output missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("mixed remote pools keep NEXT ACTIONS clean while noting inaccessible owner", func(t *testing.T) {
		brief := computeBrief{
			Host: hostPressure{Band: "quiet", CPULoadRatio: 0.1, MemAvailableMiB: 16384},
			Policy: briefPolicy{
				AutoOffloadTiers:    []string{"included_pool"},
				PaygRequiresApprove: true,
			},
			ActivePools: []briefPool{
				{
					Pool:         "exe",
					OwnerContext: "default",
					Accessible:   boolPtr(true),
					Kind:         "exe",
					BillingModel: "included_pool",
				},
				{
					Pool:         "boat",
					OwnerContext: "team-alpha",
					Accessible:   boolPtr(false),
					Kind:         "boat",
					BillingModel: "included_pool",
				},
			},
			NextActions: []briefAction{
				{Capability: "sw dev up --provider <instance> && sw dev run -- <cmd> && sw dev down"},
				{Capability: "sw offload run"},
			},
		}
		var buf bytes.Buffer
		if err := renderComputeBriefTable(&buf, "", []computeBrief{brief}, "", nil, nil, "default", false); err != nil {
			t.Fatalf("renderComputeBriefTable: %v", err)
		}
		got := buf.String()
		for _, want := range []string{
			"OWNER",
			"team-alpha (inaccessible)",
			"NOTE: pools owned by 'team-alpha' require --context team-alpha (or 'sw context use team-alpha')",
			"NEXT ACTIONS: sw dev up --provider <instance> && sw dev run -- <cmd> && sw dev down, sw offload run",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("output missing %q:\n%s", want, got)
			}
		}
		if strings.Contains(got, "sw dev down --context") || strings.Contains(got, "--context team-alpha dev") {
			t.Fatalf("mixed remote pools must not corrupt NEXT ACTIONS with inaccessible context:\n%s", got)
		}
	})

	t.Run("all-inaccessible remote pools apply --context consistently across dev chain and offload", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			action string
			want   string
		}{
			{
				name:   "template chain",
				action: "sw dev up --provider <instance> && sw dev run -- <cmd> && sw dev down",
				want:   "sw --context team-alpha dev up --provider boat && sw --context team-alpha dev run -- <cmd> && sw --context team-alpha dev down",
			},
			{
				name:   "daemon-enriched chain normalized",
				action: "sw dev up --provider boat --context team-alpha && sw dev run -- <cmd> && sw dev down",
				want:   "sw --context team-alpha dev up --provider boat && sw --context team-alpha dev run -- <cmd> && sw --context team-alpha dev down",
			},
			{
				name:   "already prefixed chain not duplicated",
				action: "sw --context team-alpha dev up --provider boat && sw --context team-alpha dev run -- <cmd> && sw --context team-alpha dev down",
				want:   "sw --context team-alpha dev up --provider boat && sw --context team-alpha dev run -- <cmd> && sw --context team-alpha dev down",
			},
			{
				name:   "offload run",
				action: "sw offload run",
				want:   "sw --context team-alpha offload run",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				brief := computeBrief{
					Host:   hostPressure{Band: "quiet", CPULoadRatio: 0.1, MemAvailableMiB: 16384},
					Policy: briefPolicy{AutoOffloadTiers: []string{"included_pool"}, PaygRequiresApprove: true},
					ActivePools: []briefPool{
						{
							Pool:         "boat",
							OwnerContext: "team-alpha",
							Accessible:   boolPtr(false),
							Kind:         "boat",
							BillingModel: "included_pool",
						},
					},
					NextActions: []briefAction{{Capability: tc.action}},
				}
				var buf bytes.Buffer
				if err := renderComputeBriefTable(&buf, "", []computeBrief{brief}, "", nil, nil, "default", false); err != nil {
					t.Fatalf("renderComputeBriefTable: %v", err)
				}
				got := buf.String()
				wantLine := "NEXT ACTIONS: " + tc.want
				if !strings.Contains(got, wantLine) {
					t.Fatalf("output missing %q:\n%s", wantLine, got)
				}
			})
		}
	})
}
