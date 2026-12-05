package cli

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func ptr[T any](v T) *T { return &v }

func TestRenderProvidersTableShowsEconomicsAndQuotas(t *testing.T) {
	rows := []contract.ProviderRow{
		{
			Instance: "boat",
			Kind:     "boat",
			Health:   contract.ProviderRowHealthOk,
			Capacity: contract.ProviderCapacity{Known: true, MemoryMib: 8192, ReservedMib: 0},
			Cost:     &contract.ProviderCost{Currency: "USD", PerHour: 0.036},
			Economics: &contract.ProviderEconomics{
				BillingModel: contract.ProviderEconomicsBillingModelIncludedPool,
				Currency:     "USD",
				Source:       contract.ProviderEconomicsSourceAPI,
				Tiers: &[]contract.PriceTier{
					{Size: "small", Vcpu: 1, MemoryMib: 2048, RunningUsdPerHour: 0.018, Available: ptr(true)},
					{Size: "default", Vcpu: 2, MemoryMib: 4096, RunningUsdPerHour: 0.036, Available: ptr(true)},
					{Size: "large", Vcpu: 4, MemoryMib: 8192, RunningUsdPerHour: 0.072, Available: ptr(true)},
				},
				Allowance: &contract.ProviderAllowance{
					IncludedRemainingUsd: ptr(19.98),
					IncludedTotalUsd:     ptr(20.00),
					WalletUsd:            ptr(0.00),
				},
				Quotas: &contract.ProviderQuotas{
					CanStart:        ptr(true),
					ActiveSandboxes: &contract.QuotaWindow{Used: 0, Limit: 100},
					SavedSnapshots:  &contract.QuotaWindow{Used: 1, Limit: 10},
					StartsDay:       &contract.QuotaWindow{Used: 4, Limit: 200},
				},
			},
		},
		{
			Instance: "local",
			Kind:     "firecracker",
			Primary:  true,
			Health:   contract.ProviderRowHealthOk,
			Capacity: contract.ProviderCapacity{Known: true, MemoryMib: 10240, ReservedMib: 2048},
			Cost:     &contract.ProviderCost{Currency: "USD", PerHour: 0},
			Economics: &contract.ProviderEconomics{
				BillingModel: contract.ProviderEconomicsBillingModelLocalFree,
				Currency:     "USD",
				Source:       contract.ProviderEconomicsSourceProviderDefault,
			},
		},
	}

	var buf bytes.Buffer
	if err := renderProvidersTable(&buf, rows); err != nil {
		t.Fatalf("renderProvidersTable: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"INSTANCE", "BILLING", "ECONOMICS",
		"local*", "firecracker", "8192/10240 MiB", "local_free", "$0.000/h",
		"boat", "included_pool", "default ($0.036/h)", "$19.98/$20.00 pool", "$0.00 wallet",
		"0/100 running", "1/10 snapshots", "4/200 starts/24h",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("providers table missing %q:\n%s", want, out)
		}
	}
	// Primary instance should appear before non-primary instances.
	if strings.Index(out, "local*") > strings.Index(out, "\nboat") {
		t.Errorf("expected primary instance local* before boat:\n%s", out)
	}
}

func TestRenderPlacementPlanResultFormatsSelectionBillingAndReasons(t *testing.T) {
	localBilling := contract.PlacementCandidateBillingModel("local_free")
	boatBilling := contract.PlacementCandidateBillingModel("included_pool")
	res := map[string]any{
		"plan": contract.PlacementPlan{
			PlanDigest: "sha256:abc",
			Selected:   &contract.PlacementTarget{Instance: "local", Owner: "dmn_01"},
			Candidates: []contract.PlacementCandidate{
				{
					Instance:         "local",
					Kind:             "firecracker",
					Owner:            "dmn_01",
					Accepted:         true,
					AvailableMib:     10240,
					BillingModel:     &localBilling,
					CostKnown:        true,
					Cost:             &contract.ProviderCost{Currency: "USD", PerHour: 0},
					EconomicsSummary: ptr("$0.000/h · local_free"),
				},
				{
					Instance:         "boat",
					Kind:             "boat",
					Owner:            "dmn_01",
					Accepted:         false,
					AvailableMib:     8192,
					BillingModel:     &boatBilling,
					CostKnown:        true,
					Cost:             &contract.ProviderCost{Currency: "USD", PerHour: 0.072},
					EconomicsSummary: ptr("large ($0.072/h) · $0.00 pool left"),
					Reasons: []contract.PlacementReason{
						{Code: contract.PlacementReasonCode("quota_exhausted"), Detail: "daily start limit reached"},
					},
				},
			},
		},
	}

	var buf bytes.Buffer
	handled, err := renderPlacementPlanResult(&buf, res)
	if err != nil {
		t.Fatalf("renderPlacementPlanResult: %v", err)
	}
	if !handled {
		t.Fatal("expected placement plan result to be handled")
	}
	out := buf.String()
	for _, want := range []string{
		"Selected: local (firecracker) · $0.000/h (local_free)",
		"INSTANCE", "FIT", "BILLING", "PRICE/H", "ECONOMICS / REASONS",
		"local", "yes", "10240 MiB", "local_free", "$0.000/h",
		"boat", "no", "8192 MiB", "included_pool", "$0.072/h",
		"quota_exhausted: daily start limit reached",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("placement plan table missing %q:\n%s", want, out)
		}
	}
}

func TestProviderListCommandReadsProvidersViewFromDaemon(t *testing.T) {
	origBenchDir := providerBenchmarkDir
	providerBenchmarkDir = func() string { return "" }
	t.Cleanup(func() { providerBenchmarkDir = origBenchDir })

	dir, err := os.MkdirTemp("/tmp", "fgp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/views/providers" {
			http.NotFound(w, r)
			return
		}
		payload := map[string]any{
			"rows": []map[string]any{
				{
					"key": "boat",
					"current": map[string]any{
						"instance":  "boat",
						"kind":      "boat",
						"primary":   false,
						"health":    "ok",
						"resources": 0,
						"capacity":  map[string]any{"known": true, "memory_mib": 8192, "reserved_mib": 0, "generation": 0},
						"cost":      map[string]any{"currency": "USD", "per_hour": 0.036},
						"economics": map[string]any{
							"billing_model": "included_pool",
							"currency":      "USD",
							"source":        "api",
							"allowance":     map[string]any{"included_remaining_usd": 19.98, "included_total_usd": 20.0, "wallet_usd": 0.0},
							"quotas": map[string]any{
								"can_start":        true,
								"active_sandboxes": map[string]any{"used": 0, "limit": 100},
								"saved_snapshots":  map[string]any{"used": 1, "limit": 10},
							},
						},
					},
				},
			},
			"coverage": []any{},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload)
	})}
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { _ = srv.Close() })

	var out bytes.Buffer
	root := NewRootCommand(Dependencies{Out: &out, ErrOut: &out, DaemonSocket: socket})
	root.SetArgs([]string{"provider", "list"})
	if err := root.Execute(); err != nil {
		t.Fatalf("forge provider list: %v\n%s", err, out.String())
	}
	got := out.String()
	for _, want := range []string{"boat", "included_pool", "$19.98/$20.00 pool", "1/10 snapshots"} {
		if !strings.Contains(got, want) {
			t.Errorf("forge provider list output missing %q:\n%s", want, got)
		}
	}

	var viewOut bytes.Buffer
	viewRoot := NewRootCommand(Dependencies{Out: &viewOut, ErrOut: &viewOut, DaemonSocket: socket})
	viewRoot.SetArgs([]string{"view", "providers"})
	if err := viewRoot.Execute(); err != nil {
		t.Fatalf("forge view providers: %v\n%s", err, viewOut.String())
	}
	for _, want := range []string{"BILLING", "ECONOMICS", "included_pool", "$19.98/$20.00 pool"} {
		if !strings.Contains(viewOut.String(), want) {
			t.Errorf("forge view providers output missing %q:\n%s", want, viewOut.String())
		}
	}
}

func TestRenderPlacementPlanForDaemonFetchesSpilledEvidenceArtifact(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fgp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/views/evidence" || r.URL.Query().Get("ref") != "ev_test1" || r.URL.Query().Get("selector") != "/plan" {
			http.NotFound(w, r)
			return
		}
		payload := map[string]any{
			"rows": []map[string]any{
				{"selector": "/plan/plan_digest", "value": "sha256:test"},
				{"selector": "/plan/selected", "value": map[string]any{"instance": "boat", "owner": "dmn_01"}},
				{
					"selector": "/plan/candidates",
					"value": []map[string]any{
						{
							"instance":          "boat",
							"kind":              "boat",
							"owner":             "dmn_01",
							"accepted":          true,
							"available_mib":     8192,
							"billing_model":     "included_pool",
							"cost_known":        true,
							"cost":              map[string]any{"currency": "USD", "per_hour": 0.072},
							"economics_summary": "large ($0.072/h) · $19.94 pool left",
							"reasons":           []any{},
						},
					},
				},
			},
			"coverage": []any{},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload)
	})}
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := newDaemonClient(socket)
	res := map[string]any{
		"summary":   "1 of 1 candidates fit",
		"artifacts": []any{map[string]any{"ref": "ev_test1", "bytes": 2627}},
	}
	var buf bytes.Buffer
	handled, err := renderPlacementPlanForDaemon(t.Context(), client, &buf, res)
	if err != nil {
		t.Fatalf("renderPlacementPlanForDaemon: %v", err)
	}
	if !handled {
		t.Fatal("expected spilled evidence plan to be handled")
	}
	for _, want := range []string{"Selected: boat (boat) · $0.072/h (included_pool)", "large ($0.072/h) · $19.94 pool left"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("spilled placement plan missing %q:\n%s", want, buf.String())
		}
	}

	// Verify top-level `selected` is preserved when /plan evidence omits /plan/selected.
	assembled := map[string]json.RawMessage{
		"candidates": json.RawMessage(`[]`),
	}
	mergeTopLevelPlanFields(assembled, map[string]any{
		"selected": map[string]any{"instance": "local", "owner": "dmn_01"},
	})
	if string(assembled["selected"]) == "" || !strings.Contains(string(assembled["selected"]), `"local"`) {
		t.Fatalf("mergeTopLevelPlanFields did not preserve selected: %v", assembled)
	}
}

func TestRenderProvidersTableSurfacesPinnedTierSnapshotAndBenchmarkNotes(t *testing.T) {
	rows := []contract.ProviderRow{
		{
			Instance: "boat-app-small",
			Kind:     "boat",
			Health:   contract.ProviderRowHealthOk,
			Capacity: contract.ProviderCapacity{Known: true, MemoryMib: 4096},
			Economics: &contract.ProviderEconomics{
				BillingModel: contract.ProviderEconomicsBillingModelIncludedPool,
				Currency:     "USD",
				Source:       contract.ProviderEconomicsSourceAPI,
				Tiers: &[]contract.PriceTier{
					{Size: "small", Vcpu: 2, MemoryMib: 4096, RunningUsdPerHour: 0.018, Available: ptr(true)},
				},
				Notes: ptr("from fullstack-core · ttl 2h · bench 2026-11-23: boot 6.2s, exec 117ms, h2 cold 5.51s / warm 0.65s · Live quotas"),
			},
		},
		{
			Instance: "gcp-medium",
			Kind:     "gcp",
			Health:   contract.ProviderRowHealthOk,
			Capacity: contract.ProviderCapacity{Known: true, MemoryMib: 16384},
			Economics: &contract.ProviderEconomics{
				BillingModel: contract.ProviderEconomicsBillingModelPayg,
				Currency:     "USD",
				Source:       contract.ProviderEconomicsSourceProviderDefault,
				Tiers: &[]contract.PriceTier{
					{Size: "e2-standard-2", Vcpu: 2, MemoryMib: 8192, RunningUsdPerHour: 0.067, Available: ptr(true)},
					{Size: "e2-standard-4", Vcpu: 4, MemoryMib: 16384, RunningUsdPerHour: 0.134, Available: ptr(true)},
				},
			},
		},
	}

	var buf bytes.Buffer
	if err := renderProvidersTable(&buf, rows); err != nil {
		t.Fatalf("renderProvidersTable: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"small ($0.018/h)",
		"from fullstack-core",
		"ttl 2h",
		"bench 2026-11-23: boot 6.2s, exec 117ms, h2 cold 5.51s / warm 0.65s",
		"e2-standard-4 ($0.134/h)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("providers table missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Live quotas") {
		t.Errorf("verbose prose note should not clutter compact economics summary:\n%s", out)
	}
}

func TestReadLocalBenchmarkNoteFallsBackToProviderKind(t *testing.T) {
	dir := t.TempDir()
	record := `{"timestamp":"2026-11-23T22:46:39Z","bootP50Ms":6239,"execRttP50Ms":117,"coldLoadMs":5506,"warmLoadMs":645,"httpProtocol":"h2"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "boat.jsonl"), []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	got := readLocalBenchmarkNote(dir, "boat-app-small", "boat")
	want := "bench 2026-11-23: boot 6.2s, exec 117ms, h2 cold 5.51s / warm 0.65s"
	if got != want {
		t.Fatalf("readLocalBenchmarkNote = %q, want %q", got, want)
	}
}

func TestFormatDataLocalityAndTableRendering(t *testing.T) {
	euRes := contract.DataLocalityResidencyEu
	localRes := contract.DataLocalityResidencyLocal
	euSov := contract.DataLocalityJurisdictionEuSovereign
	usEnt := contract.DataLocalityJurisdictionUsEntity
	localJur := contract.DataLocalityJurisdictionLocal

	if got := formatDataLocality(nil); got != "-" {
		t.Fatalf("nil locality = %q", got)
	}
	if got := formatDataLocality(&contract.DataLocality{Residency: &localRes, Jurisdiction: &localJur}); got != "local" {
		t.Fatalf("local locality = %q", got)
	}
	if got := formatDataLocality(&contract.DataLocality{Region: ptr("fra1"), Residency: &euRes, Jurisdiction: &usEnt}); got != "eu (fra1) · us_entity" {
		t.Fatalf("eu fra1 locality = %q", got)
	}
	if got := formatDataLocality(&contract.DataLocality{Region: ptr("fr-par-1"), Residency: &euRes, Jurisdiction: &euSov}); got != "eu (fr-par-1) · eu_sovereign" {
		t.Fatalf("eu sovereign locality = %q", got)
	}
	if got := formatDataLocality(&contract.DataLocality{Region: ptr("eu"), Residency: &euRes, Jurisdiction: &usEnt}); got != "eu · us_entity" {
		t.Fatalf("eu redundant region locality = %q", got)
	}

	rows := []contract.ProviderRow{
		{
			Instance:     "daytona",
			Kind:         "daytona",
			Health:       contract.ProviderRowHealthOk,
			DataLocality: &contract.DataLocality{Region: ptr("eu"), Residency: &euRes, Jurisdiction: &usEnt},
			Capacity:     contract.ProviderCapacity{Known: true, MemoryMib: 8192},
		},
	}
	var buf bytes.Buffer
	if err := renderProvidersTable(&buf, rows); err != nil {
		t.Fatalf("renderProvidersTable: %v", err)
	}
	for _, want := range []string{"LOCALITY", "eu · us_entity"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("providers table missing %q:\n%s", want, buf.String())
		}
	}
}

func TestRenderFleetProvidersAndPlacementShowsOwnerColumn(t *testing.T) {
	origBenchDir := providerBenchmarkDir
	providerBenchmarkDir = func() string { return "" }
	t.Cleanup(func() { providerBenchmarkDir = origBenchDir })

	view := observedView{
		Rows: []json.RawMessage{
			json.RawMessage(`{"key":"local","source":"providers","owner":"dmn_local","reachable":true,"owner_freshness":"current","current":{"instance":"local","kind":"firecracker","primary":true,"health":"ok","resources":1,"capacity":{"known":true,"memory_mib":16384,"reserved_mib":0,"generation":0},"data_locality":{"residency":"local","jurisdiction":"local"}}}`),
			json.RawMessage(`{"key":"docker","source":"dmn_peer/providers","owner":"dmn_peer","reachable":true,"owner_freshness":"current","current":{"instance":"docker","kind":"docker","primary":false,"health":"ok","resources":0,"capacity":{"known":true,"memory_mib":24576,"reserved_mib":0,"generation":0},"data_locality":{"region":"fr-par","residency":"eu","jurisdiction":"eu_sovereign"}}}`),
		},
	}
	var pbuf bytes.Buffer
	if err := renderProvidersViewTable(&pbuf, view); err != nil {
		t.Fatalf("renderProvidersViewTable: %v", err)
	}
	pout := pbuf.String()
	for _, want := range []string{"OWNER", "local*", "local", "dmn_peer", "docker", "eu (fr-par) · eu_sovereign"} {
		if !strings.Contains(pout, want) {
			t.Errorf("fleet providers table missing %q:\n%s", want, pout)
		}
	}

	localBilling := contract.PlacementCandidateBillingModel("local_free")
	euRes := contract.DataLocalityResidencyEu
	euSov := contract.DataLocalityJurisdictionEuSovereign
	res := map[string]any{
		"plan": contract.PlacementPlan{
			PlanDigest: "sha256:fleet",
			Selected:   &contract.PlacementTarget{Instance: "docker", Owner: "dmn_peer"},
			Candidates: []contract.PlacementCandidate{
				{
					Instance:     "local",
					Kind:         "firecracker",
					Owner:        "dmn_local",
					Accepted:     false,
					AvailableMib: 16384,
					BillingModel: &localBilling,
					Reasons:      []contract.PlacementReason{{Code: "residency", Detail: "it runs in local residency, not eu"}},
				},
				{
					Instance:     "docker",
					Kind:         "docker",
					Owner:        "dmn_peer",
					Accepted:     true,
					AvailableMib: 24576,
					BillingModel: &localBilling,
					CostKnown:    true,
					Cost:         &contract.ProviderCost{Currency: "USD", PerHour: 0},
					DataLocality: &contract.DataLocality{Region: ptr("fr-par"), Residency: &euRes, Jurisdiction: &euSov},
				},
			},
		},
	}
	var cbuf bytes.Buffer
	handled, err := renderPlacementPlanResult(&cbuf, res)
	if err != nil || !handled {
		t.Fatalf("renderPlacementPlanResult: handled=%v err=%v", handled, err)
	}
	cout := cbuf.String()
	for _, want := range []string{
		"Selected: docker (docker) on dmn_peer · $0.000/h (local_free)",
		"INSTANCE", "OWNER", "dmn_local", "dmn_peer", "eu (fr-par) · eu_sovereign",
	} {
		if !strings.Contains(cout, want) {
			t.Errorf("fleet placement plan missing %q:\n%s", want, cout)
		}
	}
}

func TestProviderListRefreshSendsMaxAgeZeroWhenOperationsAbsent(t *testing.T) {
	t.Parallel()
	dir, err := os.MkdirTemp("", "fgp")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var queries []string
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/views/providers" {
				mu.Lock()
				queries = append(queries, r.URL.RawQuery)
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"rows":[],"coverage":[],"arguments":null}`))
				return
			}
			http.NotFound(w, r)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	cmd := newProviderListCommand(&globalOptions{format: "json"}, daemonPaths{
		socket:  sock,
		intents: filepath.Join(dir, "i"),
	})
	cmd.SetArgs([]string{"--refresh"})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("provider list --refresh: %v\n%s", err, out.String())
	}
	mu.Lock()
	got := append([]string(nil), queries...)
	mu.Unlock()
	if len(got) < 2 {
		t.Fatalf("expected initial cached read + max_age=0 refresh read, got %v", got)
	}
	last := got[len(got)-1]
	if !strings.Contains(last, "max_age=0") || !strings.Contains(last, "wait=15") {
		t.Fatalf("provider list --refresh did not send max_age=0&wait=15: last query = %q (all: %v)", last, got)
	}
}

func TestProviderListResolvesPeerDisplayNameInHumanTableAndKeepsULIDInJSON(t *testing.T) {
	origBenchDir := providerBenchmarkDir
	providerBenchmarkDir = func() string { return "" }
	t.Cleanup(func() { providerBenchmarkDir = origBenchDir })

	peerID := "dmn_01M8W66JHC0PKSDS59VTH2D95J"
	f := startTwelveVerbFakeDaemon(t)
	f.views["providers"] = []map[string]any{
		{
			"key": "local", "source": "providers", "owner": "dmn_local", "reachable": true, "owner_freshness": "current",
			"current": map[string]any{"instance": "local", "kind": "firecracker", "primary": true, "health": "ok", "capacity": map[string]any{"known": true, "memory_mib": 16384}},
		},
		{
			"key": "apple", "source": peerID + "/providers", "owner": peerID, "reachable": true, "owner_freshness": "current",
			"current": map[string]any{"instance": "apple", "kind": "apple", "primary": false, "health": "ok", "capacity": map[string]any{"known": true, "memory_mib": 24576}},
		},
	}
	f.views["peers"] = []map[string]any{
		{"daemon": peerID, "display_name": "michels-macbook-pro.tail1234.ts.net"},
	}

	tableOut, _, err := f.run(nil, "provider", "list")
	if err != nil {
		t.Fatalf("provider list table failed: %v", err)
	}
	if !strings.Contains(tableOut, "michels-macbook-pro") {
		t.Fatalf("expected enrolled peer display name in provider list table:\n%s", tableOut)
	}
	if strings.Contains(tableOut, peerID) {
		t.Fatalf("raw daemon ULID leaked into provider list human table:\n%s", tableOut)
	}

	jsonOut, _, err := f.run(nil, "provider", "list", "-o", "json")
	if err != nil {
		t.Fatalf("provider list json failed: %v", err)
	}
	if !strings.Contains(jsonOut, peerID) {
		t.Fatalf("expected raw daemon ULID preserved in provider list JSON:\n%s", jsonOut)
	}
}
