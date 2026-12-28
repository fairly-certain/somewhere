package cli

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
)

func TestStatusDecodesScopedServesClaimsAndJoinsEndpoints(t *testing.T) {
	claimsView := viewRead{
		Rows: []json.RawMessage{
			json.RawMessage(`{"current":{"subject":"hostdir/fe-a@res-1:1/slot/host:fe-a:api","type":"serves","owner":"workstation","object":{"kind":"value","value":{"state":"running","port":8080,"invocation_id":"inv-1"}}}}`),
			json.RawMessage(`{"current":{"subject":"hostdir/fe-b@res-2:1/slot/ctx:dev:host:fe-b:web","type":"serves","owner":"workstation","object":{"kind":"value","value":{"state":"running","port":3000,"invocation_id":"inv-2"}}}}`),
			json.RawMessage(`{"current":{"subject":"local/dev-1/slot/worker","type":"serves","owner":"workstation","object":{"kind":"value","value":{"state":"degraded","invocation_id":"inv-3"}}}}`),
		},
	}
	condView := viewRead{
		Rows: []json.RawMessage{
			json.RawMessage(`{"current":{"subject":"fe-a#api","kind":"ready.v1","holds":true}}`),
		},
	}
	services := collectServiceReadinessFromViews(condView, true, claimsView, true)
	if len(services) != 3 {
		t.Fatalf("expected 3 decoded services, got %d: %+v", len(services), services)
	}
	byKey := map[string]statusServiceRow{}
	for _, s := range services {
		byKey[s.Machine+"/"+s.Service] = s
	}
	if got := byKey["fe-a/api"]; got.Readiness != "ready" || got.Port != 8080 || got.Provider != "hostdir" {
		t.Fatalf("unexpected fe-a/api row: %+v", got)
	}
	if got := byKey["fe-b/web"]; got.Readiness != "listening" || got.Port != 3000 || got.Provider != "hostdir" {
		t.Fatalf("unexpected fe-b/web row: %+v", got)
	}
	if got := byKey["local/dev-1/worker"]; got.Readiness != "degraded" || got.Provider != "local" {
		t.Fatalf("unexpected local/dev-1/worker row: %+v", got)
	}

	localName := localHostName(config.Config{})
	endpointsView := viewRead{
		Rows: []json.RawMessage{
			// Enriches hostdir claim-backed fe-a/api with explicit mux_port 7481 URL and incarnation.
			json.RawMessage(`{"current":{"key":"` + localName + `/hostdir/fe-a/api","authority":"` + localName + `","provider_instance":"hostdir","machine":"fe-a","service":"api","port":8080,"protocol":"http","state":"running","incarnation":"inc-fe-a","mux_port":7481}}`),
			// Unmatched _observed listener with NO mux_port must leave URL empty (never fabricate :7480).
			json.RawMessage(`{"current":{"key":"` + localName + `/_observed/tmux-app/storybook","authority":"` + localName + `","provider_instance":"_observed","machine":"tmux-app","service":"storybook","port":6006,"protocol":"http","state":"observed","observed":true,"incarnation":"inc-sb"}}`),
		},
	}
	joined := joinStatusEndpoints(services, endpointsView, true, localName)
	if len(joined) != 4 {
		t.Fatalf("expected 4 joined service rows, got %d: %+v", len(joined), joined)
	}
	byKey = map[string]statusServiceRow{}
	for _, s := range joined {
		byKey[s.Machine+"/"+s.Service] = s
	}
	apiRow := byKey["fe-a/api"]
	if apiRow.URL != "http://api--fe-a.sw.localhost:7481/" || apiRow.Incarnation != "inc-fe-a" || apiRow.Port != 8080 {
		t.Fatalf("fe-a/api not enriched with mux_port 7481 URL/incarnation: %+v", apiRow)
	}
	obsRow := byKey["tmux-app/storybook"]
	if obsRow.Readiness != "observed" || !obsRow.Observed || obsRow.URL != "" || obsRow.Incarnation != "inc-sb" {
		t.Fatalf("expected unmatched observed endpoint without mux_port to leave URL empty, got: %+v", obsRow)
	}
}

func TestStatusDoesNotMergeDistinctProvidersOrAuthoritiesAndNeverFabricatesMuxPort(t *testing.T) {
	localName := localHostName(config.Config{})
	services := []statusServiceRow{
		{
			Machine:   "fe-a",
			Service:   "api",
			Readiness: "ready",
			Provider:  "hostdir",
			Port:      8080,
		},
	}
	endpointsView := viewRead{
		Rows: []json.RawMessage{
			// Local hostdir endpoint without mux_port matches claim row, leaves URL empty.
			json.RawMessage(`{"current":{"key":"` + localName + `/hostdir/fe-a/api","authority":"` + localName + `","provider_instance":"hostdir","machine":"fe-a","service":"api","port":8080,"protocol":"http","state":"running","incarnation":"inc-hostdir"}}`),
			// Local _observed endpoint for the same (machine, service) must stay distinct.
			json.RawMessage(`{"current":{"key":"` + localName + `/_observed/fe-a/api","authority":"` + localName + `","provider_instance":"_observed","machine":"fe-a","service":"api","port":8081,"protocol":"http","state":"observed","observed":true,"incarnation":"inc-obs","mux_port":7481}}`),
			// Remote hostdir endpoint for the same (machine, service) must NOT merge into local claim row.
			json.RawMessage(`{"current":{"key":"peer-b/hostdir/fe-a/api","authority":"peer-b","provider_instance":"hostdir","machine":"fe-a","service":"api","port":8080,"protocol":"http","state":"running","incarnation":"inc-remote","mux_port":7481}}`),
		},
	}
	joined := joinStatusEndpoints(services, endpointsView, true, localName)
	if len(joined) != 3 {
		t.Fatalf("expected 3 distinct rows (local hostdir, local _observed, remote hostdir), got %d: %+v", len(joined), joined)
	}
	var gotLocalHostdir, gotLocalObs, gotRemote *statusServiceRow
	for i := range joined {
		row := &joined[i]
		switch {
		case row.Provider == "hostdir" && row.Authority == localName:
			gotLocalHostdir = row
		case row.Provider == "_observed" && row.Authority == localName:
			gotLocalObs = row
		case row.Authority == "peer-b":
			gotRemote = row
		}
	}
	if gotLocalHostdir == nil || gotLocalHostdir.URL != "" || gotLocalHostdir.Incarnation != "inc-hostdir" {
		t.Fatalf("unexpected local hostdir row: %+v", gotLocalHostdir)
	}
	if gotLocalObs == nil || !gotLocalObs.Observed || gotLocalObs.URL != "http://api--fe-a.sw.localhost:7481/" {
		t.Fatalf("unexpected local _observed row: %+v", gotLocalObs)
	}
	if gotRemote == nil || gotRemote.URL != "" || gotRemote.Incarnation != "inc-remote" {
		t.Fatalf("unexpected remote row: %+v", gotRemote)
	}
}

func TestStatusFetchesScopedServesClaimsViaTypeFilter(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	localName := localHostName(config.Config{})
	f.views["machines"] = []map[string]any{
		{
			"source": "hostdir",
			"current": map[string]any{
				"host":              localName,
				"machine":           "hostdir/fe-a",
				"provider_instance": "hostdir",
				"observed":          "running",
				"fleet": map[string]any{
					"name":     "fe-a",
					"provider": "hostdir",
					"state":    "running",
				},
			},
		},
	}
	f.views["endpoints"] = []map[string]any{}

	storedClaims := []map[string]any{
		{
			"current": map[string]any{
				"key":      "hostdir/fe-a/slot/host:fe-a:api#serves",
				"subject":  "hostdir/fe-a/slot/host:fe-a:api",
				"resource": "hostdir/fe-a",
				"type":     "serves",
				"owner":    "workstation",
				"object": map[string]any{
					"kind":  "value",
					"value": map[string]any{"state": "running", "port": 8080},
				},
			},
		},
		{
			"current": map[string]any{
				"key":      "boat/other/slot/host:other:worker#serves",
				"subject":  "boat/other/slot/host:other:worker",
				"resource": "boat/other",
				"type":     "serves",
				"owner":    "workstation",
				"object": map[string]any{
					"kind":  "value",
					"value": map[string]any{"state": "running", "port": 9090},
				},
			},
		},
	}

	// Exact claims View allowlist from already-deployed swd (186fae51 / 80e12674),
	// intentionally omitting "resource" to prove sw status stays backward-compatible.
	legacyClaimsAllowlist := map[string]bool{
		"_context": true, "active_only": true, "all_contexts": true, "bytes": true,
		"cached": true, "claim_type": true, "context": true, "cursor": true,
		"freshness": true, "id": true, "key": true, "max_age": true,
		"object": true, "offset": true, "predicate": true, "principal": true,
		"refresh": true, "rows": true, "state": true, "status": true,
		"subject": true, "type": true, "wait": true,
	}

	var sawResourceAttempt bool
	var sawTypeServesFallback bool
	omittedRows := 0
	f.viewPage = func(name string, r *http.Request) map[string]any {
		if name != "claims" {
			return nil
		}
		q := r.URL.Query()
		if q.Has("resource") {
			sawResourceAttempt = true
		}
		for k := range q {
			if !legacyClaimsAllowlist[k] {
				return map[string]any{
					"error": map[string]any{
						"code":    "failed",
						"reason":  "SW_REQUEST_QUERY",
						"message": "unknown query argument for the claims View: " + k,
					},
				}
			}
		}
		subj := q.Get("subject")
		typ := q.Get("type")
		if subj == "" && typ == "" {
			return map[string]any{
				"error": map[string]any{"code": "failed", "reason": "SW_VIEW_BAD_QUERY", "message": "unscoped claims query rejected"},
			}
		}
		if typ == "serves" {
			sawTypeServesFallback = true
		}
		var matched []map[string]any
		for _, row := range storedClaims {
			cur := row["current"].(map[string]any)
			if subj != "" && !strings.EqualFold(cur["subject"].(string), subj) {
				continue
			}
			if typ != "" && cur["type"].(string) != typ {
				continue
			}
			matched = append(matched, row)
		}
		return map[string]any{
			"contract_version": 8,
			"view":             "claims",
			"cursor":           f.authority + ":1:4",
			"coverage":         []any{},
			"rows":             matched,
			"omissions":        map[string]any{"rows": omittedRows, "bytes": 0},
		}
	}

	jsonOut, _, err := f.run(nil, "status", "-o", "json")
	if err != nil {
		t.Fatalf("sw status -o json failed: %v", err)
	}
	if !sawResourceAttempt {
		t.Fatal("expected sw status to attempt scoped resource=hostdir/fe-a&type=serves query first")
	}
	if !sawTypeServesFallback {
		t.Fatal("expected sw status to fall back to type=serves when legacy daemon rejects resource")
	}
	var report statusReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("invalid status JSON: %v\n%s", err, jsonOut)
	}
	for _, w := range report.Warnings {
		if strings.Contains(w, "claims") || strings.Contains(w, "SW_REQUEST_QUERY") {
			t.Fatalf("unexpected claims warning: %q (all warnings: %v)", w, report.Warnings)
		}
	}
	if len(report.Services) != 1 || report.Services[0].Machine != "fe-a" || report.Services[0].Service != "api" || report.Services[0].Provider != "hostdir" || report.Services[0].Port != 8080 {
		t.Fatalf("expected only scoped serves claim for hostdir/fe-a in sw status services, got: %+v", report.Services)
	}

	// Verify legacy fallback surfaces an explicit truncation warning when omissions.rows > 0.
	omittedRows = 12
	truncOut, _, err := f.run(nil, "status", "-o", "json")
	if err != nil {
		t.Fatalf("sw status -o json (truncated fallback) failed: %v", err)
	}
	var truncReport statusReport
	if err := json.Unmarshal([]byte(truncOut), &truncReport); err != nil {
		t.Fatalf("invalid truncated status JSON: %v\n%s", err, truncOut)
	}
	sawTruncWarning := false
	for _, w := range truncReport.Warnings {
		if strings.Contains(w, "truncated") && strings.Contains(w, "12 rows omitted") {
			sawTruncWarning = true
		}
	}
	if !sawTruncWarning {
		t.Fatalf("expected truncation warning when legacy fallback omits rows, got: %v", truncReport.Warnings)
	}
}

func TestStatusCommandIncludesObservedEndpointsInTableAndJSON(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	localName := localHostName(config.Config{})
	f.views["machines"] = []map[string]any{}
	f.views["endpoints"] = []map[string]any{
		{"current": map[string]any{
			"key":               localName + "/_observed/host-dev/web",
			"authority":         localName,
			"provider_instance": "_observed",
			"machine":           "host-dev",
			"service":           "web",
			"port":              5173,
			"protocol":          "http",
			"state":             "observed",
			"observed":          true,
			"incarnation":       "inc-9",
			"mux_port":          7481,
		}},
	}

	out, _, err := f.run(nil, "status")
	if err != nil {
		t.Fatalf("sw status failed: %v", err)
	}
	for _, want := range []string{"URL", "web", "host-dev", "observed", "http://web--host-dev.sw.localhost:7481/"} {
		if !strings.Contains(out, want) {
			t.Fatalf("sw status output missing %q:\n%s", want, out)
		}
	}

	jsonOut, _, err := f.run(nil, "status", "-o", "json")
	if err != nil {
		t.Fatalf("sw status -o json failed: %v", err)
	}
	var report statusReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("invalid status JSON: %v\n%s", err, jsonOut)
	}
	if len(report.Services) != 1 || !report.Services[0].Observed || report.Services[0].URL != "http://web--host-dev.sw.localhost:7481/" || report.Services[0].Incarnation != "inc-9" {
		t.Fatalf("unexpected status JSON services: %+v", report.Services)
	}
}
