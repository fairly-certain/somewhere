package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

type execFakeDaemon struct {
	t         *testing.T
	socket    string
	intents   string
	authority string
	schema    string
	document  map[string]any
	rows      []viewMachine

	mu                sync.Mutex
	sent              []contract.Intent
	termInputs        []contract.TerminalInput
	machinesViewCalls int
	spillWholeResult  bool
	evidence          map[string]map[string]any
	execHandler       func(args map[string]any) (status int, stdout, stderr string, failErr *contract.ErrorDetail)
	termFrames        func(opID string, inputs func() []contract.TerminalInput) []contract.TerminalFrame
	forwardOut        map[string]any
	startAddr         string
	deleteCalls       int
	deleteArgs        []map[string]any
	deleteErr         *contract.ErrorDetail
	machinesCoverage  []contract.CoverageEntry
	hostRows          map[string]dashboard.FleetHost
	readinessRows     []readinessRow
	readinessCov      []contract.CoverageEntry
	awsRows           []contract.AWSSession
	secretsStatus     *secretsStatus
	secretsCalls      []string
	claimCalls        []contract.Intent
	claimsRows        []map[string]any
	claimsErr         *contract.ErrorDetail
	summaryRows       []map[string]any
	resizeCalls       []map[string]any
	hostOps           []contract.Intent
	gatewayStatus     *gatewayStatus
	gatewayErr        *contract.ErrorDetail
	gatewayCalls      []string
	proxyCalls        []string
	proxyArgs         []map[string]any
	// workspaceFS answers POST /v1/workspace/{verb}; without it the route is unknown, as on
	// a daemon older than the workspace verbs.
	workspaceFS func(verb string, args map[string]any) (status int, body map[string]any)
	// workspacePatch settles a workspace.patch.v1 Intent; with it the registry lists the
	// capability.
	workspacePatch func(args map[string]any) (output map[string]any, failErr *contract.ErrorDetail)
	// execTruncated is what a settled machine.exec.v1 says of its output: cut or whole.
	execTruncated bool
}

func startExecFakeDaemon(t *testing.T) *execFakeDaemon {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "forge-exec-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	document := map[string]any{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"type":    "object",
		"properties": map[string]any{
			"machine":          map[string]any{"type": "string"},
			"argv":             map[string]any{"type": "array"},
			"dir":              map[string]any{"type": "string"},
			"stdin":            map[string]any{"type": "string"},
			"timeout_seconds":  map[string]any{"type": "integer"},
			"terminal":         map[string]any{"type": "object"},
			"stream":           map[string]any{"type": "boolean"},
			"instance":         map[string]any{"type": "string"},
			"guest_port":       map[string]any{"type": "integer"},
			"listen_host":      map[string]any{"type": "string"},
			"listen_port":      map[string]any{"type": "integer"},
			"duration_seconds": map[string]any{"type": "integer"},
			"force":            map[string]any{"type": "boolean"},
			"title":            map[string]any{"type": "string"},
			"memory_mib":       map[string]any{"type": "integer"},
		},
		"required": []any{"machine"},
	}
	digest, err := kernel.DigestOf(document)
	if err != nil {
		t.Fatal(err)
	}
	anyObjDoc := map[string]any{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"type":    "object",
		"properties": map[string]any{
			"remove":             map[string]any{"type": "boolean"},
			"address":            map[string]any{"type": "string"},
			"verify":             map[string]any{"type": "boolean"},
			"all_architectures":  map[string]any{"type": "boolean"},
			"parallel":           map[string]any{"type": "integer"},
			"mac_ssh_target":     map[string]any{"type": "string"},
			"bridge_address":     map[string]any{"type": "string"},
			"socks_port":         map[string]any{"type": "integer"},
			"database_host":      map[string]any{"type": "string"},
			"database_port":      map[string]any{"type": "integer"},
			"registry_probe_url": map[string]any{"type": "string"},
			"git_ssh_host":       map[string]any{"type": "string"},
			"git_ssh_port":       map[string]any{"type": "integer"},
			"backend":            map[string]any{"type": "string"},
			"check_remotes":      map[string]any{"type": "boolean"},
			"config_path":        map[string]any{"type": "string"},
			"generation_id":      map[string]any{"type": "string"},
			"step":               map[string]any{"type": "string"},
			"refresh_db":         map[string]any{"type": "boolean"},
			"options":            map[string]any{"type": "object"},
			"name":               map[string]any{"type": "string"},
			"target":             map[string]any{"type": "string"},
			"id":                 map[string]any{"type": "string"},
			"action":             map[string]any{"type": "string"},
			"bootstrap_iap":      map[string]any{"type": "boolean"},
			"record":             map[string]any{"type": "string"},
			"project":            map[string]any{"type": "string"},
			"native_settings":    map[string]any{"type": "string"},
			"structured":         map[string]any{"type": "boolean"},
			"profile_dir":        map[string]any{"type": "string"},
			"daemon_binary":      map[string]any{"type": "string"},
			"username":           map[string]any{"type": "string"},
			"routes":             map[string]any{"type": "array"},
			"dns_server":         map[string]any{"type": "string"},
			"dns_domains":        map[string]any{"type": "array"},
			"proxy_domains":      map[string]any{"type": "array"},
			"placement":          map[string]any{"type": "string"},
			"suffixes":           map[string]any{"type": "array"},
			"sandbox":            map[string]any{"type": "string"},
			"client_id":          map[string]any{"type": "string"},
			"dry_run":            map[string]any{"type": "boolean"},
			"reread":             map[string]any{"type": "boolean"},
			"subject":            map[string]any{"type": "string"},
			"type":               map[string]any{"type": "string"},
			"object":             map[string]any{"type": "object"},
			"note":               map[string]any{"type": "string"},
		},
	}
	anyObjDigest, err := kernel.DigestOf(anyObjDoc)
	if err != nil {
		t.Fatal(err)
	}
	emptyDoc := map[string]any{
		"$schema":    "https://json-schema.org/draft/2020-12/schema",
		"type":       "object",
		"properties": map[string]any{},
	}
	emptyDigest, err := kernel.DigestOf(emptyDoc)
	if err != nil {
		t.Fatal(err)
	}
	workspacePatchDoc := map[string]any{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"type":    "object",
		"properties": map[string]any{
			"machine":    map[string]any{"type": "string"},
			"repository": map[string]any{"type": "string"},
			"root":       map[string]any{"type": "string"},
			"edits":      map[string]any{"type": "array"},
		},
		"required": []any{"machine", "edits"},
	}
	workspacePatchDigest, err := kernel.DigestOf(workspacePatchDoc)
	if err != nil {
		t.Fatal(err)
	}

	var r viewMachine
	r.Host, r.Machine, r.ProviderInstance, r.Observed = "lab", "firecracker/int-9054", "local", "running"
	r.Resource.ID, r.Resource.Generation = "res_firecracker_int-9054", 1
	r.Platform = "linux-amd64"
	r.Address = "127.0.0.1"
	r.Fleet = dashboard.FleetMachine{Name: "int-9054", Provider: "firecracker", State: "running", Title: "INT-9054"}

	f := &execFakeDaemon{
		t:         t,
		socket:    filepath.Join(dir, "sw-api.sock"),
		intents:   filepath.Join(dir, "intents"),
		authority: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9",
		schema:    string(digest),
		document:  document,
		rows:      []viewMachine{r},
		evidence:  map[string]map[string]any{},
	}

	ops := map[string]*contract.Operation{}
	opEOF := map[string]chan struct{}{}
	opTermInputs := map[string][]contract.TerminalInput{}
	getOpEOF := func(id string) chan struct{} {
		f.mu.Lock()
		defer f.mu.Unlock()
		ch, ok := opEOF[id]
		if !ok {
			ch = make(chan struct{})
			opEOF[id] = ch
		}
		return ch
	}
	closeOpEOF := func(id string) {
		f.mu.Lock()
		defer f.mu.Unlock()
		ch, ok := opEOF[id]
		if !ok {
			ch = make(chan struct{})
			opEOF[id] = ch
		}
		select {
		case <-ch:
		default:
			close(ch)
		}
	}
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"view": "daemon", "cursor": f.authority + ":1:1",
			"arguments": map[string]string{"daemon": f.authority}, "rows": []any{},
		})
	})
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, _ *http.Request) {
		caps := []string{
			capability.MachineExecV1, capability.MachineForwardV1, capability.MachineStartV1, capability.MachineStopV1, capability.MachineDeleteV1,
			capability.MachineResizeV1, capability.MachineCheckpointV1,
			capability.ClaimsAssertV1, capability.ClaimsRetractV1,
			capability.SecretsCheckV1, capability.SecretsSyncV1,
			capability.MirrorServeV1, capability.ArtifactsStatusV1, capability.ArtifactsFetchV1, capability.ArtifactsServeV1,
			capability.GatewayStatusV1, capability.GatewayStartV1, capability.GatewayStopV1,
			capability.MachineProxyStatusV1, capability.MachineProxyInstallV1, capability.MachineProxyUninstallV1,
			capability.MachineBaseStatusV1, capability.MachineBaseHistoryV1, capability.MachineBaseSelectV1,
			capability.HostSetupCheckV1, capability.HostSetupApplyV1,
			capability.VpnWebPairV1, capability.VpnWebDevicesV1, capability.VpnWebRevokeV1, capability.VpnWebAlertsV1,
			capability.VpnControlStatusV1, capability.VpnDisconnectV1,
			capability.VpnGatewayUpV1, capability.VpnGatewayDownV1, capability.VpnGatewayStatusV1, capability.VpnGatewayCloseBootstrapV1,
			capability.VpnInstallV1, capability.GcloudLoginV1, capability.VpnUseV1, capability.VpnClientGuardV1,
			capability.VpnBoatEnrolV1, capability.VpnBoatKeyV1, capability.VpnBoatOauthV1, capability.VpnBoatPruneV1, capability.VpnBoatRemoveV1, capability.VpnBoatStatusV1,
			kernel.CapabilityCancel,
		}
		if f.workspacePatch != nil {
			caps = append(caps, capability.WorkspacePatchV1)
		}
		rows := make([]map[string]any, 0, len(caps))
		for _, c := range caps {
			s := f.schema
			switch c {
			case capability.SecretsCheckV1, capability.SecretsSyncV1,
				capability.MachineProxyInstallV1, capability.MachineProxyUninstallV1,
				capability.GcloudLoginV1, capability.VpnBoatKeyV1:
				s = string(emptyDigest)
			case capability.WorkspacePatchV1:
				s = string(workspacePatchDigest)
			case capability.MirrorServeV1, capability.ArtifactsStatusV1, capability.ArtifactsFetchV1, capability.ArtifactsServeV1,
				capability.MachineProxyStatusV1,
				capability.GatewayStatusV1, capability.GatewayStartV1, capability.GatewayStopV1,
				capability.MachineBaseStatusV1, capability.MachineBaseHistoryV1, capability.MachineBaseSelectV1,
				capability.HostSetupCheckV1, capability.HostSetupApplyV1,
				capability.VpnWebPairV1, capability.VpnWebDevicesV1, capability.VpnWebRevokeV1, capability.VpnWebAlertsV1,
				capability.VpnControlStatusV1, capability.VpnDisconnectV1,
				capability.VpnGatewayUpV1, capability.VpnGatewayDownV1, capability.VpnGatewayStatusV1, capability.VpnGatewayCloseBootstrapV1,
				capability.VpnInstallV1, capability.VpnUseV1, capability.VpnClientGuardV1,
				capability.VpnBoatEnrolV1, capability.VpnBoatOauthV1, capability.VpnBoatPruneV1, capability.VpnBoatRemoveV1, capability.VpnBoatStatusV1,
				capability.ClaimsAssertV1, capability.ClaimsRetractV1:
				s = string(anyObjDigest)
			}
			rows = append(rows, map[string]any{"capability": c, "schema_in": s, "schema_out": s})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8, "view": "registry", "cursor": f.authority + ":1:1",
			"coverage": []any{}, "rows": rows, "omissions": map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("GET /v1/schemas/{digest}", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("digest") {
		case string(emptyDigest):
			writeJSON(w, http.StatusOK, map[string]any{
				"contract_version": 8, "digest": string(emptyDigest),
				"dialect": "https://json-schema.org/draft/2020-12/schema", "schema": emptyDoc,
			})
			return
		case string(anyObjDigest):
			writeJSON(w, http.StatusOK, map[string]any{
				"contract_version": 8, "digest": string(anyObjDigest),
				"dialect": "https://json-schema.org/draft/2020-12/schema", "schema": anyObjDoc,
			})
			return
		case string(workspacePatchDigest):
			writeJSON(w, http.StatusOK, map[string]any{
				"contract_version": 8, "digest": string(workspacePatchDigest),
				"dialect": "https://json-schema.org/draft/2020-12/schema", "schema": workspacePatchDoc,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8, "digest": f.schema,
			"dialect": "https://json-schema.org/draft/2020-12/schema", "schema": f.document,
		})
	})
	mux.HandleFunc("GET /v1/views/machines", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		f.machinesViewCalls++
		f.mu.Unlock()
		var rows []map[string]any
		for _, row := range f.rows {
			rows = append(rows, map[string]any{"key": row.Resource.ID, "current": row, "freshness": "current", "source": row.ProviderInstance, "owner": f.authority})
		}
		cov := f.machinesCoverage
		if cov == nil {
			cov = []contract.CoverageEntry{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8, "view": "machines", "cursor": f.authority + ":1:1",
			"coverage": cov, "rows": rows, "omissions": map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("GET /v1/views/claims", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		cErr := f.claimsErr
		cRows := f.claimsRows
		f.mu.Unlock()
		if cErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": cErr})
			return
		}
		if cRows == nil {
			cRows = []map[string]any{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8, "view": "claims", "cursor": f.authority + ":1:1",
			"coverage": []any{}, "rows": cRows, "omissions": map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("GET /v1/views/evidence", func(w http.ResponseWriter, r *http.Request) {
		ref := r.URL.Query().Get("ref")
		selector := r.URL.Query().Get("selector")
		cursorIdx, _ := strconv.Atoi(r.URL.Query().Get("cursor"))
		f.mu.Lock()
		doc := f.evidence[ref]
		f.mu.Unlock()
		if doc == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "failed", "reason": "SW_EVIDENCE_UNKNOWN", "message": "unknown evidence " + ref}})
			return
		}
		var allRows []map[string]any
		if selector == "" || selector == "/" {
			keys := make([]string, 0, len(doc))
			for k := range doc {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				allRows = append(allRows, map[string]any{"selector": "/" + k, "value": doc[k]})
			}
		} else {
			key := strings.TrimPrefix(selector, "/")
			if s, ok := doc[key].(string); ok {
				const chunkSize = 64 << 10
				if len(s) > chunkSize {
					for off := 0; off < len(s); off += chunkSize {
						end := min(off+chunkSize, len(s))
						allRows = append(allRows, map[string]any{"selector": selector, "offset": off, "text": s[off:end]})
					}
				} else {
					allRows = append(allRows, map[string]any{"selector": selector, "value": s})
				}
			} else if v, exists := doc[key]; exists {
				allRows = append(allRows, map[string]any{"selector": selector, "value": v})
			}
		}
		const pageSize = 4
		start := min(cursorIdx, len(allRows))
		end := min(start+pageSize, len(allRows))
		omissions := map[string]any{"rows": len(allRows) - end}
		if end < len(allRows) {
			omissions["continuation"] = strconv.Itoa(end)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8, "view": "evidence", "cursor": f.authority + ":1:1",
			"coverage": []any{}, "rows": allRows[start:end], "omissions": omissions,
		})
	})
	mux.HandleFunc("GET /v1/views/hosts", func(w http.ResponseWriter, _ *http.Request) {
		var rows []map[string]any
		for src, h := range f.hostRows {
			rows = append(rows, map[string]any{
				"source":  src,
				"current": map[string]any{"instance": src, "host": h},
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8, "view": "hosts", "cursor": f.authority + ":1:1",
			"coverage": []any{}, "rows": rows, "omissions": map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("GET /v1/views/readiness", func(w http.ResponseWriter, _ *http.Request) {
		cov := f.readinessCov
		if cov == nil {
			cov = []contract.CoverageEntry{}
		}
		rows := f.readinessRows
		if rows == nil {
			rows = []readinessRow{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8, "view": "readiness", "cursor": f.authority + ":1:1",
			"coverage": cov, "rows": rows, "omissions": map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("GET /v1/views/aws", func(w http.ResponseWriter, _ *http.Request) {
		var rows []map[string]any
		for _, s := range f.awsRows {
			rows = append(rows, map[string]any{"key": s.Profile, "current": s, "freshness": "current"})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8, "view": "aws", "cursor": f.authority + ":1:1",
			"coverage": []any{}, "rows": rows, "omissions": map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("GET /v1/views/ownership", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8, "view": "ownership", "cursor": f.authority + ":1:1",
			"coverage": []any{}, "rows": []any{}, "omissions": map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("GET /v1/views/machine-summary", func(w http.ResponseWriter, r *http.Request) {
		root := cmpOr(r.URL.Query().Get("subject"), r.URL.Query().Get("root"))
		rows := []map[string]any{}
		for _, row := range f.summaryRows {
			if root != "" {
				if rootNode, ok := row["root"].(map[string]any); ok {
					if sub, _ := rootNode["subject"].(string); sub != root {
						continue
					}
				}
			}
			rows = append(rows, row)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8, "view": "machine-summary", "cursor": f.authority + ":1:1",
			"coverage": []any{}, "rows": rows, "omissions": map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("POST /v1/workspace/{verb}", func(w http.ResponseWriter, r *http.Request) {
		if f.workspaceFS == nil {
			http.NotFound(w, r)
			return
		}
		var args map[string]any
		if err := json.NewDecoder(r.Body).Decode(&args); err != nil {
			t.Errorf("decode workspace arguments: %v", err)
			return
		}
		status, body := f.workspaceFS(r.PathValue("verb"), args)
		writeJSON(w, status, body)
	})
	mux.HandleFunc("POST /v1/intents", func(w http.ResponseWriter, r *http.Request) {
		var in contract.Intent
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Errorf("decode intent: %v", err)
			return
		}
		f.mu.Lock()
		f.sent = append(f.sent, in)
		id := "op_01JBQB3C4D5E6F7G8H9J0K1M" + string(rune('A'+len(f.sent)))
		args := in.Arguments
		op := &contract.Operation{
			ID: id, Capability: in.Capability, Authority: contract.Authority{Daemon: f.authority},
			State: contract.OperationStateRunning, Arguments: &args,
		}
		switch in.Capability {
		case capability.MachineExecV1:
			_, interactive := args["terminal"]
			stream, _ := args["stream"].(bool)
			if !interactive && !stream {
				status, stdout, stderr := 0, "", ""
				var failErr *contract.ErrorDetail
				if f.execHandler != nil {
					status, stdout, stderr, failErr = f.execHandler(args)
				}
				if failErr != nil {
					op.State = contract.OperationStateFailed
					res := map[string]any{"error": failErr}
					op.Result = &res
				} else {
					op.State = contract.OperationStateSucceeded
					m, _ := args["machine"].(string)
					if f.spillWholeResult && len(stdout)+len(stderr) > 2048 {
						evRef := "ev_whole_" + id
						f.evidence[evRef] = map[string]any{
							"machine": m, "status": status, "stdout": stdout, "stderr": stderr, "truncated": false, "interactive": false,
						}
						res := map[string]any{
							"summary":   m + " exited",
							"artifacts": []any{map[string]any{"reference": evRef, "bytes": len(stdout) + len(stderr)}},
						}
						op.Result = &res
					} else {
						var outField any = stdout
						var errField any = stderr
						var artifacts []any
						if len(stdout) > 2048 {
							evRef := "ev_stdout_" + id
							f.evidence[evRef] = map[string]any{"stdout": stdout}
							outField = map[string]any{"artifact": evRef, "selector": "/stdout", "bytes": len(stdout), "head": stdout[:64], "tail": stdout[len(stdout)-64:], "omitted_bytes": len(stdout) - 128}
							artifacts = append(artifacts, map[string]any{"reference": evRef, "bytes": len(stdout)})
						}
						if len(stderr) > 2048 {
							evRef := "ev_stderr_" + id
							f.evidence[evRef] = map[string]any{"stderr": stderr}
							errField = map[string]any{"artifact": evRef, "selector": "/stderr", "bytes": len(stderr), "head": stderr[:64], "tail": stderr[len(stderr)-64:], "omitted_bytes": len(stderr) - 128}
							artifacts = append(artifacts, map[string]any{"reference": evRef, "bytes": len(stderr)})
						}
						res := map[string]any{"machine": m, "status": status, "stdout": outField, "stderr": errField, "truncated": f.execTruncated, "interactive": false}
						if len(artifacts) > 0 {
							res["artifacts"] = artifacts
						}
						op.Result = &res
					}
				}
			}
		case capability.MachineForwardV1:
			op.State = contract.OperationStateSucceeded
			res := f.forwardOut
			if res == nil {
				res = map[string]any{"machine": args["machine"], "listen_host": "127.0.0.1", "listen_port": args["guest_port"], "target_host": "127.0.0.1", "guest_port": args["guest_port"], "connections": 0}
			}
			op.Result = &res
		case capability.MachineCheckpointV1:
			op.State = contract.OperationStateSucceeded
			res := map[string]any{
				"machine": map[string]any{
					"machine":  args["machine"],
					"observed": "stopped",
				},
			}
			op.Result = &res
		case capability.MachineStartV1:
			op.State = contract.OperationStateSucceeded
			addr := f.startAddr
			res := map[string]any{"machine": map[string]any{"name": args["machine"], "state": "running", "row": map[string]any{"address": addr}}}
			op.Result = &res
		case capability.MachineStopV1:
			op.State = contract.OperationStateSucceeded
			if f.deleteErr != nil {
				f.deleteErr = nil
			}
			res := map[string]any{"machine": map[string]any{"name": args["machine"], "state": "stopped", "changed": true}}
			op.Result = &res
		case capability.MachineDeleteV1:
			f.deleteCalls++
			f.deleteArgs = append(f.deleteArgs, args)
			if f.deleteErr != nil {
				op.State = contract.OperationStateFailed
				res := map[string]any{"error": f.deleteErr}
				op.Result = &res
			} else {
				op.State = contract.OperationStateSucceeded
				res := map[string]any{"machine": map[string]any{"machine": args["machine"], "deleted": true, "credentials_removed": false, "observed": false}}
				op.Result = &res
			}
		case capability.SecretsCheckV1, capability.SecretsSyncV1:
			if in.Capability == capability.SecretsCheckV1 {
				f.secretsCalls = append(f.secretsCalls, "check")
			} else {
				f.secretsCalls = append(f.secretsCalls, "sync")
			}
			op.State = contract.OperationStateSucceeded
			res := map[string]any{}
			if f.secretsStatus != nil {
				raw, _ := json.Marshal(f.secretsStatus)
				_ = json.Unmarshal(raw, &res)
			}
			op.Result = &res
		case capability.WorkspacePatchV1:
			out, failErr := f.workspacePatch(args)
			if failErr != nil {
				op.State = contract.OperationStateFailed
				res := map[string]any{"error": failErr}
				op.Result = &res
			} else {
				op.State = contract.OperationStateSucceeded
				res := map[string]any{"machine": out, "summary": "Patched."}
				op.Result = &res
			}
		case capability.ClaimsAssertV1, capability.ClaimsRetractV1:
			f.claimCalls = append(f.claimCalls, in)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"subject": args["subject"], "type": args["type"], "claims": []any{}}
			op.Result = &res
		case capability.MachineResizeV1:
			f.resizeCalls = append(f.resizeCalls, args)
			op.State = contract.OperationStateSucceeded
			m, _ := args["machine"].(string)
			_, name, found := strings.Cut(m, "/")
			if !found {
				name = m
			}
			res := map[string]any{"machine": name, "qualified": m, "memory_mib": args["memory_mib"], "restarted": true}
			op.Result = &res
		case capability.MirrorServeV1, capability.ArtifactsServeV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			removed, _ := args["remove"].(bool)
			addr, _ := args["address"].(string)
			unit := "sw-artifact-cache.service"
			port := ":9419"
			if in.Capability == capability.MirrorServeV1 {
				unit = "sw-git-mirror.service"
				port = ":9418"
			}
			res := map[string]any{"unit": unit, "path": "/tmp/" + unit, "active": "active", "removed": removed}
			if !removed && addr != "" {
				res["listen"] = addr + port
				res["network"] = "172.31.240.0/24"
			}
			op.Result = &res
		case capability.ArtifactsStatusV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"root": "/tmp/artifacts", "bytes": 0, "artifacts": []any{}, "unpinned": []any{}}
			op.Result = &res
		case capability.ArtifactsFetchV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"root": "/tmp/artifacts", "seconds": 1.0, "downloaded_bytes": 0, "stored_bytes": 0, "artifacts": []any{}, "refused": []any{}, "failed": []any{}}
			op.Result = &res
		case capability.GatewayStatusV1, capability.GatewayStartV1, capability.GatewayStopV1:
			switch in.Capability {
			case capability.GatewayStatusV1:
				f.gatewayCalls = append(f.gatewayCalls, "status")
			case capability.GatewayStartV1:
				f.gatewayCalls = append(f.gatewayCalls, "start")
			default:
				f.gatewayCalls = append(f.gatewayCalls, "stop")
			}
			if f.gatewayErr != nil {
				op.State = contract.OperationStateFailed
				res := map[string]any{"error": f.gatewayErr}
				op.Result = &res
			} else {
				op.State = contract.OperationStateSucceeded
				res := map[string]any{}
				if f.gatewayStatus != nil {
					raw, _ := json.Marshal(f.gatewayStatus)
					_ = json.Unmarshal(raw, &res)
				}
				op.Result = &res
			}
		case capability.MachineProxyStatusV1, capability.MachineProxyInstallV1, capability.MachineProxyUninstallV1:
			f.proxyCalls = append(f.proxyCalls, in.Capability)
			f.proxyArgs = append(f.proxyArgs, args)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"installed": true, "running": true, "removed": false, "message": "serving <machine>.localhost on 127.0.0.1 ports 8080, 30000; cannot bind 9999 (in use by another process)",
				"serving": true, "ports": []any{8080, 30000}, "conflicts": []any{map[string]any{"port": 9999, "error": "Address already in use"}},
				"machines": []any{map[string]any{"name": "int-9327", "state": "running", "read": true, "routes": []any{map[string]any{"name": "frontend", "port": 30000}, map[string]any{"name": "mis", "port": 8080}}, "problems": []any{"line 4: port \"80\" must be 1024-65535"}}}}
			if in.Capability == capability.MachineProxyUninstallV1 {
				res = map[string]any{"installed": false, "running": false, "removed": true, "message": "Apple web proxy removed"}
			}
			op.Result = &res
		case capability.MachineBaseStatusV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"source_kind": "imported", "generation_id": "gen-1", "state": "current"}
			op.Result = &res
		case capability.MachineBaseHistoryV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"history": []any{map[string]any{"source_kind": "imported", "generation_id": "gen-1", "state": "current"}}}
			op.Result = &res
		case capability.MachineBaseSelectV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			gen, _ := args["generation_id"].(string)
			res := map[string]any{"source_kind": "imported", "generation_id": gen, "state": "selected"}
			op.Result = &res
		case capability.HostSetupCheckV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			be, _ := args["backend"].(string)
			res := map[string]any{"backend": be, "steps": []any{map[string]any{"id": "credentials", "title": "Credentials", "ready": true}}}
			op.Result = &res
		case capability.HostSetupApplyV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			step, _ := args["step"].(string)
			res := map[string]any{"step": step, "output": "Completed " + step + ". Rerun forge host setup to check effective readiness."}
			op.Result = &res
		case capability.VpnWebPairV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"code": "PAIR-1234", "expires_in": "10m", "target": defaultGatewayTarget}
			op.Result = &res
		case capability.VpnWebDevicesV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"devices": []any{map[string]any{"id": "dev-1", "name": "oneplus", "login": "dev@example.com", "last_seen": "2026-11-21T00:00:00Z"}}, "target": defaultGatewayTarget}
			op.Result = &res
		case capability.VpnWebRevokeV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"revoked": args["id"], "target": defaultGatewayTarget}
			op.Result = &res
		case capability.VpnWebAlertsV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"action": args["action"], "ntfy_topic": "ntfy-topic-1", "target": defaultGatewayTarget}
			op.Result = &res
		case capability.VpnControlStatusV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"contract_version": 8, "state": "connected", "desired_connected": true, "work_access": "verified"}
			op.Result = &res
		case capability.VpnDisconnectV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"contract_version": 8, "state": "disconnected", "desired_connected": false, "work_access": "not-verified"}
			op.Result = &res
		case capability.VpnGatewayUpV1, capability.VpnGatewayDownV1, capability.VpnGatewayStatusV1, capability.VpnGatewayCloseBootstrapV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			label := strings.TrimSuffix(strings.TrimPrefix(in.Capability, "vpn.gateway."), ".v1")
			res := map[string]any{"output": label + " ok"}
			op.Result = &res
		case capability.VpnInstallV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"output": "Gateway installed. Tailscale state: Running"}
			op.Result = &res
		case capability.GcloudLoginV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"machine": map[string]any{"id": "gcloud", "state": "present"}}
			op.Result = &res
		case capability.VpnUseV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			p, _ := args["placement"].(string)
			res := map[string]any{"output": "Now using the " + p + " gateway."}
			op.Result = &res
		case capability.VpnClientGuardV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			msg := "Installed resolver guards"
			if rm, _ := args["remove"].(bool); rm {
				msg = "Removed resolver guards"
			}
			res := map[string]any{"output": msg}
			op.Result = &res
		case capability.VpnBoatEnrolV1, capability.VpnBoatStatusV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			sb, _ := args["sandbox"].(string)
			res := map[string]any{"output": "enrolled_for=" + sb + "\ntailscale=Running"}
			op.Result = &res
		case capability.VpnBoatRemoveV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			sb, _ := args["sandbox"].(string)
			res := map[string]any{"output": "Deleted from the tailnet: boat-" + sb}
			op.Result = &res
		case capability.VpnBoatPruneV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"output": "No stale Boat devices."}
			op.Result = &res
		case capability.VpnBoatKeyV1, capability.VpnBoatOauthV1:
			f.hostOps = append(f.hostOps, in)
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"output": "Stored in the login Keychain."}
			op.Result = &res
		}
		ops[id] = op
		f.mu.Unlock()
		writeJSON(w, http.StatusAccepted, op)
	})
	mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		op := ops[r.PathValue("id")]
		f.mu.Unlock()
		if op == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "failed", "reason": "SW_OPERATION_UNKNOWN", "message": "unknown"}})
			return
		}
		writeJSON(w, http.StatusOK, op)
	})
	mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("id: " + f.authority + ":1:2\nevent: settled\ndata: {}\n\n"))
	})
	mux.HandleFunc("POST /v1/terminal/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var input contract.TerminalInput
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Errorf("decode terminal input: %v", err)
			return
		}
		f.mu.Lock()
		f.termInputs = append(f.termInputs, input)
		opTermInputs[id] = append(opTermInputs[id], input)
		f.mu.Unlock()
		if input.Kind == contract.TerminalInputKindEOF {
			closeOpEOF(id)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/terminal/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		ch := getOpEOF(id)
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		select {
		case <-ch:
		case <-r.Context().Done():
		}
		var frames []contract.TerminalFrame
		if f.termFrames != nil {
			frames = f.termFrames(id, func() []contract.TerminalInput {
				f.mu.Lock()
				defer f.mu.Unlock()
				if perOp := opTermInputs[id]; len(perOp) > 0 {
					return append([]contract.TerminalInput(nil), perOp...)
				}
				return append([]contract.TerminalInput(nil), f.termInputs...)
			})
		}
		enc := json.NewEncoder(w)
		exitStatus := 0
		for _, frame := range frames {
			if frame.Kind == contract.TerminalFrameKindExit && frame.Status != nil {
				exitStatus = *frame.Status
			}
			_ = enc.Encode(frame)
		}
		f.mu.Lock()
		if op := ops[id]; op != nil {
			op.State = contract.OperationStateSucceeded
			res := map[string]any{"machine": (*op.Arguments)["machine"], "status": exitStatus, "interactive": true, "truncated": false}
			op.Result = &res
		}
		f.mu.Unlock()
	})

	server := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	listener, err := net.Listen("unix", f.socket)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return f
}

func (f *execFakeDaemon) run(input string, args ...string) (string, string, error) {
	var stdout, stderr bytes.Buffer
	root := NewRootCommand(Dependencies{
		In:           strings.NewReader(input),
		Out:          &stdout,
		ErrOut:       &stderr,
		DaemonSocket: f.socket,
		IntentDir:    f.intents,
		ResolveConfig: func(config.Options) (config.Resolved, error) {
			return config.Resolved{Config: config.Config{}}, nil
		},
	})
	root.SetArgs(args)
	err := root.Execute()
	return stdout.String(), stderr.String(), err
}

const testRepoManifest = "backends/api acme/api api\nfrontends/frontend acme/frontend fe\n"

func stubRepoManifest(t *testing.T, raw string) {
	t.Helper()
	prev := embeddedRepoManifest
	embeddedRepoManifest = func() []byte { return []byte(raw) }
	t.Cleanup(func() { embeddedRepoManifest = prev })
}

func TestExecPassesArgumentsAndStreamsWithoutShell(t *testing.T) {
	stubRepoManifest(t, testRepoManifest)
	f := startExecFakeDaemon(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, "hello out\n", "hello err\n", nil
	}
	stdout, stderr, err := f.run("input-bytes", "exec", "9054", "--repo", "frontend", "--", "pnpm", "test", "--watch=false")
	if err != nil {
		t.Fatal(err)
	}
	if len(f.sent) != 1 || f.sent[0].Capability != capability.MachineExecV1 {
		t.Fatalf("sent=%+v", f.sent)
	}
	args := f.sent[0].Arguments
	if args["machine"] != "firecracker/int-9054" || args["dir"] != "stack/frontends/frontend" || args["stdin"] != "input-bytes" {
		t.Fatalf("args=%+v", args)
	}
	argv, _ := args["argv"].([]any)
	if len(argv) != 3 || argv[0] != "pnpm" || argv[1] != "test" || argv[2] != "--watch=false" {
		t.Fatalf("argv=%+v", argv)
	}
	if stdout != "hello out\n" || strings.Contains(stderr, "sw: exec pnpm") || !strings.Contains(stderr, "hello err\n") {
		t.Fatalf("pipe-clean stdout/stderr expected; stdout=%q stderr=%q", stdout, stderr)
	}
	// With --verbose, the diagnostic banner appears on stderr while stdout stays clean.
	stdoutV, stderrV, err := f.run("input-bytes", "--verbose", "exec", "9054", "--repo", "frontend", "--", "pnpm", "test", "--watch=false")
	if err != nil {
		t.Fatal(err)
	}
	if stdoutV != "hello out\n" || !strings.Contains(stderrV, "sw: exec pnpm") || !strings.Contains(stderrV, "hello err\n") {
		t.Fatalf("verbose stdout=%q stderr=%q", stdoutV, stderrV)
	}
}

func TestExecQuietSuppressesDiagnosticAndStructuredJSONOutputWorks(t *testing.T) {
	stubRepoManifest(t, testRepoManifest)
	f := startExecFakeDaemon(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, "json-out\n", "json-err\n", nil
	}
	_, stderr, err := f.run("", "exec", "9054", "-q", "--", "true")
	if err != nil || stderr != "json-err\n" {
		t.Fatalf("err=%v stderr=%q", err, stderr)
	}
	stdout, stderr, err := f.run("", "exec", "9054", "--repo", "frontend", "--output", "json", "--", "echo", "hi")
	if err != nil {
		t.Fatalf("json exec failed: %v stderr=%q", err, stderr)
	}
	var rec execJSONRecord
	if decErr := json.Unmarshal([]byte(stdout), &rec); decErr != nil {
		t.Fatalf("invalid json %q: %v", stdout, decErr)
	}
	if rec.ExitCode != 0 || rec.Stdout != "json-out\n" || rec.Stderr != "json-err\n" || rec.Machine != "firecracker/int-9054" || rec.Cwd != "stack/frontends/frontend" {
		t.Fatalf("unexpected json record: %+v", rec)
	}

	// Non-zero exit still emits structured JSON before returning the exit code.
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 7, "partial\n", "failed\n", nil
	}
	stdout, _, err = f.run("", "exec", "9054", "-o", "json", "--", "false")
	if clierror.ExitCode(err) != 7 {
		t.Fatalf("expected exit 7, got %v", err)
	}
	if decErr := json.Unmarshal([]byte(stdout), &rec); decErr != nil || rec.ExitCode != 7 || rec.Stderr != "failed\n" {
		t.Fatalf("non-zero json stdout=%q rec=%+v err=%v", stdout, rec, decErr)
	}
}

func TestExecLargePayloadsHydrateCompletely(t *testing.T) {
	for _, size := range []int{10 << 10, 100 << 10, 1 << 20} {
		for _, wholeSpill := range []bool{false, true} {
			f := startExecFakeDaemon(t)
			f.spillWholeResult = wholeSpill
			wantOut := strings.Repeat("O123456789abcdef", size/16)
			wantErr := strings.Repeat("E123456789abcdef", min(size, 64<<10)/16)
			f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
				return 0, wantOut, wantErr, nil
			}
			stdout, stderr, err := f.run("", "exec", "9054", "--", "cat", "big.txt")
			if err != nil {
				t.Fatalf("size=%d whole=%v err=%v", size, wholeSpill, err)
			}
			if stdout != wantOut {
				t.Fatalf("size=%d whole=%v stdout len=%d want=%d", size, wholeSpill, len(stdout), len(wantOut))
			}
			if stderr != wantErr {
				t.Fatalf("size=%d whole=%v stderr len=%d want=%d", size, wholeSpill, len(stderr), len(wantErr))
			}
		}
	}
}

func TestExecOversizedInlineCommandAndScriptStreamWithoutPayloadCap(t *testing.T) {
	// 1. 7 KiB inline python3 -c command rewrites transparently to streamed `python3 -`.
	f := startExecFakeDaemon(t)
	bigPy := "print('" + strings.Repeat("A", 7000) + "')\n"
	var streamedStdin []byte
	f.termFrames = func(_ string, inputs func() []contract.TerminalInput) []contract.TerminalFrame {
		for _, in := range inputs() {
			if in.Kind == contract.TerminalInputKindStdin && in.DataBase64 != nil {
				raw, _ := base64.StdEncoding.DecodeString(*in.DataBase64)
				streamedStdin = append(streamedStdin, raw...)
			}
		}
		outB64 := base64.StdEncoding.EncodeToString([]byte("py-ok\n"))
		code := 0
		return []contract.TerminalFrame{
			{Kind: contract.TerminalFrameKindStdout, DataBase64: &outB64},
			{Kind: contract.TerminalFrameKindExit, Status: &code},
		}
	}
	stdout, _, err := f.run("", "exec", "9054", "--", "python3", "-c", bigPy)
	if err != nil {
		t.Fatalf("oversized python3 -c failed: %v", err)
	}
	if stdout != "py-ok\n" || string(streamedStdin) != bigPy {
		t.Fatalf("stdout=%q streamedLen=%d wantLen=%d", stdout, len(streamedStdin), len(bigPy))
	}
	rawIntent, _ := json.Marshal(f.sent[0])
	if len(rawIntent) > 1024 {
		t.Fatalf("intent payload should stay small when streamed, got %d bytes", len(rawIntent))
	}
	if f.sent[0].Arguments["stream"] != true {
		t.Fatalf("expected stream=true, got %+v", f.sent[0].Arguments)
	}

	// 2. --script streams a 20 KiB local file with auto-detected interpreter.
	f2 := startExecFakeDaemon(t)
	scriptBody := "#!/usr/bin/env python3\n" + strings.Repeat("# comment\n", 2000)
	scriptPath := filepath.Join(t.TempDir(), "check.py")
	if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o600); err != nil {
		t.Fatal(err)
	}
	var gotScript []byte
	f2.termFrames = func(_ string, inputs func() []contract.TerminalInput) []contract.TerminalFrame {
		for _, in := range inputs() {
			if in.Kind == contract.TerminalInputKindStdin && in.DataBase64 != nil {
				raw, _ := base64.StdEncoding.DecodeString(*in.DataBase64)
				gotScript = append(gotScript, raw...)
			}
		}
		outB64 := base64.StdEncoding.EncodeToString([]byte("script-ok\n"))
		code := 0
		return []contract.TerminalFrame{
			{Kind: contract.TerminalFrameKindStdout, DataBase64: &outB64},
			{Kind: contract.TerminalFrameKindExit, Status: &code},
		}
	}
	stdout, _, err = f2.run("", "exec", "9054", "--script", scriptPath)
	if err != nil {
		t.Fatalf("--script failed: %v", err)
	}
	if stdout != "script-ok\n" || string(gotScript) != scriptBody {
		t.Fatalf("stdout=%q gotLen=%d wantLen=%d", stdout, len(gotScript), len(scriptBody))
	}
	argv, _ := f2.sent[0].Arguments["argv"].([]any)
	if len(argv) != 2 || argv[0] != "python3" || argv[1] != "-" {
		t.Fatalf("expected python3 - argv, got %+v", argv)
	}
}

func TestExecCleanEnvAndOutputBudgetAndQualifiedFastPath(t *testing.T) {
	f := startExecFakeDaemon(t)
	lines := make([]string, 50)
	for i := range lines {
		lines[i] = "line-" + strconv.Itoa(i+1)
	}
	fullOut := strings.Join(lines, "\n") + "\n"
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, fullOut, "", nil
	}
	logFile := filepath.Join(t.TempDir(), "exec.log")
	stdout, stderr, err := f.run("", "exec", "firecracker/int-9054", "--clean-env", "--tail", "3", "--log-file", logFile, "--", "node", "-v")
	if err != nil {
		t.Fatalf("exec failed: %v", err)
	}
	if f.machinesViewCalls != 0 {
		t.Fatalf("qualified machine should skip machines View sweep, got %d calls", f.machinesViewCalls)
	}
	argv, _ := f.sent[0].Arguments["argv"].([]any)
	if len(argv) < 4 || argv[0] != "env" || argv[1] != "SOMEWHERE_CLEAN_ENV=1" {
		t.Fatalf("expected --clean-env wrapper, got %+v", argv)
	}
	if stdout != "line-48\nline-49\nline-50\n" {
		t.Fatalf("tail stdout=%q", stdout)
	}
	if !strings.Contains(stderr, "47 lines omitted") || !strings.Contains(stderr, logFile) {
		t.Fatalf("expected trim summary on stderr, got %q", stderr)
	}
	saved, err := os.ReadFile(logFile)
	if err != nil || string(saved) != fullOut {
		t.Fatalf("logFile len=%d want=%d err=%v", len(saved), len(fullOut), err)
	}
}

func TestExecRequiresMachineAndCommand(t *testing.T) {
	f := startExecFakeDaemon(t)
	_, _, err := f.run("", "exec", "9054")
	if err == nil {
		t.Fatal("expected missing command to fail")
	}
}

// TestExecWritesAResultRecordWithoutArgumentsOrChangingTheExit pins the
// forge.exec-result/1 sidecar: one record per call, exit code and phases
// included, arguments left out, and the command's own exit status unchanged.
func TestExecWritesAResultRecordWithoutArgumentsOrChangingTheExit(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 3, "", "boom\n", nil
	}
	directory := t.TempDir()
	t.Setenv(execResultsEnv, filepath.Join(directory, "collected"))
	file := filepath.Join(directory, "result.json")
	_, _, err := f.run("", "exec", "9054", "--output", "quiet", "--result-file", file, "--", "psql", "--password=SECRET_SENTINEL")
	if clierror.ExitCode(err) != 3 {
		t.Fatalf("the command's exit status must pass through: %v", err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "SECRET_SENTINEL") {
		t.Fatalf("arguments must not be recorded: %s", data)
	}
	var record execResultRecord
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	if record.Schema != ExecResultSchema || record.Status != "failed" || record.ExitCode == nil || *record.ExitCode != 3 || record.Command != "psql" ||
		record.ArgumentCount != 1 || record.Provider != "firecracker" || record.ErrorCode != "SW_EXEC_FAILED" || record.EventID == "" {
		t.Fatalf("record=%+v", record)
	}
	collected, err := os.ReadFile(filepath.Join(directory, "collected", "exec-results.jsonl"))
	if err != nil || strings.Count(string(collected), "\n") != 1 {
		t.Fatalf("collected=%q err=%v", collected, err)
	}

	reason := "SW_MACHINE_NOT_RUNNING"
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, "", "", &contract.ErrorDetail{Code: contract.ErrorCodeFailed, Reason: &reason, Message: "machine is stopped"}
	}
	_, _, _ = f.run("", "exec", "9054", "--output", "quiet", "--result-file", file, "--", "true")
	data, _ = os.ReadFile(file)
	if err := json.Unmarshal(data, &record); err != nil || record.Status != "error" || record.ExitCode != nil {
		t.Fatalf("a command Forge never ran has no exit code: %+v err=%v", record, err)
	}
}

func TestExecInteractiveTerminalStreamsAndForwardsInput(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.termFrames = func(_ string, inputs func() []contract.TerminalInput) []contract.TerminalFrame {
		var echoed []byte
		for _, in := range inputs() {
			if in.Kind == contract.TerminalInputKindStdin && in.DataBase64 != nil {
				raw, _ := base64.StdEncoding.DecodeString(*in.DataBase64)
				echoed = append(echoed, raw...)
			}
		}
		outB64 := base64.StdEncoding.EncodeToString(append([]byte("echo:"), echoed...))
		errB64 := base64.StdEncoding.EncodeToString([]byte("warn\n"))
		exitCode := 0
		return []contract.TerminalFrame{
			{Kind: contract.TerminalFrameKindStdout, DataBase64: &outB64},
			{Kind: contract.TerminalFrameKindStderr, DataBase64: &errB64},
			{Kind: contract.TerminalFrameKindExit, Status: &exitCode},
		}
	}
	stdout, stderr, err := f.run("hello tty\n", "exec", "9054", "-t", "--output", "quiet", "--", "cat")
	if err != nil {
		t.Fatalf("interactive exec failed: %v", err)
	}
	if stdout != "echo:hello tty\n" || stderr != "warn\n" {
		t.Fatalf("stdout=%q stderr=%q", stdout, stderr)
	}
	if _, hasTerm := f.sent[0].Arguments["terminal"]; !hasTerm {
		t.Fatalf("expected terminal in machine.exec.v1 args: %+v", f.sent[0].Arguments)
	}
}

func TestPushFileViaDaemonExecStreamsLargeFilesWithoutPTY(t *testing.T) {
	f := startExecFakeDaemon(t)
	var received []byte
	sawEOF := false
	f.termFrames = func(_ string, inputs func() []contract.TerminalInput) []contract.TerminalFrame {
		for _, in := range inputs() {
			if in.Kind == contract.TerminalInputKindStdin && in.DataBase64 != nil {
				raw, err := base64.StdEncoding.DecodeString(*in.DataBase64)
				if err != nil {
					t.Errorf("decode stdin: %v", err)
				}
				received = append(received, raw...)
			}
			if in.Kind == contract.TerminalInputKindEOF {
				sawEOF = true
			}
		}
		exitCode := 0
		return []contract.TerminalFrame{
			{Kind: contract.TerminalFrameKindExit, Status: &exitCode},
		}
	}

	payload := bytes.Repeat([]byte{0x00, 0x01, 0x7f, 0xff, 'A', '\n'}, 6000) // 36 KiB > 24 KiB threshold
	local := filepath.Join(t.TempDir(), "forge-bin")
	if err := os.WriteFile(local, payload, 0o755); err != nil {
		t.Fatal(err)
	}
	access := newDaemonAccess(f.socket, f.intents, io.Discard)
	if err := pushFileViaDaemonExec(context.Background(), access, "maybe", "firecracker/int-9054", local, "/home/dev/.local/bin/forge", 0o755); err != nil {
		t.Fatalf("pushFileViaDaemonExec failed: %v", err)
	}
	if len(f.sent) != 1 {
		t.Fatalf("expected 1 exec call, got %d", len(f.sent))
	}
	args := f.sent[0].Arguments
	if _, hasTerm := args["terminal"]; hasTerm {
		t.Fatalf("large file push must not allocate a PTY: %+v", args)
	}
	if stream, _ := args["stream"].(bool); !stream {
		t.Fatalf("expected stream=true for large file push: %+v", args)
	}
	if !sawEOF {
		t.Fatalf("expected EOF frame after streaming payload")
	}
	if !bytes.Equal(received, payload) {
		t.Fatalf("streamed payload mismatch: got %d bytes, want %d", len(received), len(payload))
	}
}
