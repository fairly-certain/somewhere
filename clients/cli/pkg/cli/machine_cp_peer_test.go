package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// TestMachineCPPeerDaemonRouteSelectionResumeAndModePreservation covers Astra Phase 5 review
// findings #2 (production daemon route selection), #9 (--resume survival across interruption),
// and #10 (executable permission preservation with and without --mode override).
func TestMachineCPPeerDaemonRouteSelectionResumeAndModePreservation(t *testing.T) {
	t.Run("production CLI delegates cross-host and large cloud copy to POST /v1/transfers/copy", func(t *testing.T) {
		dir, err := os.MkdirTemp("/tmp", "sw-cp-route-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		socket := filepath.Join(dir, "d.sock")
		ln, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })

		var (
			mu         sync.Mutex
			copyReqs   []daemonTransferCopyRequest
			execCalls  int
			nextRoute  = "federated_peer_stream"
			wantDigest = sha256HexBytes([]byte("peer-bytes"))
		)
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.URL.Path == "/v1/daemon":
				_ = json.NewEncoder(w).Encode(map[string]any{"arguments": map[string]string{"daemon": "dmn_self"}})
			case r.URL.Path == "/v1/views/machines":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"rows": []map[string]any{
						{
							"key": "docker/src", "source": "docker",
							"current": map[string]any{
								"host": "host-linux", "machine": "docker/src", "provider_instance": "docker", "observed": "running",
								"fleet": map[string]any{"name": "src", "provider": "docker", "state": "running"},
							},
						},
						{
							"key": "apple/dst", "source": "apple",
							"current": map[string]any{
								"host": "host-mac", "machine": "apple/dst", "provider_instance": "apple", "observed": "running",
								"fleet": map[string]any{"name": "dst", "provider": "apple", "state": "running"},
							},
						},
						{
							"key": "boat/big", "source": "boat",
							"current": map[string]any{
								"host": "host-linux", "machine": "boat/big", "provider_instance": "boat", "observed": "running",
								"fleet": map[string]any{"name": "big", "provider": "boat", "state": "running"},
							},
						},
					},
					"coverage": []map[string]any{{"source": "docker", "status": "checked", "freshness": "current"}},
				})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/transfers/copy":
				var req daemonTransferCopyRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Errorf("decode /v1/transfers/copy: %v", err)
				}
				mu.Lock()
				copyReqs = append(copyReqs, req)
				route := nextRoute
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(daemonTransferCopyResponse{
					Route:  route,
					Bytes:  10,
					Chunks: 1,
					SHA256: wantDigest,
					Mode:   0o755,
				})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/intents":
				mu.Lock()
				execCalls++
				mu.Unlock()
				http.Error(w, "exec should not be called when /v1/transfers/copy succeeds", http.StatusInternalServerError)
			case strings.HasPrefix(r.URL.Path, "/v1/views/"):
				_ = json.NewEncoder(w).Encode(map[string]any{"rows": []any{}, "coverage": []any{}})
			default:
				http.NotFound(w, r)
			}
		})}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		// 1. Distinct hosts (host-linux -> host-mac) -> federated_peer_stream, 0 exec calls!
		var out1, err1 bytes.Buffer
		cmd1 := NewRootCommand(Dependencies{Out: &out1, ErrOut: &err1, DaemonSocket: socket})
		cmd1.SetArgs([]string{"machine", "cp", "-o", "json", "docker/src:bin/app", "apple/dst:bin/app"})
		if err := cmd1.Execute(); err != nil {
			t.Fatalf("distinct-host cp failed: %v (stderr=%s)", err, err1.String())
		}
		var res1 machineCPResult
		if err := json.Unmarshal(out1.Bytes(), &res1); err != nil {
			t.Fatalf("parse json: %v (%s)", err, out1.String())
		}
		if res1.Route != "federated_peer_stream" || res1.SHA256 != wantDigest {
			t.Fatalf("unexpected distinct-host result: %+v", res1)
		}
		if copyReqs[0].SrcHost != "host-linux" || copyReqs[0].DstHost != "host-mac" || copyReqs[0].Mode != nil {
			t.Fatalf("expected distinct hosts and nil explicit mode, got %+v", copyReqs[0])
		}

		// 2. Large cloud rendezvous route reported verbatim!
		mu.Lock()
		nextRoute = "rendezvous-r2"
		mu.Unlock()
		var out2, err2 bytes.Buffer
		cmd2 := NewRootCommand(Dependencies{Out: &out2, ErrOut: &err2, DaemonSocket: socket})
		cmd2.SetArgs([]string{"machine", "cp", "-o", "json", "boat/big:model.bin", "apple/dst:model.bin"})
		if err := cmd2.Execute(); err != nil {
			t.Fatalf("cloud rendezvous cp failed: %v (stderr=%s)", err, err2.String())
		}
		var res2 machineCPResult
		if err := json.Unmarshal(out2.Bytes(), &res2); err != nil {
			t.Fatalf("parse json: %v", err)
		}
		if res2.Route != "rendezvous-r2" {
			t.Fatalf("expected rendezvous-r2, got %q", res2.Route)
		}
		if execCalls != 0 {
			t.Fatalf("expected 0 exec calls when daemon handles /v1/transfers/copy, got %d", execCalls)
		}
	})

	t.Run("machine-to-machine fallback preserves 0755 mode, honors --mode override, and survives --resume interruption", func(t *testing.T) {
		origChunk := fsReadChunkBytes
		origConc := fsReadMaxChunkConcurrency
		origRetries := fsReadMaxChunkRetries
		origDelay := fsReadRetryBaseDelay
		origCache := machineCPRelayCacheBase
		fsReadChunkBytes = 32 * 1024
		fsReadMaxChunkConcurrency = 1
		fsReadMaxChunkRetries = 1
		fsReadRetryBaseDelay = time.Millisecond
		machineCPRelayCacheBase = t.TempDir()
		t.Cleanup(func() {
			fsReadChunkBytes = origChunk
			fsReadMaxChunkConcurrency = origConc
			fsReadMaxChunkRetries = origRetries
			fsReadRetryBaseDelay = origDelay
			machineCPRelayCacheBase = origCache
		})

		guestHome := t.TempDir()
		payload := makeDeterministicBytes(100 * 1024) // 4 chunks at 32 KiB
		srcFile := filepath.Join(guestHome, "tool.sh")
		if err := os.WriteFile(srcFile, payload, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(srcFile, 0o755); err != nil {
			t.Fatal(err)
		}

		var (
			mu             sync.Mutex
			failAfterOne   = true
			rangeDownloads int
		)
		f := runGuestShellFake(t, guestHome, nil, nil)
		origExec := f.execHandler
		f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
			argvAny, _ := args["argv"].([]any)
			script := ""
			if len(argvAny) >= 3 {
				script, _ = argvAny[2].(string)
			}
			if strings.Contains(script, "dd if=") {
				mu.Lock()
				rangeDownloads++
				cur := rangeDownloads
				shouldFail := failAfterOne && cur >= 2
				mu.Unlock()
				if shouldFail {
					return 1, "", "simulated transient interruption after chunk 1", nil
				}
			}
			return origExec(args)
		}

		// 1. First attempt with --resume fails after chunk 1 -> retains verified chunk 1 in stable cache!
		if _, _, err := f.run("", "machine", "cp", "--resume", "-o", "json", "9054:tool.sh", "9054:tool-auto.sh"); err == nil {
			t.Fatalf("expected first --resume attempt to fail on injected chunk 2 error")
		}
		mu.Lock()
		failAfterOne = false
		downloadsRun1 := rangeDownloads
		mu.Unlock()

		// 2. Second attempt with --resume MUST reuse chunk 1 (ResumedBytes > 0), download fewer chunks,
		// preserve 0755 executable permissions, and report honest exec-disk-relay route!
		outOk, _, err := f.run("", "machine", "cp", "--resume", "-o", "json", "9054:tool.sh", "9054:tool-auto.sh")
		if err != nil {
			t.Fatalf("second --resume attempt failed: %v", err)
		}
		var resOk machineCPResult
		if err := json.Unmarshal([]byte(outOk), &resOk); err != nil {
			t.Fatalf("parse json: %v (%s)", err, outOk)
		}
		if resOk.ResumedBytes <= 0 {
			t.Fatalf("expected ResumedBytes > 0 on resumed cross-machine copy, got %+v", resOk)
		}
		if resOk.Route != "exec-disk-relay" {
			t.Fatalf("expected honest fallback route exec-disk-relay, got %q", resOk.Route)
		}
		mu.Lock()
		downloadsRun2 := rangeDownloads - downloadsRun1
		mu.Unlock()
		if downloadsRun2 >= 4 {
			t.Fatalf("expected fewer than 4 chunk downloads on resumed run, got %d", downloadsRun2)
		}
		autoPath := filepath.Join(guestHome, "tool-auto.sh")
		autoInfo, err := os.Stat(autoPath)
		if err != nil {
			t.Fatalf("stat tool-auto.sh: %v", err)
		}
		if autoInfo.Mode().Perm() != 0o755 {
			t.Fatalf("expected preserved executable mode 0755, got %04o", autoInfo.Mode().Perm())
		}
		if got, _ := os.ReadFile(autoPath); !bytes.Equal(got, payload) {
			t.Fatalf("resumed destination bytes mismatch")
		}

		// 3. Explicit --mode=0600 MUST override 0755!
		if _, _, err := f.run("", "machine", "cp", "--mode=0600", "-o", "json", "9054:tool.sh", "9054:tool-0600.sh"); err != nil {
			t.Fatalf("--mode=0600 copy failed: %v", err)
		}
		overrideInfo, err := os.Stat(filepath.Join(guestHome, "tool-0600.sh"))
		if err != nil {
			t.Fatalf("stat tool-0600.sh: %v", err)
		}
		if overrideInfo.Mode().Perm() != 0o600 {
			t.Fatalf("expected explicit --mode=0600 override, got %04o", overrideInfo.Mode().Perm())
		}
	})

	t.Run("daemon /v1/transfers/copy honors --timeout past short default client deadlines and respects cancellation", func(t *testing.T) {
		origReq := daemonRequestTimeout
		origHdr := daemonResponseHeaderTimeout
		daemonRequestTimeout = 40 * time.Millisecond
		daemonResponseHeaderTimeout = 40 * time.Millisecond
		t.Cleanup(func() {
			daemonRequestTimeout = origReq
			daemonResponseHeaderTimeout = origHdr
		})

		dir, err := os.MkdirTemp("/tmp", "sw-cp-timeout-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		socket := filepath.Join(dir, "d.sock")
		ln, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })

		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.URL.Path == "/v1/daemon":
				_ = json.NewEncoder(w).Encode(map[string]any{"arguments": map[string]string{"daemon": "dmn_self"}})
			case r.URL.Path == "/v1/views/machines":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"rows": []map[string]any{
						{
							"key": "docker/src", "source": "docker",
							"current": map[string]any{
								"host": "host-linux", "machine": "docker/src", "provider_instance": "docker", "observed": "running",
								"fleet": map[string]any{"name": "src", "provider": "docker", "state": "running"},
							},
						},
						{
							"key": "apple/dst", "source": "apple",
							"current": map[string]any{
								"host": "host-mac", "machine": "apple/dst", "provider_instance": "apple", "observed": "running",
								"fleet": map[string]any{"name": "dst", "provider": "apple", "state": "running"},
							},
						},
					},
					"coverage": []map[string]any{{"source": "docker", "status": "checked", "freshness": "current"}},
				})
			case strings.HasPrefix(r.URL.Path, "/v1/views/"):
				_ = json.NewEncoder(w).Encode(map[string]any{"rows": []any{}, "coverage": []any{}})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/transfers/copy":
				// Sleep 120ms (> 40ms default client deadline, < 2s --timeout) while respecting cancel!
				select {
				case <-time.After(120 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
				_ = json.NewEncoder(w).Encode(daemonTransferCopyResponse{
					Route:  "federated_peer_stream",
					Bytes:  10,
					Chunks: 1,
					SHA256: sha256HexBytes([]byte("delayed-ok")),
					Mode:   0o755,
				})
			default:
				http.NotFound(w, r)
			}
		})}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		// 1. Extended --timeout=2s succeeds even though default daemon client deadlines are 40ms!
		var out, errOut bytes.Buffer
		cmd := NewRootCommand(Dependencies{Out: &out, ErrOut: &errOut, DaemonSocket: socket})
		cmd.SetArgs([]string{"machine", "cp", "--timeout=2s", "-o", "json", "docker/src:a", "apple/dst:b"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("extended --timeout=2s copy should succeed past 40ms default deadline: %v (stderr=%s)", err, errOut.String())
		}
		var res machineCPResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("parse json: %v", err)
		}
		if res.Route != "federated_peer_stream" {
			t.Fatalf("expected federated_peer_stream, got %q", res.Route)
		}

		// 2. Context cancellation still aborts promptly!
		cancelCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		var cOut, cErr bytes.Buffer
		cancelCmd := NewRootCommand(Dependencies{Out: &cOut, ErrOut: &cErr, DaemonSocket: socket})
		cancelCmd.SetArgs([]string{"machine", "cp", "--timeout=5s", "-o", "json", "docker/src:a", "apple/dst:b"})
		if err := cancelCmd.ExecuteContext(cancelCtx); err == nil {
			t.Fatalf("expected cancelled context to abort copy promptly")
		}
	})

	t.Run("transferCopyHostSelector uses immutable peer Owner DaemonId when remote Host differs from peer display name", func(t *testing.T) {
		localRow := viewMachine{Host: "actuallymaybe-linux", Owner: "dmn_local"}
		if got := transferCopyHostSelector("actuallymaybe-linux", localRow); got != "actuallymaybe-linux" {
			t.Fatalf("local host should stay localHost, got %q", got)
		}
		remoteRow := viewMachine{Host: "micheals-macbook-pro", Owner: "dmn_01M8W66JHC0PKSDS59VTH2D95J"}
		if got := transferCopyHostSelector("actuallymaybe-linux", remoteRow); got != "dmn_01M8W66JHC0PKSDS59VTH2D95J" {
			t.Fatalf("remote row should select immutable Owner DaemonId, got %q", got)
		}
		fallbackRow := viewMachine{Host: "peer-without-owner"}
		if got := transferCopyHostSelector("actuallymaybe-linux", fallbackRow); got != "peer-without-owner" {
			t.Fatalf("remote row without Owner should fall back to Host, got %q", got)
		}
	})
}
