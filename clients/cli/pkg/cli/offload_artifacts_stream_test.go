package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

type testRewriteTransport struct {
	target *url.URL
	base   http.RoundTripper
}

func (rt testRewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = rt.target.Scheme
	clone.URL.Host = rt.target.Host
	clone.Host = rt.target.Host
	return rt.base.RoundTrip(clone)
}

func testDaemonClientForServer(t *testing.T, srv *httptest.Server, ctxName string) daemonClient {
	t.Helper()
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return daemonClient{
		http: &http.Client{
			Transport: testRewriteTransport{target: parsed, base: srv.Client().Transport},
		},
		contextName: ctxName,
	}
}

func TestVerifyRunArtifactsStreamsLargeDurableOffloadArtifact(t *testing.T) {
	t.Parallel()
	// 1.5 MiB binary payload (> 256 KiB inline cap) containing NULs and high bytes.
	payload := make([]byte, 1536*1024+29)
	for i := range payload {
		payload[i] = byte((i*47 + 13) % 256)
	}
	sum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(sum[:])
	artifactID := "art_0123456789abcdef0123456789abcdef"

	var gotContext string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/offload/artifacts/"+artifactID {
			http.NotFound(w, r)
			return
		}
		gotContext = r.Header.Get("X-Sw-Context")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Sw-Artifact-Sha256", "sha256:"+wantHex)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	client := testDaemonClientForServer(t, srv, "work")
	dest := t.TempDir()
	// Pre-populate an old file to prove atomic replacement.
	existing := filepath.Join(dest, "dist", "bundle.bin")
	if err := os.MkdirAll(filepath.Dir(existing), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(existing, []byte("stale-output"), 0o600); err != nil {
		t.Fatal(err)
	}

	res := map[string]any{
		"output_artifacts": []any{
			map[string]any{
				"path":        "dist/bundle.bin",
				"sha256":      "sha256:" + wantHex,
				"size_bytes":  float64(len(payload)),
				"artifact_id": artifactID,
			},
		},
	}
	verified, digestOnly, err := verifyRunArtifactsWithFetcher(
		t.Context(),
		contract.Operation{Result: &res},
		[]string{"dist/bundle.bin"},
		dest,
		false,
		true,
		client.openOffloadArtifact,
	)
	if err != nil {
		t.Fatalf("verifyRunArtifactsWithFetcher failed: %v", err)
	}
	if len(digestOnly) != 0 {
		t.Fatalf("expected artifact to be materialised, got digestOnly=%v", digestOnly)
	}
	if len(verified) != 1 || verified[0] != "dist/bundle.bin" {
		t.Fatalf("verified = %v", verified)
	}
	if gotContext != "work" {
		t.Fatalf("X-Sw-Context = %q, want work", gotContext)
	}
	got, err := os.ReadFile(existing)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("materialised payload mismatch: got %d bytes want %d", len(got), len(payload))
	}
}

func TestVerifyRunArtifactsStreamFailsClosedAndPreservesExistingFile(t *testing.T) {
	t.Parallel()
	goodData := bytes.Repeat([]byte("A"), 300*1024)
	sum := sha256.Sum256(goodData)
	goodHex := hex.EncodeToString(sum[:])
	artifactID := "art_fedcba9876543210fedcba9876543210"

	cases := []struct {
		name     string
		status   int
		body     []byte
		wantCode string
	}{
		{
			name:     "digest-mismatch",
			status:   http.StatusOK,
			body:     bytes.Repeat([]byte("B"), len(goodData)),
			wantCode: "SW_RUN_ARTIFACT_DIGEST",
		},
		{
			name:     "truncated-stream",
			status:   http.StatusOK,
			body:     goodData[:1024],
			wantCode: "SW_RUN_ARTIFACT_DIGEST",
		},
		{
			name:     "oversize-stream",
			status:   http.StatusOK,
			body:     append(append([]byte(nil), goodData...), 'X'),
			wantCode: "SW_RUN_ARTIFACT_DIGEST",
		},
		{
			name:     "missing-artifact",
			status:   http.StatusNotFound,
			body:     []byte("not found"),
			wantCode: "SW_RUN_ARTIFACT_MISSING",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.status == http.StatusOK {
					w.Header().Set("X-Sw-Artifact-Sha256", "sha256:"+goodHex)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write(tc.body)
			}))
			defer srv.Close()

			client := testDaemonClientForServer(t, srv, "")
			dest := t.TempDir()
			target := filepath.Join(dest, "out.bin")
			if err := os.WriteFile(target, []byte("keep-original"), 0o600); err != nil {
				t.Fatal(err)
			}

			res := map[string]any{
				"output_artifacts": []any{
					map[string]any{
						"path":        "out.bin",
						"sha256":      "sha256:" + goodHex,
						"size_bytes":  float64(len(goodData)),
						"artifact_id": artifactID,
					},
				},
			}
			_, _, err := verifyRunArtifactsWithFetcher(
				t.Context(),
				contract.Operation{Result: &res},
				[]string{"out.bin"},
				dest,
				false,
				true,
				client.openOffloadArtifact,
			)
			if err == nil || !strings.Contains(err.Error(), tc.wantCode) {
				t.Fatalf("case %s: err = %v, want %s", tc.name, err, tc.wantCode)
			}
			got, readErr := os.ReadFile(target)
			if readErr != nil || string(got) != "keep-original" {
				t.Fatalf("case %s corrupted existing file: %q, %v", tc.name, got, readErr)
			}
			entries, err := os.ReadDir(dest)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 {
				t.Fatalf("case %s leaked staging temp files: %v", tc.name, entries)
			}
		})
	}
}

func TestVerifyRunArtifactsRejectsMalformedReceiptsHeadersBinaryErrorsAndFIFOs(t *testing.T) {
	goodHex := strings.Repeat("a", 64)
	validID := "art_0123456789abcdef0123456789abcdef"

	t.Run("duplicate-paths", func(t *testing.T) {
		res := map[string]any{
			"output_artifacts": []any{
				map[string]any{"path": "out.bin", "sha256": "sha256:" + goodHex, "artifact_id": validID, "size_bytes": float64(4)},
				map[string]any{"path": "./out.bin", "sha256": "sha256:" + goodHex, "artifact_id": validID, "size_bytes": float64(4)},
			},
		}
		_, _, err := verifyRunArtifactsWithFetcher(t.Context(), contract.Operation{Result: &res}, []string{"out.bin"}, t.TempDir(), false, true, nil)
		if err == nil || !strings.Contains(err.Error(), "SW_RUN_ARTIFACT_INVALID") {
			t.Fatalf("duplicate path err = %v, want SW_RUN_ARTIFACT_INVALID", err)
		}
	})

	for _, bad := range []struct {
		name  string
		entry map[string]any
	}{
		{"fractional-size", map[string]any{"path": "out.bin", "sha256": "sha256:" + goodHex, "size_bytes": 12.5}},
		{"negative-size", map[string]any{"path": "out.bin", "sha256": "sha256:" + goodHex, "size_bytes": float64(-1)}},
		{"overflow-size", map[string]any{"path": "out.bin", "sha256": "sha256:" + goodHex, "size_bytes": float64(1 << 60)}},
		{"bad-artifact-id", map[string]any{"path": "out.bin", "sha256": "sha256:" + goodHex, "artifact_id": "not-an-id", "size_bytes": float64(4)}},
		{"durable-missing-size", map[string]any{"path": "out.bin", "sha256": "sha256:" + goodHex, "artifact_id": validID}},
	} {
		t.Run(bad.name, func(t *testing.T) {
			res := map[string]any{"output_artifacts": []any{bad.entry}}
			_, _, err := verifyRunArtifactsWithFetcher(t.Context(), contract.Operation{Result: &res}, []string{"out.bin"}, t.TempDir(), false, true, nil)
			if err == nil || !strings.Contains(err.Error(), "SW_RUN_ARTIFACT_INVALID") {
				t.Fatalf("%s err = %v, want SW_RUN_ARTIFACT_INVALID", bad.name, err)
			}
		})
	}

	t.Run("conflicting-missing-digest-header-and-clean-errors", func(t *testing.T) {
		binarySentinel := "SECRET_BINARY_ERROR_SENTINEL"
		jsonSentinel := "SECRET_JSON_REFUSAL_PAYLOAD"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "1111"):
				w.Header().Set("X-Sw-Artifact-Sha256", "sha256:"+strings.Repeat("b", 64))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
			case strings.HasSuffix(r.URL.Path, "2222"):
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
			case strings.HasSuffix(r.URL.Path, "3333"):
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"code":"SW_ARTIFACT_UNKNOWN","message":"` + jsonSentinel + `"}}`))
			default:
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("\x00\xff" + binarySentinel))
			}
		}))
		defer srv.Close()
		client := testDaemonClientForServer(t, srv, "work")

		_, err := client.openOffloadArtifact(t.Context(), "art_0123456789abcdef0123456789ab1111", goodHex)
		if err == nil || !strings.Contains(err.Error(), "SW_RUN_ARTIFACT_DIGEST") {
			t.Fatalf("conflicting header err = %v, want SW_RUN_ARTIFACT_DIGEST", err)
		}
		_, err = client.openOffloadArtifact(t.Context(), "art_0123456789abcdef0123456789ab2222", goodHex)
		if err == nil || !strings.Contains(err.Error(), "SW_RUN_ARTIFACT_DIGEST") {
			t.Fatalf("missing header err = %v, want SW_RUN_ARTIFACT_DIGEST", err)
		}
		_, err = client.openOffloadArtifact(t.Context(), "art_0123456789abcdef0123456789ab3333", goodHex)
		if err == nil || !strings.Contains(err.Error(), "SW_ARTIFACT_UNKNOWN") {
			t.Fatalf("structured 404 err = %v, want SW_ARTIFACT_UNKNOWN", err)
		}
		if strings.Contains(err.Error(), jsonSentinel) {
			t.Fatalf("structured JSON refusal message leaked into diagnostic: %v", err)
		}
		_, err = client.openOffloadArtifact(t.Context(), validID, goodHex)
		if err == nil || !strings.Contains(err.Error(), "SW_RUN_ARTIFACT_MISSING") {
			t.Fatalf("binary 500 err = %v, want SW_RUN_ARTIFACT_MISSING", err)
		}
		if strings.Contains(err.Error(), binarySentinel) {
			t.Fatalf("binary error body leaked into diagnostic: %v", err)
		}
	})

	t.Run("fifo-nonblocking-and-post-rename-sync-failure", func(t *testing.T) {
		dest := t.TempDir()
		fifoPath := filepath.Join(dest, "named.fifo")
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Skipf("mkfifo unsupported: %v", err)
		}
		root, err := os.OpenRoot(dest)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = root.Close() }()
		err = readVerifiedArtifactInRoot(root, "named.fifo", false, "")
		if err == nil || !strings.Contains(err.Error(), "SW_RUN_ARTIFACT_UNDECLARED") {
			t.Fatalf("fifo err = %v, want SW_RUN_ARTIFACT_UNDECLARED", err)
		}

		// Inject post-rename directory sync failure.
		prevSync := syncArtifactDirFn
		syncArtifactDirFn = func(_ *os.Root, _ string) error { return errors.New("injected eio") }
		t.Cleanup(func() { syncArtifactDirFn = prevSync })

		payload := []byte("verified-bytes")
		sum := sha256.Sum256(payload)
		rec := reportedArtifactRecord{
			sha256Hex: hex.EncodeToString(sum[:]),
			sizeBytes: int64(len(payload)),
			hasSize:   true,
		}
		err = materializeStreamedArtifactInRoot(root, "synced.bin", rec, bytes.NewReader(payload))
		if err == nil || !strings.Contains(err.Error(), "SW_RUN_ARTIFACT_SYNC") {
			t.Fatalf("sync failure err = %v, want SW_RUN_ARTIFACT_SYNC", err)
		}
	})
}
