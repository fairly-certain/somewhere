package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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
