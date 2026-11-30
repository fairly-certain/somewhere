package machined

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
)

// An older manager must never receive application data through a bootstrap
// fallback. Exercise the actual client handshake against an older HTTP peer.
func TestApplicationPreparationClientRefusesOldManagerBeforePosting(t *testing.T) {
	for _, capabilities := range [][]string{{builderPreparationCapability}, {builderPreparationCapability, applicationPreparationCapability, publicDataCapability}} {
		t.Run(strings.Join(capabilities, "+"), func(t *testing.T) {
			var reads, writes atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == "/v1/status" {
					reads.Add(1)
					writeJSON(w, http.StatusOK, Status{Protocol: ProtocolVersion, RegistrySchema: 24, Capabilities: capabilities})
					return
				}
				writes.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()
			client := &Client{http: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
			}}}}
			defer client.Close()
			payload := []byte("declared compatibility fixture")
			sum := sha256.Sum256(payload)
			_, err := client.PrepareApplicationBuilderSeal(t.Context(), strings.Repeat("1", 32), baseseal.Inputs{SHA256: hex.EncodeToString(sum[:]), Payload: payload})
			if err == nil || !strings.Contains(err.Error(), "supporting bound application") || reads.Load() != 1 || writes.Load() != 0 {
				t.Fatal("old manager received application preparation or bypassed the handshake", err, reads.Load(), writes.Load())
			}
		})
	}
}
