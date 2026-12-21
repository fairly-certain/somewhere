package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/fairly-certain/somewhere-net/pkg/netapi"
	"github.com/fairly-certain/somewhere-net/pkg/router"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
)

// wrapNativeHandler mounts compat version & gateway lifecycle endpoints plus
// Layer 1 local-gateway and versioned desired-state endpoints on sw-netd's
// primary sw.net.v1 control socket while keeping POST /v1/gateway/reconcile,
// POST /v1/gateway/verify, and all native sw.net.v1 routes on native.
func wrapNativeHandler(native, compat http.Handler, localGW ...*localGatewayHandler) http.Handler {
	var lgw *localGatewayHandler
	if len(localGW) > 0 {
		lgw = localGW[0]
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/version":
			compat.ServeHTTP(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/gateway":
			compat.ServeHTTP(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/gateway/start":
			compat.ServeHTTP(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/gateway/stop":
			compat.ServeHTTP(w, r)
		case lgw != nil && r.Method == http.MethodGet && r.URL.Path == "/v1/local-gateway":
			lgw.handleStatus(w, r)
		case lgw != nil && r.Method == http.MethodPut && r.URL.Path == "/v1/desired-state":
			lgw.handleDesiredState(w, r)
		case lgw != nil && shouldSyncLocalGateway(r.Method, r.URL.Path):
			rec := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
			native.ServeHTTP(rec, r)
			if rec.status >= http.StatusOK && rec.status < http.StatusMultipleChoices {
				lgw.syncLocalGateway(r.Context())
			}
		default:
			native.ServeHTTP(w, r)
		}
	})
}

// syncedCompatHandler keeps CompatHandler's in-memory default profile ID synchronized
// with ProfileMeta.Config["compat_default"] in *router.Router.
type syncedCompatHandler struct {
	router *router.Router
	inner  http.Handler
	stderr io.Writer
}

func newSyncedCompatHandler(r *router.Router, inner http.Handler, stderr io.Writer) *syncedCompatHandler {
	h := &syncedCompatHandler{
		router: r,
		inner:  inner,
		stderr: stderr,
	}
	if defID := explicitDefaultProfileID(r.ListProfiles()); defID != "" {
		syncCompatDefaultToHandler(inner, defID)
	}
	return h
}

func (h *syncedCompatHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/v1/control" {
		h.inner.ServeHTTP(w, r)
		return
	}

	rawBody, readErr := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	defer clear(rawBody)
	if readErr != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "failed to read control request body"})
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(rawBody))

	var ctrl struct {
		Action string `json:"action"`
		VPN    string `json:"vpn"`
	}
	_ = json.Unmarshal(rawBody, &ctrl)

	if ctrl.Action != "switch-default" {
		h.inner.ServeHTTP(w, r)
		return
	}

	rec := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
	h.inner.ServeHTTP(rec, r)
	if rec.status == http.StatusOK && strings.TrimSpace(ctrl.VPN) != "" {
		_ = persistDefaultProfileMeta(h.router, strings.TrimSpace(ctrl.VPN), h.stderr)
	}
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func syncCompatDefaultToHandler(compat http.Handler, profileID string) {
	payload, err := json.Marshal(map[string]string{
		"action": "switch-default",
		"vpn":    profileID,
	})
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://unix/v1/control", bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	compat.ServeHTTP(&discardResponseWriter{hdr: make(http.Header)}, req)
}

func persistDefaultProfileMeta(r *router.Router, defaultID string, stderr io.Writer) error {
	var firstErr error
	for _, p := range r.ListProfiles() {
		wantDefault := p.ID == defaultID
		curDefault := configBool(p.Config, metaKeyCompatDefault, false)
		if curDefault == wantDefault {
			continue
		}
		cfg := make(map[string]any, len(p.Config)+1)
		for k, v := range p.Config {
			cfg[k] = v
		}
		if wantDefault {
			cfg[metaKeyCompatDefault] = true
		} else {
			delete(cfg, metaKeyCompatDefault)
		}
		p.Config = cfg
		if _, err := r.UpsertProfile(p, nil); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if stderr != nil {
				_, _ = fmt.Fprintf(stderr, "sw-netd: persist default profile %q failed: %v\n", p.ID, err)
			}
		}
	}
	return firstErr
}

type discardResponseWriter struct {
	hdr http.Header
}

func (d *discardResponseWriter) Header() http.Header         { return d.hdr }
func (d *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d *discardResponseWriter) WriteHeader(int)             {}

func startTopLevelProxies(
	ctx context.Context,
	httpAddr, socksAddr string,
	dial func(context.Context, string, string) (net.Conn, error),
	wg *sync.WaitGroup,
	errCh chan<- error,
	cancel context.CancelFunc,
) error {
	var lc net.ListenConfig
	if addr := strings.TrimSpace(httpAddr); addr != "" {
		ln, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("listen http proxy %q: %w", addr, err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := multivpn.ServeHTTPConnect(ctx, ln, dial); err != nil {
				errCh <- err
				cancel()
			}
		}()
	}
	if addr := strings.TrimSpace(socksAddr); addr != "" {
		ln, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			cancel()
			wg.Wait()
			return fmt.Errorf("listen socks proxy %q: %w", addr, err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := multivpn.ServeSOCKS5(ctx, ln, dial); err != nil {
				errCh <- err
				cancel()
			}
		}()
	}
	return nil
}

func startUnixHTTPServer(
	ctx context.Context,
	opts netapi.UnixListenOptions,
	handler http.Handler,
	wg *sync.WaitGroup,
	errCh chan<- error,
	cancel context.CancelFunc,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ln, err := netapi.ListenUnixWithOptions(opts)
	if err != nil {
		return err
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := netapi.ServeHTTPOnListener(ctx, ln, handler); err != nil {
			select {
			case errCh <- err:
			default:
			}
			cancel()
		}
	}()
	return nil
}
