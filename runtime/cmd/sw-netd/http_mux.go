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
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/netapi"
	"github.com/fairly-certain/somewhere-net/pkg/router"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
)

const (
	readyProbePath      = "/_sw_netd_ready"
	readyProbeHeader    = "X-SW-Netd-Instance"
	readyBindTimeout    = 5 * time.Second
	readyProbeTimeout   = 250 * time.Millisecond
	readyProbeInitDelay = 2 * time.Millisecond
	readyProbeMaxDelay  = 25 * time.Millisecond
)

// wrapNativeHandler mounts compat version & gateway lifecycle endpoints on sw-netd's
// primary sw.net.v1 control socket while keeping POST /v1/gateway/reconcile,
// POST /v1/gateway/verify, and all native sw.net.v1 routes on native.
func wrapNativeHandler(native, compat http.Handler) http.Handler {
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

func wrapReadyProbeHandler(instanceID string, next http.Handler, onFirstRequest func()) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if onFirstRequest != nil {
			onFirstRequest()
		}
		if strings.TrimSpace(instanceID) != "" && r.Method == http.MethodHead && r.URL.Path == readyProbePath && r.Header.Get(readyProbeHeader) == instanceID {
			w.Header().Set(readyProbeHeader, instanceID)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func startUnixHTTPServer(
	ctx context.Context,
	opts netapi.UnixListenOptions,
	handler http.Handler,
	instanceID string,
	wg *sync.WaitGroup,
	errCh chan<- error,
	cancel context.CancelFunc,
) error {
	startupErr := make(chan error, 1)
	exited := make(chan struct{})
	ready := make(chan struct{})
	var readyOnce sync.Once
	markReady := func() { readyOnce.Do(func() { close(ready) }) }
	wrapped := wrapReadyProbeHandler(instanceID, handler, markReady)

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(exited)
		if err := netapi.ServeCompatUnixWithOptions(ctx, opts, wrapped); err != nil {
			select {
			case startupErr <- err:
			default:
			}
			errCh <- err
			cancel()
		}
	}()

	deadline := time.NewTimer(readyBindTimeout)
	defer deadline.Stop()
	delay := readyProbeInitDelay
	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ready:
			return nil
		case err := <-startupErr:
			return err
		case <-exited:
			select {
			case err := <-startupErr:
				return err
			default:
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return fmt.Errorf("unix socket server %q exited before becoming ready", opts.SocketPath)
			}
		case <-ctx.Done():
			select {
			case err := <-startupErr:
				return err
			default:
				return ctx.Err()
			}
		case <-deadline.C:
			return fmt.Errorf("timed out waiting for unix socket %q to become ready", opts.SocketPath)
		case <-timer.C:
			if probeUnixReady(ctx, opts.SocketPath, instanceID) {
				return nil
			}
			timer.Reset(delay)
			if delay < readyProbeMaxDelay {
				delay *= 2
				if delay > readyProbeMaxDelay {
					delay = readyProbeMaxDelay
				}
			}
		}
	}
}

func probeUnixReady(ctx context.Context, socketPath, instanceID string) bool {
	probeCtx, cancel := context.WithTimeout(ctx, readyProbeTimeout)
	defer cancel()
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dialCtx, "unix", socketPath)
		},
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodHead, "http://unix"+readyProbePath, http.NoBody)
	if err != nil {
		return false
	}
	req.Header.Set(readyProbeHeader, instanceID)
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusNoContent && resp.Header.Get(readyProbeHeader) == instanceID
}
