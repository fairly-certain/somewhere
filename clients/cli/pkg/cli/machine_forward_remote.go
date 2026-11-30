package cli

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

func needsRemoteHTTPSForward(row viewMachine) bool {
	if row.Fleet.Provider == "boat" {
		return true
	}
	addr := strings.TrimSpace(cmpOr(row.Address, row.Fleet.Address))
	return strings.HasPrefix(addr, "https://") || strings.HasPrefix(addr, "http://")
}

// exchangeRemotePreviewCookie visits a token-protected edge HTTPS URL (such as Boat's
// `?_token=...`) without following redirects, capturing any session cookies in memory so
// the local reverse proxy can authenticate HTTP and WebSocket requests without ever
// printing or persisting the token.
func exchangeRemotePreviewCookie(ctx context.Context, tokenURL string) (string, error) {
	client := &http.Client{
		Timeout:   boatPreviewHTTPClient.Timeout,
		Transport: boatPreviewHTTPClient.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tokenURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", clierror.New("SW_FORWARD_AUTH_FAILED", "cannot exchange remote preview token for session cookie").WithCause(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))
	cookies := resp.Cookies()
	if len(cookies) == 0 {
		return "", nil
	}
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		if c.Name != "" {
			parts = append(parts, c.Name+"="+c.Value)
		}
	}
	return strings.Join(parts, "; "), nil
}

func newRemoteHTTPSProxyHandler(upstream *url.URL, cookieHeader string, extraHeaders map[string]string, targetLabel string, guestPort int, errOut io.Writer) http.Handler {
	var warnedUpstream bool
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			pr.Out.Host = upstream.Host
			for k, v := range extraHeaders {
				if k != "" && v != "" {
					pr.Out.Header.Set(k, v)
				}
			}
			if cookieHeader != "" {
				if existing := pr.Out.Header.Get("Cookie"); existing != "" {
					pr.Out.Header.Set("Cookie", cookieHeader+"; "+existing)
				} else {
					pr.Out.Header.Set("Cookie", cookieHeader)
				}
			}
			if pr.Out.Header.Get("Origin") != "" {
				pr.Out.Header.Set("Origin", upstream.Scheme+"://"+upstream.Host)
			}
		},
		Transport: boatPreviewHTTPClient.Transport,
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("X-Frame-Options")
			resp.Header.Del("Content-Security-Policy")
			if (resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable) && !warnedUpstream && errOut != nil {
				warnedUpstream = true
				_, _ = fmt.Fprintf(errOut, "sw: upstream returned HTTP %d for %s:%d — ensure the service inside the machine listens on 0.0.0.0:%d (not 127.0.0.1)\n",
					resp.StatusCode, targetLabel, guestPort, guestPort)
			}
			return nil
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isWebSocketUpgrade(r) {
			proxyWebSocketToUpstream(w, r, upstream, cookieHeader, extraHeaders)
			return
		}
		proxy.ServeHTTP(w, r)
	})
}

func isWebSocketUpgrade(r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	for _, token := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
			return true
		}
	}
	return false
}

func proxyWebSocketToUpstream(w http.ResponseWriter, r *http.Request, upstream *url.URL, cookieHeader string, extraHeaders map[string]string) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket hijack unsupported", http.StatusBadGateway)
		return
	}
	port := upstream.Port()
	if port == "" {
		if upstream.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	addr := net.JoinHostPort(upstream.Hostname(), port)
	var (
		upConn net.Conn
		err    error
	)
	netDialer := &net.Dialer{Timeout: 10 * time.Second}
	if upstream.Scheme == "https" {
		tlsDialer := &tls.Dialer{
			NetDialer: netDialer,
			Config: &tls.Config{
				ServerName: upstream.Hostname(),
				MinVersion: tls.VersionTLS12,
			},
		}
		upConn, err = tlsDialer.DialContext(r.Context(), "tcp", addr)
	} else {
		upConn, err = netDialer.DialContext(r.Context(), "tcp", addr)
	}
	if err != nil {
		http.Error(w, "cannot dial remote upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = upConn.Close() }()

	clientConn, clientRW, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = clientConn.Close() }()

	outReq := r.Clone(r.Context())
	outReq.Host = upstream.Host
	outReq.RequestURI = ""
	for k, v := range extraHeaders {
		if k != "" && v != "" {
			outReq.Header.Set(k, v)
		}
	}
	if cookieHeader != "" {
		if existing := outReq.Header.Get("Cookie"); existing != "" {
			outReq.Header.Set("Cookie", cookieHeader+"; "+existing)
		} else {
			outReq.Header.Set("Cookie", cookieHeader)
		}
	}
	if outReq.Header.Get("Origin") != "" {
		outReq.Header.Set("Origin", upstream.Scheme+"://"+upstream.Host)
	}
	if err := outReq.Write(upConn); err != nil {
		return
	}

	// Flush any already-buffered bytes from the hijacked reader, then pipe bidirectionally.
	done := make(chan struct{}, 2)
	go func() {
		if clientRW.Reader.Buffered() > 0 {
			_, _ = io.CopyN(upConn, clientRW.Reader, int64(clientRW.Reader.Buffered()))
		}
		_, _ = io.Copy(upConn, clientConn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, bufio.NewReader(upConn))
		done <- struct{}{}
	}()
	<-done
}
