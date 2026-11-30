package gateway

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

func dialProbe(ctx context.Context, address string) error {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	return conn.Close()
}

// httpProbe treats any HTTP response as reachable; authentication failures
// (401, 403) still prove the route works.
func httpProbe(ctx context.Context, rawURL, proxyURL string) error {
	client, err := probeClient(proxyURL, 0)
	if err != nil {
		return err
	}
	return probeGet(ctx, client, rawURL, false)
}

// ReusingHTTPProbe is httpProbe for long-lived processes such as the
// dashboard: it keeps one transport per proxy, so a repeated status reuses the
// open connection instead of a new TLS handshake through the tunnel. Every
// call still sends a request along the route; a connection the route dropped
// fails and the GET is retried on a new one.
func ReusingHTTPProbe() func(ctx context.Context, rawURL, proxyURL string) error {
	var lock sync.Mutex
	clients := map[string]*http.Client{}
	return func(ctx context.Context, rawURL, proxyURL string) error {
		lock.Lock()
		client, ok := clients[proxyURL]
		if !ok {
			var err error
			if client, err = probeClient(proxyURL, 5*time.Minute); err != nil {
				lock.Unlock()
				return err
			}
			clients[proxyURL] = client
		}
		lock.Unlock()
		return probeGet(ctx, client, rawURL, true)
	}
}

// probeClient is an HTTP client for probes, through proxyURL when it is set.
// idle is how long an unused connection is kept; zero is the transport default.
func probeClient(proxyURL string, idle time.Duration) (*http.Client, error) {
	transport := &http.Transport{IdleConnTimeout: idle}
	if proxyURL != "" {
		parsed, err := url.Parse(proxyURL)
		if err != nil {
			return nil, err
		}
		transport.Proxy = http.ProxyURL(parsed)
	}
	return &http.Client{Transport: transport, Timeout: 8 * time.Second}, nil
}

// probeGet sends one GET; any response proves the route. With drain, the body
// is read so the connection returns to the pool for the next probe.
func probeGet(ctx context.Context, client *http.Client, rawURL string, drain bool) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	if !drain {
		_ = response.Body.Close()
		return nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	return response.Body.Close()
}
