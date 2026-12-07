package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
)

// renderDashboardStart reports where the dashboard listens: the start record
// for structured output, otherwise the URLs and how to reach it remotely.
func renderDashboardStart(w io.Writer, format output.Format, start dashboardStart, local net.Addr) error {
	if structured(format) {
		return encodeOutput(w, format, start)
	}
	if start.Demo {
		_, _ = fmt.Fprintf(w, "sw dashboard listening on %s (refresh %s, demo mode — read-only)\n", start.URL, start.Refresh)
	} else {
		_, _ = fmt.Fprintf(w, "sw dashboard listening on %s (refresh %s)\n", start.URL, start.Refresh)
	}
	if start.TailnetURL != "" {
		_, _ = fmt.Fprintf(w, "tailnet: %s\n", start.TailnetURL)
	} else {
		_, _ = fmt.Fprintf(w, "reach it from other devices with --tailnet, or: tailscale serve --bg %s\n", portOf(local))
	}
	if start.Opened {
		_, _ = fmt.Fprintln(w, "opened in the default browser")
	}
	return nil
}

// serveAll runs one handler on every listener until the context ends.
func serveAll(ctx context.Context, handler http.Handler, listeners []net.Listener) error {
	httpServer := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, len(listeners))
	var wg sync.WaitGroup
	for _, listener := range listeners {
		wg.Add(1)
		go func(listener net.Listener) {
			defer wg.Done()
			if err := httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs <- err
				cancel()
			}
		}(listener)
	}
	<-serveCtx.Done()
	shutdown, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShutdown()
	_ = httpServer.Shutdown(shutdown)
	wg.Wait()
	select {
	case err := <-errs:
		return clierror.New("SW_DASHBOARD_SERVE_FAILED", "the dashboard stopped unexpectedly").WithCause(err)
	default:
		return nil
	}
}

func closeAll(listeners []net.Listener) {
	for _, listener := range listeners {
		_ = listener.Close()
	}
}

func portOf(address net.Addr) string {
	_, port, err := net.SplitHostPort(address.String())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(port)
}
