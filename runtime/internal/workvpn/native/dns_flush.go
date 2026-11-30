package native

import (
	"context"
	"runtime"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/helper"
)

// flushHostDNSCacheWithHelper performs a best-effort host DNS cache flush after VPN
// state transitions so browsers and CLI tools do not retain stale SERVFAIL or negative
// answers. On macOS it asks the root helper to SIGHUP mDNSResponder (which unprivileged
// dscacheutil -flushcache alone does not clear) and falls back to dscacheutil if the
// helper is unavailable or predates flush-dns.
func flushHostDNSCacheWithHelper(ctx context.Context, helperSocket string) {
	flushCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r := runner.ExecRunner{}
	switch runtime.GOOS {
	case "darwin":
		if helperSocket != "" {
			if _, err := helper.Call(flushCtx, helperSocket, helper.CommandFlushDNS); err == nil {
				return
			}
		}
		_, _ = r.Run(flushCtx, runner.Command{Name: "dscacheutil", Args: []string{"-flushcache"}})
	case "linux":
		_, _ = r.Run(flushCtx, runner.Command{Name: "resolvectl", Args: []string{"flush-caches"}})
	}
}
