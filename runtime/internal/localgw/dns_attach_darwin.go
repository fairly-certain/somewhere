//go:build darwin

package localgw

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	scutilDNSKey         = "State:/Network/Service/dev.fairlycertain.somewhere.local/DNS"
	legacyResolverDir    = "/etc/resolver"
	legacyResolverMarker = "# managed-by: somewhere"
	scutilExecutablePath = "/usr/sbin/scutil"
	darwinDNSSearchOrder = 50000
	scutilCloseTimeout   = 2 * time.Second
	scutilKillWait       = 500 * time.Millisecond
)

type darwinDNSAttachment struct {
	mu          sync.Mutex
	cmd         *exec.Cmd
	stdin       io.WriteCloser
	dnsIP       netip.Addr
	added       bool
	prevDomains []string
	onExit      func(error)
	exited      bool
	exitErr     error
	done        chan error
	closeOnce   sync.Once
	closed      bool
}

// attachOSDNS spawns a supervised /usr/sbin/scutil child process with its stdin
// pipe held open and publishes a temporary SCDynamicStore DNS entry. If this
// process is SIGKILLed, the kernel closes the stdin pipe, scutil exits, and
// configd drops the temporary key automatically.
func attachOSDNS(ctx context.Context, _ string, dnsIP netip.Addr, domains []string) (DNSHandle, error) {
	sweepLegacyResolvers(legacyResolverDir)

	// Do not bind cmd lifetime to a short Sync ctx; Close() controls termination.
	cmd := exec.CommandContext(context.Background(), scutilExecutablePath) //nolint:forbidigo // supervised zero-cgo scutil session holds temporary SCDynamicStore key until EOF
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("scutil stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("scutil stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("scutil stderr pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("start %s: %w", scutilExecutablePath, err)
	}

	drain := func(r io.Reader) {
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			_ = sc.Text()
		}
	}
	go drain(stdout)
	go drain(stderr)

	done := make(chan error, 1)
	att := &darwinDNSAttachment{
		cmd:   cmd,
		stdin: stdin,
		dnsIP: dnsIP.Unmap(),
		done:  done,
	}
	go func() {
		waitErr := cmd.Wait()
		att.mu.Lock()
		closed := att.closed
		att.exited = true
		att.exitErr = waitErr
		cb := att.onExit
		att.mu.Unlock()
		done <- waitErr
		close(done)
		if !closed && cb != nil {
			cb(waitErr)
		}
	}()

	if err := ctx.Err(); err != nil {
		_ = att.Close()
		return nil, err
	}
	if err := att.Update(ctx, domains); err != nil {
		_ = att.Close()
		return nil, err
	}
	return att, nil
}

func (a *darwinDNSAttachment) SetOnExit(fn func(error)) {
	a.mu.Lock()
	a.onExit = fn
	shouldNotify := a.exited && !a.closed && fn != nil
	exitErr := a.exitErr
	a.mu.Unlock()
	if shouldNotify {
		go fn(exitErr)
	}
}

func (a *darwinDNSAttachment) Update(ctx context.Context, domains []string) error {
	norm := dedupSortedDomains(domains)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return errors.New("scutil session already closed")
	}
	if a.exited {
		return fmt.Errorf("scutil session exited unexpectedly: %v", a.exitErr)
	}

	wasAdded := a.added
	prev := append([]string(nil), a.prevDomains...)

	if len(norm) == 0 {
		if wasAdded {
			if _, err := io.WriteString(a.stdin, fmt.Sprintf("remove %s\n", scutilDNSKey)); err != nil {
				return fmt.Errorf("remove scutil DNS key: %w", err)
			}
			a.added = false
			a.prevDomains = nil
		}
		return nil
	}

	script := buildScutilUpdateScript(a.dnsIP, norm, wasAdded)
	if _, err := io.WriteString(a.stdin, script); err != nil {
		a.rollbackLocked(wasAdded, prev)
		return fmt.Errorf("write scutil script: %w", err)
	}

	if err := a.verifyReadback(ctx, norm); err != nil {
		a.rollbackLocked(wasAdded, prev)
		return err
	}

	a.added = true
	a.prevDomains = norm
	return nil
}

func (a *darwinDNSAttachment) rollbackLocked(wasAdded bool, prev []string) {
	if wasAdded && len(prev) > 0 {
		rbScript := buildScutilUpdateScript(a.dnsIP, prev, true)
		if _, err := io.WriteString(a.stdin, rbScript); err == nil {
			a.added = true
			a.prevDomains = prev
			return
		}
		a.added = false
		a.prevDomains = nil
		return
	}
	_, _ = io.WriteString(a.stdin, fmt.Sprintf("remove %s\n", scutilDNSKey))
	a.added = false
	a.prevDomains = nil
}

func (a *darwinDNSAttachment) verifyReadback(ctx context.Context, wantDomains []string) error {
	deadline := time.Now().Add(2 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	var lastErr error
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			if lastErr == nil {
				lastErr = errors.New("timed out waiting for scutil readback")
			}
			return lastErr
		}
		rbCtx, cancel := context.WithTimeout(context.Background(), rem)
		cmd := exec.CommandContext(rbCtx, scutilExecutablePath) //nolint:forbidigo // supervised zero-cgo scutil readback verification
		cmd.Stdin = strings.NewReader(fmt.Sprintf("show %s\nquit\n", scutilDNSKey))
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			lastErr = fmt.Errorf("scutil readback command failed: %w (%s)", err, string(out))
		} else if vErr := verifyScutilDNSOutput(string(out), a.dnsIP, wantDomains); vErr != nil {
			lastErr = vErr
		} else {
			return nil
		}
		if time.Until(deadline) <= 50*time.Millisecond {
			return lastErr
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func buildScutilUpdateScript(dnsIP netip.Addr, domains []string, removeFirst bool) string {
	var b strings.Builder
	if removeFirst {
		// Re-add as temporary so the key remains crash-safe under SIGKILL.
		fmt.Fprintf(&b, "remove %s\n", scutilDNSKey)
	}
	b.WriteString("d.init\n")
	fmt.Fprintf(&b, "d.add ServerAddresses * %s\n", dnsIP)
	fmt.Fprintf(&b, "d.add SupplementalMatchDomains * %s\n", strings.Join(domains, " "))
	b.WriteString("d.add SupplementalMatchDomainsNoSearch # 1\n")
	fmt.Fprintf(&b, "d.add SearchOrder # %d\n", darwinDNSSearchOrder)
	fmt.Fprintf(&b, "add %s temporary\n", scutilDNSKey)
	return b.String()
}

func (a *darwinDNSAttachment) Close() error {
	var err error
	a.closeOnce.Do(func() {
		a.mu.Lock()
		a.closed = true
		added := a.added
		a.added = false
		a.prevDomains = nil
		stdin := a.stdin
		cmd := a.cmd
		a.mu.Unlock()

		// Run remove/quit/Close in a goroutine so a wedged scutil stdin pipe
		// cannot block Close() past scutilCloseTimeout before Kill().
		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			if stdin == nil {
				return
			}
			if added {
				_, _ = io.WriteString(stdin, fmt.Sprintf("remove %s\n", scutilDNSKey))
			}
			_, _ = io.WriteString(stdin, "quit\n")
			_ = stdin.Close()
		}()

		timer := time.NewTimer(scutilCloseTimeout)
		defer timer.Stop()
		select {
		case err = <-a.done:
			select {
			case <-writeDone:
			case <-timer.C:
			}
		case <-timer.C:
			if cmd != nil && cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			killTimer := time.NewTimer(scutilKillWait)
			defer killTimer.Stop()
			select {
			case err = <-a.done:
				select {
				case <-writeDone:
				case <-killTimer.C:
				}
			case <-killTimer.C:
				err = errors.New("timed out waiting for scutil exit after kill")
			}
		}
	})
	return err
}

func sweepLegacyResolvers(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		raw, readErr := os.ReadFile(path) // #nosec G304 -- fixed /etc/resolver directory owned by OS
		if readErr != nil {
			continue
		}
		if strings.Contains(string(raw), legacyResolverMarker) {
			_ = os.Remove(path)
		}
	}
}
