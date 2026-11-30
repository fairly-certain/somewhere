package native

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/helper"
)

type flushTestRunner struct {
	runner.Runner
	mu       sync.Mutex
	commands []string
}

func (r *flushTestRunner) Run(_ context.Context, cmd runner.Command) (runner.Result, error) {
	r.mu.Lock()
	r.commands = append(r.commands, strings.TrimSpace(cmd.Name+" "+strings.Join(cmd.Args, " ")))
	r.mu.Unlock()
	return runner.Result{}, nil
}

func TestFlushHostDNSCacheUsesRootHelperOnDarwin(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-specific root helper mDNSResponder flush test")
	}
	dir, err := os.MkdirTemp("/tmp", "hflush-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	openvpn := filepath.Join(dir, "openvpn")
	profile := filepath.Join(dir, "client.conf")
	if err := os.WriteFile(openvpn, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profile, []byte("client\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "h.sock")
	rec := &flushTestRunner{}
	srv := &helper.Server{
		Config: helper.Config{
			OpenVPN:    openvpn,
			Profile:    profile,
			Routes:     []string{"192.0.2.0/24"},
			ClientUID:  os.Getuid(),
			Socket:     sock,
			Management: filepath.Join(dir, "m.sock"),
		},
		Run: rec,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()

	// Wait until the socket accepts status calls.
	deadline := time.Now().Add(5 * time.Second)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := helper.Call(ctx, sock, helper.CommandStatus); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("helper socket did not become ready within 5s")
		}
		select {
		case err := <-done:
			t.Fatalf("helper exited before becoming ready: %v", err)
		case <-ticker.C:
		}
	}

	flushHostDNSCacheWithHelper(ctx, sock)

	rec.mu.Lock()
	got := strings.Join(rec.commands, "\n")
	rec.mu.Unlock()
	if !strings.Contains(got, "/usr/bin/killall -HUP mDNSResponder") {
		t.Fatalf("expected helper to run killall -HUP mDNSResponder, got:\n%s", got)
	}
	cancel()
	<-done
}
