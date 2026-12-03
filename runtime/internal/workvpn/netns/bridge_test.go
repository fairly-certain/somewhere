package netns

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tempBridgeSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sw-netns-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "dial-bridge.sock")
}

func startTestBridge(
	t *testing.T,
	ctx context.Context,
	dial func(context.Context, string, string) (net.Conn, error),
) (string, <-chan error) {
	t.Helper()
	sock := tempBridgeSocket(t)
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- ServeBridgeOn(ctx, ln, sock, dial)
	}()
	return sock, serveErr
}

func TestBridgeTCPRelayAndFailClosedError(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var lc net.ListenConfig
	echoLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		conn, acceptErr := echoLn.Accept()
		if acceptErr == nil {
			defer func() { _ = conn.Close() }()
			_, _ = io.Copy(conn, conn)
		}
	}()

	sock, serveErr := startTestBridge(t, ctx, func(dctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "blocked.invalid:443" {
			return nil, errors.New("tunnel disconnected (kill-switch active)")
		}
		var d net.Dialer
		return d.DialContext(dctx, network, addr)
	})

	// 1. TCP echo relay across bridge succeeds.
	conn, err := DialViaBridge(ctx, sock, "tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("DialViaBridge tcp: %v", err)
	}
	if _, err := conn.Write([]byte("hello-netns")); err != nil {
		t.Fatal(err)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(got) != "hello-netns" {
		t.Fatalf("got %q err=%v", string(got), err)
	}

	// 2. Fail-closed error propagates cleanly without leaking onto host NIC.
	if _, err := DialViaBridge(ctx, sock, "tcp", "blocked.invalid:443"); err == nil || !strings.Contains(err.Error(), "kill-switch active") {
		t.Fatalf("expected kill-switch error, got %v", err)
	}

	// 3. Disallowed network (e.g. unix) is rejected.
	if _, err := DialViaBridge(ctx, sock, "unix", "/tmp/evil.sock"); err == nil {
		t.Fatal("expected unsupported network error for unix")
	}

	cancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("ServeBridge shutdown err: %v", err)
	}
}

func TestBridgeUDPDNSRelay(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 2048)
		n, addr, readErr := pc.ReadFrom(buf)
		if readErr == nil {
			_, _ = pc.WriteTo(append([]byte("resp:"), buf[:n]...), addr)
		}
	}()

	sock, _ := startTestBridge(t, ctx, nil)

	conn, err := DialViaBridge(ctx, sock, "udp4", pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("DialViaBridge udp4: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write([]byte("dns-query")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 64)
	n, err := conn.Read(reply)
	if err != nil {
		t.Fatal(err)
	}
	if string(reply[:n]) != "resp:dns-query" {
		t.Fatalf("got %q, want resp:dns-query", string(reply[:n]))
	}
}
