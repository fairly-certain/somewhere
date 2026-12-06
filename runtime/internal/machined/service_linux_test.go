package machined

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The child exercises the actual daemon owner, Unix transport and SQLite WAL.
// The parent kills it after a committed response, without graceful shutdown.
func TestRuntimeProcess(t *testing.T) {
	if os.Getenv("SOMEWHERE_RUNTIME_TEST_PROCESS") != "1" {
		t.Skip("runtime process helper")
	}
	directory := os.Getenv("SOMEWHERE_RUNTIME_TEST_DIRECTORY")
	if err := Serve(t.Context(), Options{StateDir: filepath.Join(directory, "state"), Socket: filepath.Join(directory, "run", "api.sock"), GroupID: os.Getgid()}); err != nil {
		t.Fatal(err)
	}
}

func startRuntimeProcess(t *testing.T, directory string) (*Client, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRuntimeProcess$")
	command.Env = append(os.Environ(), "SOMEWHERE_RUNTIME_TEST_PROCESS=1", "SOMEWHERE_RUNTIME_TEST_DIRECTORY="+directory)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan struct{})
	var processErr error
	go func() {
		processErr = command.Wait()
		close(done)
	}()
	var kill sync.Once
	stop := func() {
		kill.Do(func() {
			_ = command.Process.Kill()
			<-done
			cancel()
		})
	}
	t.Cleanup(stop)
	client := NewClient(filepath.Join(directory, "run", "api.sock"))
	t.Cleanup(client.Close)
	readyCtx, readyCancel := context.WithTimeout(ctx, 15*time.Second)
	defer readyCancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := client.Status(readyCtx); err == nil {
			return client, stop
		}
		select {
		case <-done:
			t.Fatalf("runtime exited before readiness: %v, %s", processErr, stderr.String())
		case <-readyCtx.Done():
			t.Fatalf("runtime did not become ready: %v", readyCtx.Err())
		case <-ticker.C:
		}
	}
}

func TestRuntimeRejectsBadRequests(t *testing.T) {
	t.Parallel()
	client, _ := startRuntimeProcess(t, t.TempDir())
	for _, test := range []struct {
		name, method, path, protocol, origin, body string
		status                                     int
	}{
		{name: "protocol", method: http.MethodGet, path: "/v1/status", protocol: "999", status: http.StatusUpgradeRequired},
		{name: "browser-origin", method: http.MethodGet, path: "/v1/status", protocol: "1", origin: "https://example.org", status: http.StatusForbidden},
		{name: "unknown-fields", method: http.MethodPost, path: "/v1/machines/create", protocol: "1", body: `{"stage":"retired"}`, status: http.StatusBadRequest},
		{name: "oversized", method: http.MethodPost, path: "/v1/machines/create", protocol: "1", body: `{"request_id":"` + strings.Repeat("x", maxMessageSize) + `"}`, status: http.StatusBadRequest},
	} {
		var bodyReader io.Reader
		if test.body != "" {
			bodyReader = strings.NewReader(test.body)
		}
		request, err := http.NewRequestWithContext(t.Context(), test.method, "http://forge"+test.path, bodyReader)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set(protocolHeader, test.protocol)
		request.Header.Set("Origin", test.origin)
		response, err := client.http.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if response.StatusCode != test.status {
			t.Fatalf("%s got %d, want %d: %s", test.name, response.StatusCode, test.status, data)
		}
	}
	// A future accidental TCP listener must not authenticate a request merely
	// because the caller knows the protocol header.
	request := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	request.Header.Set(protocolHeader, "1")
	recorder := httptest.NewRecorder()
	runtimeHandler(nil).ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("request without Unix peer credentials got %d", recorder.Code)
	}
}

func TestRegistryRefusesUnsafePathsAndNewerSchemas(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"public-directory", "directory-symlink", "database-symlink", "future-schema"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			directory := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "public-directory":
				if err := os.Chmod(directory, 0o755); err != nil {
					t.Fatal(err)
				}
			case "directory-symlink":
				link := directory + "-link"
				if err := os.Symlink(directory, link); err != nil {
					t.Fatal(err)
				}
				directory = link
			case "database-symlink":
				if err := os.Symlink(filepath.Join(t.TempDir(), "unrelated"), filepath.Join(directory, "runtime.db")); err != nil {
					t.Fatal(err)
				}
			case "future-schema":
				registry, err := OpenRegistry(t.Context(), directory)
				if err != nil {
					t.Fatal(err)
				}
				_, err = registry.db.ExecContext(t.Context(), "PRAGMA user_version=999")
				if closeErr := registry.Close(); errors.Join(err, closeErr) != nil {
					t.Fatal(errors.Join(err, closeErr))
				}
			}
			registry, err := OpenRegistry(t.Context(), directory)
			if err == nil {
				_ = registry.Close()
				t.Fatal("runtime accepted unsafe or incompatible state")
			}
		})
	}
}

// The real Unix/HTTP protocol with a supplied registry keeps host effects
// separate from acknowledgement, peer identity and deadline handling.
func registryTestClient(t *testing.T, registry *Registry) *Client {
	t.Helper()
	client, _ := registryTestServer(t, registry)
	return client
}

func registryTestServer(t *testing.T, registry *Registry) (*Client, func()) {
	t.Helper()
	directory, err := os.MkdirTemp("", "forge-test-api-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	socket := filepath.Join(directory, "api.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: socket})
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: runtimeHandler(registry), ReadHeaderTimeout: time.Second,
		ConnContext: func(ctx context.Context, connection net.Conn) context.Context {
			uid, err := peerUID(connection)
			if err != nil {
				return ctx
			}
			return context.WithValue(ctx, peerKey{}, uid)
		}}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = server.Close()
			if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("test Unix server: %v", err)
			}
		})
	}
	t.Cleanup(stop)
	client := NewClient(socket)
	t.Cleanup(client.Close)
	return client, stop
}
