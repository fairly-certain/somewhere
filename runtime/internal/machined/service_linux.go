package machined

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// CheckHostMountNamespace protects storage mounts from a service-local lifetime.
// The root entry point calls this before opening the registry or its socket.
// Mount propagation is not enough: the manager and independent VM units must
// observe the same host mounts after a manager restart.
func CheckHostMountNamespace() error {
	self, err := os.Stat("/proc/self/ns/mnt")
	if err != nil {
		return fmt.Errorf("inspect runtime mount namespace: %w", err)
	}
	host, err := os.Stat("/proc/1/ns/mnt")
	if err != nil {
		return fmt.Errorf("inspect host mount namespace: %w", err)
	}
	if !os.SameFile(self, host) {
		return errors.New("the Forge host runtime must share PID 1's mount namespace; remove mount namespacing from sw-machined.service")
	}
	return nil
}

// Serve owns the registry and a group-protected Unix socket until ctx ends.
// The system service entry point checks root and resolves the admin group.
func Serve(ctx context.Context, options Options) error {
	logger := newRuntimeLogger(os.Stderr)
	registry, err := OpenRegistry(ctx, options.StateDir)
	if err != nil {
		logger.Error("runtime registry unavailable", slog.String("state_dir", options.StateDir), slog.Any("error", err))
		return err
	}
	registry.logger = logger
	defer func() { _ = registry.Close() }()
	if err := registry.RecoverStorage(ctx); err != nil {
		logger.Error("storage recovery failed", slog.Any("error", err))
		return err
	}
	if err := registry.RecoverDiskPreparations(ctx); err != nil {
		logger.Error("disk preparation recovery failed", slog.Any("error", err))
		return err
	}
	listener, err := listenRuntime(ctx, options.Socket, options.GroupID)
	if err != nil {
		logger.Error("runtime socket unavailable", slog.String("socket", options.Socket), slog.Any("error", err))
		return err
	}
	defer func() { _ = listener.Close() }()
	logger.Info("runtime serving", slog.String("socket", options.Socket), slog.Int("protocol", ProtocolVersion), slog.Int("registry_schema", registryVersion))
	defer logger.Info("runtime stopped")
	var handlers sync.WaitGroup
	var handlerMu sync.Mutex
	closing := false
	handler := runtimeHandler(registry)
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			handlerMu.Lock()
			if closing {
				handlerMu.Unlock()
				http.Error(w, "runtime is stopping", http.StatusServiceUnavailable)
				return
			}
			handlers.Add(1)
			handlerMu.Unlock()
			defer handlers.Done()
			handler.ServeHTTP(w, request)
		}), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 8192,
		BaseContext:    func(net.Listener) context.Context { return ctx },
		ConnContext: func(ctx context.Context, connection net.Conn) context.Context {
			peer, err := peerUID(connection)
			if err != nil {
				return ctx
			}
			return context.WithValue(ctx, peerKey{}, peer)
		},
	}
	supervisorCtx, stopSupervisor := context.WithCancel(ctx)
	var supervisor sync.WaitGroup
	supervisor.Go(func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			_ = registry.ReconcileLaunches(supervisorCtx)
			_ = registry.SyncBrokerRelays(supervisorCtx)
			select {
			case <-supervisorCtx.Done():
				return
			case <-ticker.C:
			}
		}
	})
	done := make(chan struct{})
	var shutdown sync.WaitGroup
	shutdown.Go(func() {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = server.Shutdown(shutdownCtx)
		case <-done:
		}
	})
	err = server.Serve(listener)
	close(done)
	shutdown.Wait()
	stopSupervisor()
	handlerMu.Lock()
	closing = true
	handlerMu.Unlock()
	_ = server.Close()
	supervisor.Wait()
	registry.closeBrokerRelays()
	// Close interrupts any blocked network read. Keep registry ownership until
	// every admitted handler has completed its filesystem and journal cleanup.
	handlers.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func listenRuntime(ctx context.Context, socket string, groupID int) (*net.UnixListener, error) {
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || groupID < 0 {
		return nil, errors.New("runtime socket requires a clean absolute path and an administration group")
	}
	directory := filepath.Dir(socket)
	err := os.Mkdir(directory, 0o750)
	if err == nil {
		if err := os.Chown(directory, os.Geteuid(), groupID); err != nil {
			return nil, err
		}
		if err := os.Chmod(directory, 0o750); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if err := unix.Lstat(directory, &stat); err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o750 || int(stat.Uid) != os.Geteuid() || int(stat.Gid) != groupID {
		return nil, errors.New("runtime socket directory must be owned by the service, mode 0750, with the configured administration group")
	}
	if existing, err := os.Lstat(socket); err == nil {
		if existing.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("refusing to replace a non-socket at the runtime socket path")
		}
		connection, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", socket)
		if err == nil {
			_ = connection.Close()
			return nil, errors.New("runtime socket already has a live listener")
		}
		if !errors.Is(err, unix.ECONNREFUSED) {
			return nil, fmt.Errorf("cannot establish whether runtime socket is stale: %w", err)
		}
		if err := os.Remove(socket); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := errors.Join(os.Chown(socket, os.Geteuid(), groupID), os.Chmod(socket, 0o660)); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return listener, nil
}

func peerUID(connection net.Conn) (uint32, error) {
	peer, ok := connection.(*net.UnixConn)
	if !ok {
		return 0, errors.New("runtime connection is not a Unix socket")
	}
	raw, err := peer.SyscallConn()
	if err != nil {
		return 0, err
	}
	var credential *unix.Ucred
	var credentialErr error
	if err := raw.Control(func(fd uintptr) {
		credential, credentialErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credentialErr != nil {
		return 0, credentialErr
	}
	return credential.Uid, nil
}
