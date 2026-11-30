// Command forge-testcloud is a small HTTPS test cloud (provider-kinds-k3.md, decision 11):
// machines with stopped and running states, created, deleted, started and stopped, a command
// run in a machine's directory, captures, restores and retired captures. Every write takes an
// Idempotency-Key, and GET /v1/operations/{key} answers the write's record, or 404 with the
// promise that keys are kept 24 hours. Its state is files, so a restart keeps it.
//
// It serves on 127.0.0.1 with a certificate from a root it writes, and requires a bearer token
// it writes at its first start. API.md beside this file is its reference.
//
//	forge-testcloud --dir <directory> [--addr 127.0.0.1:0]
//
// The directory holds ca.pem, the root a client trusts; token, the bearer token; address, the
// host and port it listens on; and state.json.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "sw-testcloud:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("sw-testcloud", flag.ContinueOnError)
	dir := flags.String("dir", "", "the directory that holds the cloud's root, token, address and state")
	addr := flags.String("addr", "127.0.0.1:0", "where to listen; a port of 0 chooses one")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("--dir is required")
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	certificate, err := ensureTLS(*dir)
	if err != nil {
		return fmt.Errorf("the certificates: %w", err)
	}
	token, err := ensureToken(*dir)
	if err != nil {
		return fmt.Errorf("the token: %w", err)
	}
	cloud, err := openCloud(filepath.Join(*dir, "state.json"), filepath.Join(*dir, "machines"), token)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var listening net.ListenConfig
	listener, err := listening.Listen(ctx, "tcp", *addr)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*dir, "address"), []byte(listener.Addr().String()+"\n"), 0o600); err != nil { //nolint:forbidigo // debt(files): the gate polls this address file and can read it half-written
		return err
	}
	server := &http.Server{
		Handler:           cloud.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         certificate,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	_, _ = fmt.Fprintf(os.Stderr, "sw-testcloud: serving https://%s\n", listener.Addr())
	if err := server.ServeTLS(listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
