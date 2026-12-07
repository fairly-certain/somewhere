package guestcontrol

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func proxyAgentConnection(t *testing.T, bootID string) (net.Conn, <-chan error) {
	t.Helper()
	client, server := net.Pipe()
	agent, done := agentConnection(t)
	finished := make(chan error, 1)
	username := guestUser(t)
	go func() { finished <- Proxy(t.Context(), server, agent, bootID, username); <-done }()
	t.Cleanup(func() { _ = client.Close() })
	return client, finished
}

type notifyingOutput struct {
	bytes.Buffer
	ready chan struct{}
}

func (w *notifyingOutput) Write(data []byte) (int, error) {
	if w.ready != nil && bytes.Contains(data, []byte("ready\n")) {
		close(w.ready)
		w.ready = nil
	}
	return w.Buffer.Write(data)
}

func TestGuestProxyBindsBeforeExecutionAndPreservesDuplexStreams(t *testing.T) {
	t.Parallel()
	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	connection, finished := proxyAgentConnection(t, strings.TrimSpace(string(bootID)))
	input, writer := io.Pipe()
	defer func() { _ = input.Close(); _ = writer.Close() }()
	ready := make(chan struct{})
	stdout := &notifyingOutput{ready: ready}
	var stderr bytes.Buffer
	bytesIn := bytes.Repeat([]byte{0, 255, 128, '\n'}, maxFrame)
	directory := t.TempDir()
	argument := "spaces 'quotes' $(not-a-shell-command)"
	request := Request{Method: "exec", ExpectedBootID: "client-cannot-select-another-boot", Directory: directory, Argv: []string{"/bin/sh", "-c", `printf 'ready\n'; printf '%s\000%s\000%s\000' "$PWD" "$SELECTED" "$1"; cat; printf 'guest stderr\n' >&2; exit 9`, "fixture", argument}, Environment: map[string]string{"SELECTED": "value with spaces\n"}, SensitiveArgs: []int{4}, PublicEnv: []string{"SELECTED"}}
	result := make(chan error, 1)
	go func() {
		outcome, err := Execute(t.Context(), connection, request, Streams{Input: input, Output: stdout, Error: &stderr})
		if err == nil && (outcome.ExitCode != 9 || outcome.Ready.BootID != strings.TrimSpace(string(bootID))) {
			err = fmt.Errorf("changed exit or boot identity: %+v", outcome)
		}
		result <- err
	}()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("output waited for stdin EOF")
	}
	if _, err := writer.Write(bytesIn); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	want := append([]byte("ready\n"+directory+"\x00value with spaces\n\x00"+argument+"\x00"), bytesIn...)
	if !bytes.Equal(stdout.Bytes(), want) || stderr.String() != "guest stderr\n" {
		t.Fatalf("proxy changed streams: stdout bytes %d stderr %q", stdout.Len(), stderr.String())
	}
	_ = <-finished
}

func TestGuestProxyWrongRecordedBootCannotStartCommand(t *testing.T) {
	t.Parallel()
	connection, finished := proxyAgentConnection(t, "wrong-recorded-boot")
	marker := filepath.Join(t.TempDir(), "must-not-exist")
	_, err := Execute(t.Context(), connection, Request{Method: "exec", User: guestUser(t), Argv: []string{"/usr/bin/touch", marker}}, Streams{})
	if err == nil {
		t.Fatal("wrong recorded guest boot was accepted")
	}
	_ = <-finished
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("wrong guest executed a command: %v", err)
	}
}

func TestGuestProxyCancellationDrainsBothDirections(t *testing.T) {
	t.Parallel()
	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	agent, agentDone := agentConnection(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- Proxy(ctx, server, agent, strings.TrimSpace(string(bootID)), guestUser(t)) }()
	ready := make(chan struct{})
	stdout := &notifyingOutput{ready: ready}
	execution := make(chan error, 1)
	go func() {
		_, err := Execute(t.Context(), client, Request{Method: "exec", Argv: []string{"/bin/sh", "-c", "printf 'ready\\n'; exec /bin/sleep 30"}}, Streams{Output: stdout})
		execution <- err
	}()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("proxy command did not become ready")
	}
	cancel()
	select {
	case _ = <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("proxy leaked a blocked stream")
	}
	select {
	case <-agentDone:
	case <-time.After(3 * time.Second):
		t.Fatal("guest foreground command survived disconnect")
	}
	if err := <-execution; err == nil {
		t.Fatal("cancelled execution reported a valid exit")
	}
}
