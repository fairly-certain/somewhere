package guestcontrol

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// fakeGuest answers the first request frame with reply, records the request
// it received, and then echoes every later byte, as a protocol 2 session's
// multiplexed frames would travel.
type fakeGuest struct {
	request chan []byte
	done    chan struct{}
}

func startFakeGuest(t *testing.T, kind byte, reply []byte) (net.Conn, *fakeGuest) {
	t.Helper()
	host, guest := net.Pipe()
	fake := &fakeGuest{request: make(chan []byte, 1), done: make(chan struct{})}
	go func() {
		defer close(fake.done)
		defer func() { _ = guest.Close() }()
		frameKind, data, err := readFrame(guest)
		if err != nil || frameKind != frameRequest {
			return
		}
		fake.request <- data
		if (&framedWriter{writer: guest}).frame(kind, reply) != nil || kind != frameReady {
			return
		}
		_, _ = io.Copy(guest, guest)
	}()
	t.Cleanup(func() { _ = host.Close() })
	return host, fake
}

func readBootID(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func readyBytes(t *testing.T, ready Ready) []byte {
	t.Helper()
	data, err := json.Marshal(ready)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// proxySession runs Proxy between a pipe the test holds and guest, sends
// request and returns the client side and the first frame it received.
func proxySession(t *testing.T, guest net.Conn, bootID string, request []byte) (net.Conn, byte, []byte, <-chan error) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	finished := make(chan error, 1)
	go func() { finished <- Proxy(t.Context(), server, guest, bootID, "dev") }()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := (&framedWriter{writer: client}).frame(frameRequest, request); err != nil {
		t.Fatal(err)
	}
	kind, data, err := readFrame(client)
	if err != nil {
		t.Fatal(err)
	}
	return client, kind, data, finished
}

func TestGuestProxySessionBindsBootForwardsCapabilitiesAndStreamsFrames(t *testing.T) {
	t.Parallel()
	capabilities := []string{"exec", "ping", "fs.read", "fs.patch", "fs.search", "fs.stat", "fs.list", "exec.warm"}
	guest, fake := startFakeGuest(t, frameReady, readyBytes(t, Ready{Protocol: 2, Version: "rust-test", BootID: "boot-a", Capabilities: capabilities}))
	client, kind, data, finished := proxySession(t, guest, "boot-a", []byte(`{"protocol":2,"method":"session","expected_boot_id":"client-choice"}`))
	if kind != frameReady {
		t.Fatalf("session was refused: %q", data)
	}
	var ready Ready
	if err := json.Unmarshal(data, &ready); err != nil {
		t.Fatal(err)
	}
	if ready.Protocol != 2 || ready.BootID != "boot-a" || strings.Join(ready.Capabilities, ",") != strings.Join(capabilities, ",") {
		t.Fatalf("proxy changed readiness: %+v", ready)
	}
	var forwarded Request
	if err := json.Unmarshal(<-fake.request, &forwarded); err != nil {
		t.Fatal(err)
	}
	if forwarded.ExpectedBootID != "boot-a" || forwarded.User != "dev" || forwarded.Method != SessionMethod || forwarded.Protocol != 2 {
		t.Fatalf("proxy forwarded an unbound session: %+v", forwarded)
	}
	// Multiplexed frames of two streams, the second over several reads,
	// travel unchanged after the handshake deadline has been cleared.
	if err := client.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	frames := append([]byte{0, 0, 0, 1, 1, 0, 0, 0, 2, '{', '}'}, append([]byte{0, 0, 0, 3, 0x81, 0, 1, 0, 0}, bytes.Repeat([]byte{0, 255}, 1<<15)...)...)
	go func() { _, _ = client.Write(frames) }()
	echoed := make([]byte, len(frames))
	if _, err := io.ReadFull(client, echoed); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(echoed, frames) {
		t.Fatal("proxy changed multiplexed session frames")
	}
	_ = client.Close()
	select {
	case _ = <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("session proxy outlived its client")
	}
	<-fake.done
}

func TestGuestProxySessionRefusesAnotherBootOrProtocol(t *testing.T) {
	t.Parallel()
	for name, ready := range map[string]Ready{
		"boot":     {Protocol: 2, Version: "rust-test", BootID: "boot-b"},
		"protocol": {Protocol: 1, Version: "rust-test", BootID: "boot-a"},
		"version":  {Protocol: 2, BootID: "boot-a"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			guest, fake := startFakeGuest(t, frameReady, readyBytes(t, ready))
			_, kind, data, finished := proxySession(t, guest, "boot-a", []byte(`{"protocol":2,"method":"session"}`))
			if kind != frameFailure || string(data) != "guest control identity or protocol differs" {
				t.Fatalf("proxy accepted %s: %d %q", name, kind, data)
			}
			if err := <-finished; err == nil {
				t.Fatal("proxy reported success")
			}
			<-fake.done
		})
	}
}

func TestGuestProxySessionForwardsAVersionOneRefusalForFallback(t *testing.T) {
	t.Parallel()
	bootID := strings.TrimSpace(readBootID(t))
	agent, done := agentConnection(t)
	_, kind, data, finished := proxySession(t, agent, bootID, []byte(`{"protocol":2,"method":"session"}`))
	if kind != frameFailure || string(data) != unsupportedFailure {
		t.Fatalf("a version 1 guest's refusal was not forwarded: %d %q", kind, data)
	}
	if err := <-finished; err == nil {
		t.Fatal("proxy reported success")
	}
	<-done
	// The same guest still serves protocol 1 on its next connection.
	agent, done = agentConnection(t)
	_, kind, data, finished = proxySession(t, agent, bootID, []byte(`{"protocol":1,"method":"ping"}`))
	if kind != frameReady {
		t.Fatalf("fallback ping refused: %q", data)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	<-done
}

func TestGuestProxySessionOtherRefusalsStayGeneric(t *testing.T) {
	t.Parallel()
	guest, fake := startFakeGuest(t, frameFailure, []byte("guest boot identity differs from the requested machine"))
	_, kind, data, finished := proxySession(t, guest, "boot-a", []byte(`{"protocol":2,"method":"session"}`))
	if kind != frameFailure || string(data) != "guest rejected the boot-bound request; check its agent and boot identity" {
		t.Fatalf("proxy forwarded guest text: %q", data)
	}
	_ = <-finished
	<-fake.done
}

func TestGuestProxyRefusesMismatchedProtocolAndMethodWithoutDialling(t *testing.T) {
	t.Parallel()
	for _, request := range []string{
		`{"protocol":2,"method":"exec","argv":["/bin/true"]}`,
		`{"protocol":1,"method":"session"}`,
		`{"protocol":2,"method":"session","argv":["/bin/true"]}`,
		`{"protocol":2,"method":"session","terminal":{"rows":1,"columns":1}}`,
		`{"protocol":3,"method":"session"}`,
	} {
		guest, fake := startFakeGuest(t, frameReady, readyBytes(t, Ready{Protocol: 2, Version: "v", BootID: "boot-a"}))
		_, kind, data, finished := proxySession(t, guest, "boot-a", []byte(request))
		if kind != frameFailure || string(data) != unsupportedFailure {
			t.Fatalf("%s: %d %q", request, kind, data)
		}
		_ = <-finished
		<-fake.done
		select {
		case forwarded := <-fake.request:
			t.Fatalf("%s reached the guest: %q", request, forwarded)
		default:
		}
	}
}

func TestGuestProxyVersionOneBytesAreUnchanged(t *testing.T) {
	t.Parallel()
	readyJSON := []byte(`{"protocol":1,"version":"go-test","boot_id":"boot-a","capabilities":["process-dumps-disabled-v1"]}`)
	guest, fake := startFakeGuest(t, frameReady, readyJSON)
	client, kind, data, finished := proxySession(t, guest, "boot-a", []byte(`{"protocol":1,"method":"exec","argv":["/bin/cat"]}`))
	if kind != frameReady || !bytes.Equal(data, readyJSON) {
		t.Fatalf("proxy changed the version 1 readiness frame: %q", data)
	}
	forwarded := <-fake.request
	want := `{"expected_boot_id":"boot-a","protocol":1,"method":"exec","user":"dev","argv":["/bin/cat"]}`
	if string(forwarded) != want {
		t.Fatalf("proxy changed the version 1 request:\n got %s\nwant %s", forwarded, want)
	}
	payload := append([]byte{frameInput, 0, 0, 0, 3, 0, 255, '\n'}, frameInputEnd, 0, 0, 0, 0)
	go func() { _, _ = client.Write(payload) }()
	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(client, echoed); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatal("proxy changed version 1 stream bytes")
	}
	_ = client.Close()
	_ = <-finished
	<-fake.done
}

func TestGuestProxySessionEnforcesDefaultGuestAccount(t *testing.T) {
	t.Parallel()
	for _, user := range []string{"root", "other"} {
		t.Run("refuses_"+user, func(t *testing.T) {
			t.Parallel()
			guest, fake := startFakeGuest(t, frameReady, readyBytes(t, Ready{Protocol: 2, Version: "rust-test", BootID: "boot-a"}))
			req := []byte(`{"protocol":2,"method":"session","user":"` + user + `"}`)
			_, kind, data, finished := proxySession(t, guest, "boot-a", req)
			if kind != frameFailure || string(data) != "guest session account differs from the machine's guest account" {
				t.Fatalf("proxy accepted mismatched user %q: %d %q", user, kind, data)
			}
			if err := <-finished; err == nil {
				t.Fatal("proxy reported success")
			}
			<-fake.done
			select {
			case forwarded := <-fake.request:
				t.Fatalf("mismatched user %q reached guest: %q", user, forwarded)
			default:
			}
		})
	}
	t.Run("accepts_matching_user", func(t *testing.T) {
		t.Parallel()
		guest, fake := startFakeGuest(t, frameReady, readyBytes(t, Ready{Protocol: 2, Version: "rust-test", BootID: "boot-a"}))
		client, kind, _, finished := proxySession(t, guest, "boot-a", []byte(`{"protocol":2,"method":"session","user":"dev"}`))
		if kind != frameReady {
			t.Fatalf("matching user was refused: %d", kind)
		}
		var forwarded Request
		if err := json.Unmarshal(<-fake.request, &forwarded); err != nil {
			t.Fatal(err)
		}
		if forwarded.User != "dev" {
			t.Fatalf("forwarded user = %q, want dev", forwarded.User)
		}
		_ = client.Close()
		_ = <-finished
		<-fake.done
	})
}
