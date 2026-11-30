package guestcontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"
)

// Proxy binds the first request to the selected guest before forwarding it.
// The guest agent checks ExpectedBootID before acknowledging or executing it.
// Neither command arguments nor stream payloads are logged or persisted here.
// It owns both connections, including blocked reads, until forwarding ends.
//
// It accepts protocol 1 "exec" and "ping" requests and protocol 2 "session"
// requests. After the guest's readiness frame, an exec or a session is copied
// byte for byte in both directions; the proxy never reads a session's
// multiplexed frames. A guest that does not serve protocol 2 refuses the
// session, and the client receives the unsupported failure and falls back.
func Proxy(ctx context.Context, client, guest net.Conn, bootID, defaultUser string) error {
	defer func() { _ = client.Close(); _ = guest.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = guest.Close(); _ = client.Close() })
	defer stop()
	if bootID == "" || defaultUser == "" {
		return errors.New("guest proxy requires a boot identity and guest account")
	}
	deadline := time.Now().Add(5 * time.Second)
	if err := errors.Join(client.SetDeadline(deadline), guest.SetDeadline(deadline)); err != nil {
		return err
	}
	fail := func(message string) error {
		_ = (&framedWriter{writer: client}).frame(frameFailure, []byte(message))
		return errors.New(message)
	}
	kind, data, err := readFrame(client)
	if err != nil || kind != frameRequest {
		return fail("invalid guest request")
	}
	var request Request
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil {
		return fail("invalid guest request")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return fail("expected one guest request")
	}
	if !proxiedMethod(request) {
		return fail(unsupportedFailure)
	}
	request.ExpectedBootID = bootID
	if request.Protocol == SessionProtocolVersion {
		if request.User != "" && request.User != defaultUser {
			return fail("guest session account differs from the machine's guest account")
		}
		request.User = defaultUser
	} else if request.User == "" {
		request.User = defaultUser
	}
	if err := (&framedWriter{writer: guest}).object(frameRequest, request); err != nil {
		return fail("guest request could not be delivered")
	}
	kind, data, err = readFrame(guest)
	if err != nil {
		return fail("guest control handshake failed")
	}
	if kind == frameFailure {
		if request.Protocol == SessionProtocolVersion && string(data) == unsupportedFailure {
			return fail(unsupportedFailure)
		}
		return fail("guest rejected the boot-bound request; check its agent and boot identity")
	}
	var ready Ready
	if kind != frameReady || json.Unmarshal(data, &ready) != nil || ready.Protocol != request.Protocol || ready.BootID != bootID || ready.Version == "" {
		return fail("guest control identity or protocol differs")
	}
	if err := (&framedWriter{writer: client}).object(frameReady, ready); err != nil {
		return err
	}
	if request.Method == "ping" {
		return nil
	}
	if err := errors.Join(client.SetDeadline(time.Time{}), guest.SetDeadline(time.Time{})); err != nil {
		return err
	}
	finished := make(chan error, 2)
	go func() { _, err := io.CopyBuffer(guest, client, make([]byte, 32<<10)); finished <- err }()
	go func() { _, err := io.CopyBuffer(client, guest, make([]byte, 32<<10)); finished <- err }()
	first := <-finished
	_ = guest.Close()
	_ = client.Close()
	second := <-finished
	return errors.Join(first, second, ctx.Err())
}

// proxiedMethod reports whether the proxy forwards request: protocol 1 exec
// or ping, or a protocol 2 session, which carries no command of its own.
func proxiedMethod(request Request) bool {
	switch request.Protocol {
	case ProtocolVersion:
		return request.Method == "exec" || request.Method == "ping"
	case SessionProtocolVersion:
		return request.Method == SessionMethod && len(request.Argv) == 0 && request.Terminal == nil && request.Directory == ""
	default:
		return false
	}
}
