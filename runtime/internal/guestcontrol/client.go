package guestcontrol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// Dial connects to Firecracker's host-owned vsock Unix socket. Its CONNECT
// exchange is separate from the versioned guest-agent readiness handshake.
func Dial(ctx context.Context, socket string) (net.Conn, error) {
	connection, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	return ConnectVSock(ctx, connection)
}

// ConnectVSock performs Firecracker's CONNECT exchange on an already verified
// Unix connection. It closes the connection on failure. The runtime uses this
// after checking the peer against the independently supervised VMM process.
func ConnectVSock(ctx context.Context, connection net.Conn) (net.Conn, error) {
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	deadline := time.Now().Add(5 * time.Second)
	if requested, ok := ctx.Deadline(); ok && requested.Before(deadline) {
		deadline = requested
	}
	if err := connection.SetDeadline(deadline); err != nil {
		_ = connection.Close()
		return nil, err
	}
	if _, err := fmt.Fprintf(connection, "CONNECT %d\n", Port); err != nil {
		_ = connection.Close()
		return nil, err
	}
	ack := make([]byte, 0, 64)
	for len(ack) < 64 {
		var next [1]byte
		if _, err := io.ReadFull(connection, next[:]); err != nil {
			_ = connection.Close()
			return nil, fmt.Errorf("vsock handshake: %w", err)
		}
		ack = append(ack, next[0])
		if next[0] == '\n' {
			break
		}
	}
	fields := strings.Fields(string(ack))
	if len(fields) != 2 || fields[0] != "OK" || ack[len(ack)-1] != '\n' {
		_ = connection.Close()
		return nil, errors.New("invalid Firecracker vsock acknowledgement")
	}
	if port, err := strconv.ParseUint(fields[1], 10, 32); err != nil || port == 0 {
		_ = connection.Close()
		return nil, errors.New("invalid Firecracker vsock source port")
	}
	if err := errors.Join(ctx.Err(), connection.SetDeadline(time.Time{})); err != nil {
		_ = connection.Close()
		return nil, err
	}
	return connection, nil
}

// Execute owns connection until completion. A nonzero guest exit is a Result,
// while protocol errors and lost connections return errors. A readiness probe
// uses Method "ping" and never starts a command or changes guest state.
func Execute(ctx context.Context, connection net.Conn, request Request, streams Streams) (Result, error) {
	defer func() { _ = connection.Close() }()
	opCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(opCtx, func() { _ = connection.Close() })
	defer stop()
	request.Protocol = ProtocolVersion
	if err := connection.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return Result{}, err
	}
	frames := &framedWriter{writer: connection}
	if err := frames.object(frameRequest, request); err != nil {
		return Result{}, err
	}
	kind, data, err := readFrame(connection)
	if err != nil {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		return Result{}, err
	}
	if kind == frameFailure {
		return Result{}, fmt.Errorf("guest control: %s", data)
	}
	var result Result
	if kind != frameReady || json.Unmarshal(data, &result.Ready) != nil || result.Ready.Protocol != ProtocolVersion || result.Ready.BootID == "" || result.Ready.Version == "" {
		return Result{}, errors.New("guest control readiness or protocol mismatch")
	}
	if streams.OnReady != nil {
		if err := streams.OnReady(result.Ready); err != nil {
			return Result{}, err
		}
	}
	if request.Method == "ping" {
		return result, nil
	}
	if err := connection.SetDeadline(time.Time{}); err != nil {
		return Result{}, err
	}
	if streams.Output == nil {
		streams.Output = io.Discard
	}
	if streams.Error == nil {
		streams.Error = io.Discard
	}
	inputErrors := make(chan error, 1)
	fail := func(err error) {
		select {
		case inputErrors <- err:
		default:
		}
		cancel()
	}
	go sendInput(opCtx, frames, streams, fail)
	for {
		kind, data, err := readFrame(connection)
		if err != nil {
			if ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			select {
			case inputErr := <-inputErrors:
				return Result{}, fmt.Errorf("send guest command input: %w", inputErr)
			default:
			}
			return Result{}, fmt.Errorf("guest command connection lost before exit status: %w", err)
		}
		switch kind {
		case frameOutput:
			_, err = streams.Output.Write(data)
		case frameErrorOutput:
			_, err = streams.Error.Write(data)
		case frameExit:
			if err := json.Unmarshal(data, &result.ExitCode); err != nil || result.ExitCode < 0 || result.ExitCode > 255 {
				return Result{}, errors.New("invalid guest exit status")
			}
			return result, nil
		case frameFailure:
			return Result{}, fmt.Errorf("guest control: %s", data)
		default:
			return Result{}, errors.New("unexpected guest control frame")
		}
		if err != nil {
			return Result{}, err
		}
	}
}

func sendInput(ctx context.Context, frames *framedWriter, streams Streams, fail func(error)) {
	if streams.Controls != nil {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case control, ok := <-streams.Controls:
					if !ok {
						return
					}
					if control.Window != nil {
						if err := frames.object(frameResize, control.Window); err != nil {
							fail(err)
							return
						}
					}
					if control.Signal != "" {
						if err := frames.frame(frameSignal, []byte(control.Signal)); err != nil {
							fail(err)
							return
						}
					}
				}
			}
		}()
	}
	if streams.Input != nil {
		if _, err := io.Copy(streamWriter{frames: frames, kind: frameInput}, streams.Input); err != nil {
			fail(err)
			return
		}
	}
	if err := frames.frame(frameInputEnd, nil); err != nil {
		fail(err)
	}
}
