// Package guestcontrol carries bounded, binary-safe command streams between
// a Forge host runtime and its systemd-managed guest agent. It has no logger.
package guestcontrol

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"sync"
)

const (
	NoCoreCapability = "process-dumps-disabled-v1"
	ProtocolVersion  = 1
	Port             = 1024
	maxFrame         = 64 << 10
	frameRequest     = 1
	frameInput       = 2
	frameInputEnd    = 3
	frameOutput      = 4
	frameErrorOutput = 5
	frameExit        = 6
	frameReady       = 7
	frameFailure     = 8
	frameResize      = 9
	frameSignal      = 10
)

const (
	// SessionProtocolVersion is protocol version 2: a "session" request opens
	// one persistent connection that multiplexes typed workspace calls. This
	// package forwards it without reading its multiplexed frames.
	SessionProtocolVersion = 2
	SessionMethod          = "session"
	// unsupportedFailure is the text both guest agents send when they do not
	// serve a request's protocol or method. A host client reads it as the
	// signal to fall back to protocol 1.
	unsupportedFailure = "unsupported guest protocol or method"
)

type Window struct {
	Rows    uint16 `json:"rows"`
	Columns uint16 `json:"columns"`
}

type Request struct {
	ExpectedBootID string            `json:"expected_boot_id,omitempty"`
	Protocol       int               `json:"protocol"`
	Method         string            `json:"method"`
	User           string            `json:"user,omitempty"`
	Argv           []string          `json:"argv,omitempty"`
	Directory      string            `json:"directory,omitempty"`
	Environment    map[string]string `json:"environment,omitempty"`
	UnsetEnv       []string          `json:"unset_env,omitempty"`
	SensitiveArgs  []int             `json:"sensitive_args,omitempty"`
	PublicEnv      []string          `json:"public_env,omitempty"`
	Terminal       *Window           `json:"terminal,omitempty"`
}

type Ready struct {
	Protocol     int      `json:"protocol"`
	Version      string   `json:"version"`
	BootID       string   `json:"boot_id"`
	Capabilities []string `json:"capabilities,omitempty"`
}

type Result struct {
	Ready    Ready `json:"ready"`
	ExitCode int   `json:"exit_code"`
}

type Control struct {
	Window *Window
	Signal string
}

// Streams borrows its readers and writers. Controls carries terminal changes
// while a command runs. Callers must release a blocking input reader when the
// operation ends, as they must for a local exec.Cmd with borrowed stdin.
type Streams struct {
	OnReady  func(Ready) error
	Input    io.Reader
	Output   io.Writer
	Error    io.Writer
	Controls <-chan Control
}

type framedWriter struct {
	writer io.Writer
	mu     sync.Mutex
}

func (w *framedWriter) frame(kind byte, data []byte) error {
	size := len(data)
	if size > maxFrame {
		return errors.New("guest control frame exceeds the size limit")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	var header [5]byte
	header[0] = kind
	binary.BigEndian.PutUint32(header[1:], uint32(size))
	for _, part := range [][]byte{header[:], data} {
		for len(part) > 0 {
			n, err := w.writer.Write(part)
			if err != nil {
				return err
			}
			if n == 0 {
				return io.ErrShortWrite
			}
			part = part[n:]
		}
	}
	return nil
}

func (w *framedWriter) object(kind byte, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return w.frame(kind, data)
}

type streamWriter struct {
	frames *framedWriter
	kind   byte
}

func (w streamWriter) Write(data []byte) (int, error) {
	written := 0
	for len(data) > 0 {
		size := min(len(data), maxFrame)
		if err := w.frames.frame(w.kind, data[:size]); err != nil {
			return written, err
		}
		written += size
		data = data[size:]
	}
	return written, nil
}

func readFrame(reader io.Reader) (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint32(header[1:])
	if size > maxFrame {
		return 0, nil, errors.New("guest control frame exceeds the size limit")
	}
	data := make([]byte, size)
	_, err := io.ReadFull(reader, data)
	return header[0], data, err
}
