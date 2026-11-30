package machined

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httputil"
	"testing"
)

// A peer can finish its operation as soon as the chunk payload is available.
// Accept the current transport write, then reject any writes after that point.
type completingChunkPeer struct {
	wire    bytes.Buffer
	payload []byte
	closed  bool
}

func (p *completingChunkPeer) Write(data []byte) (int, error) {
	if p.closed {
		return 0, net.ErrClosed
	}
	n, err := p.wire.Write(data)
	if len(p.payload) == 0 {
		p.closed = bytes.HasPrefix(p.wire.Bytes(), []byte("0\r\n"))
	} else {
		got := make([]byte, len(p.payload))
		_, readErr := io.ReadFull(httputil.NewChunkedReader(bytes.NewReader(p.wire.Bytes())), got)
		p.closed = readErr == nil
	}
	return n, err
}

func TestRuntimeChunkCompletesBeforePeerCloses(t *testing.T) {
	t.Parallel()
	for _, payload := range [][]byte{[]byte("ping"), bytes.Repeat([]byte{0, 255, '\r', '\n'}, 16384), nil} {
		t.Run(fmt.Sprintf("payload-%d", len(payload)), func(t *testing.T) {
			t.Parallel()
			peer := &completingChunkPeer{payload: payload}
			writer := runtimeChunkWriter{peer}
			expected := []byte("0\r\n\r\n")
			if len(payload) == 0 {
				if err := writer.Close(); err != nil {
					t.Fatal("peer completed EOF before the trailing HTTP bytes were sent", err)
				}
			} else {
				n, err := writer.Write(payload)
				if err != nil || n != len(payload) {
					t.Fatal("peer completed payload before the trailing HTTP bytes were sent", n, err)
				}
				expected = fmt.Appendf(nil, "%x\r\n%s\r\n", len(payload), payload)
			}
			if !peer.closed || !bytes.Equal(peer.wire.Bytes(), expected) {
				t.Fatalf("incomplete HTTP chunk: got %d bytes, want %d", peer.wire.Len(), len(expected))
			}
		})
	}
}

type failingChunkTransport struct{ err error }

func (w failingChunkTransport) Write([]byte) (int, error) { return 0, w.err }

func TestRuntimeChunkTransportFailure(t *testing.T) {
	t.Parallel()
	for _, transportError := range []error{net.ErrClosed, nil} {
		writer := runtimeChunkWriter{failingChunkTransport{transportError}}
		if n, err := writer.Write(nil); n != 0 || err != nil {
			t.Fatal("empty write sent an HTTP EOF", n, err)
		}
		expected := transportError
		if expected == nil {
			expected = io.ErrShortWrite
		}
		if n, err := writer.Write([]byte("ping")); n != 0 || !errors.Is(err, expected) {
			t.Fatal("payload write concealed transport failure", n, err)
		}
		if err := writer.Close(); !errors.Is(err, expected) {
			t.Fatal("request EOF concealed transport failure", err)
		}
	}
}
