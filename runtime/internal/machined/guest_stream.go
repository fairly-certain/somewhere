package machined

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"slices"
	"strconv"
	"sync"
	"time"
)

const guestExecutionCapability = "guest-execution"
const guestStreamType = "application/vnd.somewhere.guest-control"

type clientGuestStream struct {
	net.Conn
	reader io.ReadCloser
	writer io.WriteCloser
	stop   func() bool
	once   sync.Once
}

func (s *clientGuestStream) Read(data []byte) (int, error)  { return s.reader.Read(data) }
func (s *clientGuestStream) Write(data []byte) (int, error) { return s.writer.Write(data) }
func (s *clientGuestStream) Close() error {
	var result error
	s.once.Do(func() { s.stop(); result = s.Conn.Close(); _ = s.reader.Close() })
	return result
}

// OpenGuestControl returns a binary-safe duplex connection over this client's
// explicit Unix socket. Its HTTP chunking carries guest frames without a TCP
// fallback, proxy environment, request buffer or command-length restriction
// beyond the guest protocol's bounded first frame.
func (c *Client) OpenGuestControl(ctx context.Context, id string) (net.Conn, error) {
	return c.openGuestControl(ctx, id, false)
}

// OpenCredentialControl uses the same bound transport with a separate admission
// class. The manager rejects reusable builders before opening their guest socket.
// Callers must use this for automatic credential delivery and merge commands.
func (c *Client) OpenCredentialControl(ctx context.Context, id string) (net.Conn, error) {
	return c.openGuestControl(ctx, id, true)
}

func (c *Client) openGuestControl(ctx context.Context, id string, credentials bool) (net.Conn, error) {
	if !importIDPattern.MatchString(id) {
		return nil, ErrMachineNotFound
	}
	if c.socket == "" {
		return nil, errors.New("guest execution requires an explicit local Unix client")
	}
	status, err := c.Status(ctx)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(status.Capabilities, guestExecutionCapability) {
		return nil, errors.New("installed runtime does not support guest execution; install a compatible management service")
	}
	endpoint := "guest-control"
	if credentials {
		if !slices.Contains(status.Capabilities, baseBuilderCapability) {
			return nil, errors.New("installed runtime does not support protected credential delivery; install a compatible management service")
		}
		endpoint = "credential-control"
	}
	stream, err := c.openRuntimeStream(ctx, "/v1/machines/"+id+"/"+endpoint, guestStreamType)
	if err != nil {
		return nil, err
	}
	return stream, nil
}

// Only fixed operation constructors call this transport with checked IDs.
func (c *Client) openRuntimeStream(ctx context.Context, endpoint, contentType string) (*clientGuestStream, error) {
	if c.socket == "" {
		return nil, errors.New("runtime streaming requires an explicit local Unix client")
	}
	connection, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", c.socket)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	fail := func(err error) (*clientGuestStream, error) { stop(); _ = connection.Close(); return nil, err }
	if err := connection.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return fail(err)
	}
	// IDs are checked hexadecimal. Every other header byte is a fixed protocol
	// token. No command, environment or caller-selected path enters these headers.
	_, err = fmt.Fprintf(connection, "POST %s HTTP/1.1\r\nHost: forge\r\nContent-Type: %s\r\n%s: %d\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", endpoint, contentType, protocolHeader, ProtocolVersion)
	if err != nil {
		return fail(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), &http.Request{Method: http.MethodPost})
	if err != nil {
		return fail(err)
	}
	handedOff := false
	defer func() {
		if !handedOff {
			_ = response.Body.Close()
		}
	}()
	if response.Header.Get(protocolHeader) != strconv.Itoa(ProtocolVersion) {
		return fail(errors.New("guest stream runtime protocol differs"))
	}
	if response.StatusCode != http.StatusOK {
		var result apiError
		err := json.NewDecoder(io.LimitReader(response.Body, 8192)).Decode(&result)
		if err != nil {
			return fail(fmt.Errorf("guest stream returned HTTP %d", response.StatusCode))
		}
		return fail(fmt.Errorf("host runtime %s: %s", result.Code, result.Message))
	}
	if response.Header.Get("Content-Type") != contentType {
		return fail(errors.New("unexpected guest stream content type"))
	}
	if err := connection.SetDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	stream := &clientGuestStream{Conn: connection, reader: response.Body, writer: runtimeChunkWriter{connection}, stop: stop}
	handedOff = true
	return stream, nil
}

// CloseWrite completes the HTTP request without closing the response side.
func (s *clientGuestStream) CloseWrite() error {
	return s.writer.Close()
}

type runtimeChunkWriter struct{ writer io.Writer }

func (w runtimeChunkWriter) Write(data []byte) (int, error) {
	// The peer may finish after consuming the payload, before the HTTP reader
	// asks for its trailing CRLF. Send the whole chunk in one transport write
	// rather than issuing a trailing write after the peer can close.
	var wire bytes.Buffer
	if _, err := httputil.NewChunkedWriter(&wire).Write(data); err != nil {
		return 0, err
	}
	if _, err := wire.WriteTo(w.writer); err != nil {
		return 0, err
	}
	return len(data), nil
}

func (w runtimeChunkWriter) Close() error {
	wire := bytes.NewBufferString("0\r\n\r\n")
	_, err := wire.WriteTo(w.writer)
	return err
}
