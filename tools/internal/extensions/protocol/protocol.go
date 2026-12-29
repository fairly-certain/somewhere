package protocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/capability"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
)

// Version is the host protocol this build speaks.
const Version = capability.HostProtocol

// MaxFrameBytes bounds one frame, its LF included: large data moves as kernel artifacts,
// so a frame carries a result's spilled text at most.
const MaxFrameBytes = 4 << 20

// QueueFrames bounds the frames waiting to be written to a peer.
const QueueFrames = 64

// The methods.
const (
	MethodHello    = "hello"
	MethodProbe    = "probe"
	MethodInvoke   = "invoke"
	MethodCancel   = "cancel"
	MethodProgress = "progress"
	MethodAsk      = "ask"
)

// The JSON-RPC error codes: the standard ones, and Failed for a typed failure whose data
// is an ErrorDetail.
const (
	CodeParse          = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeFailed         = -32000
)

// Message is one JSON-RPC 2.0 frame: a request (Method and ID), a notification (Method
// alone) or a response (ID with Result or Error).
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int64          `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// Error is a JSON-RPC error. A typed failure has code CodeFailed and the contract's
// ErrorDetail shape as its data.
type Error struct {
	Code    int     `json:"code"`
	Message string  `json:"message"`
	Data    *Detail `json:"data,omitempty"`
}

func (e *Error) Error() string { return e.Message }

// Detail is the contract's ErrorDetail as a process reports a failure: the code, the
// reason apart from the message, and a hint.
type Detail struct {
	Code    kernel.ErrorCode `json:"code"`
	Reason  string           `json:"reason"`
	Message string           `json:"message"`
	Hint    string           `json:"hint,omitempty"`
}

// Failed is a typed failure as a process answers it.
func Failed(code kernel.ErrorCode, reason, message, hint string) *Error {
	return &Error{Code: CodeFailed, Message: message, Data: &Detail{Code: code, Reason: reason, Message: message, Hint: hint}}
}

// HelloParams are what the host speaks.
type HelloParams struct {
	Protocol capability.ProtocolRange `json:"protocol"`
}

// HelloResult is what the process serves: the protocol version it speaks, its bundle
// manifest's digest and the capabilities it provides.
type HelloResult struct {
	Protocol     int           `json:"protocol"`
	Bundle       kernel.Digest `json:"bundle"`
	Capabilities []string      `json:"capabilities"`
}

// ProbeResult is whether the process is ready, and why not.
type ProbeResult struct {
	Ready  bool   `json:"ready"`
	Detail string `json:"detail,omitempty"`
}

// InvokeParams are one run of a capability for one Operation: its arguments, the
// Generations it pinned and its deadline. A bundle holds no secret (K3, F143): a service
// that needs one is a destination, whose credential the broker adds.
type InvokeParams struct {
	Operation  string             `json:"operation"`
	Capability string             `json:"capability"`
	Arguments  json.RawMessage    `json:"arguments"`
	Pinned     kernel.Generations `json:"pinned"`
	Deadline   time.Time          `json:"deadline"`
}

// InvokeResult is a run's result: its data, which schema_out describes, and summary.
// Spill holds bulk text by the data member it belongs at: the host retains each in full
// as an artifact and puts its head, tail, omitted bytes and reference at that member.
type InvokeResult struct {
	Data    json.RawMessage   `json:"data"`
	Summary string            `json:"summary"`
	Spill   map[string]string `json:"spill,omitempty"`
}

// CancelParams name the Operation whose invocation should stop.
type CancelParams struct {
	Operation string `json:"operation"`
}

// ProgressParams are a stage and step counts of an invocation in flight.
type ProgressParams struct {
	Operation string `json:"operation"`
	Stage     string `json:"stage"`
	Completed int    `json:"completed"`
	Total     int    `json:"total"`
}

// AskParams are an interaction request the invocation of Operation raises: the
// interaction block's kind, subject, purpose, place, account and secret path, as the
// contract's Interaction names them, and how long the person has, in seconds. The host
// assigns the attempt.
type AskParams struct {
	Operation     string `json:"operation"`
	Kind          string `json:"kind"`
	Subject       string `json:"subject"`
	Purpose       string `json:"purpose"`
	Place         string `json:"place"`
	Account       string `json:"account,omitempty"`
	SecretPath    string `json:"secret_path"`
	ExpirySeconds int    `json:"expiry_seconds"`
}

// The outcomes of an ask: the person answered its attempt, or the Operation ended first
// in the terminal state the outcome names.
const (
	AskAnswered  = "answered"
	AskCancelled = "cancelled"
	AskFailed    = "failed"
)

// AskResult is what became of an ask: answered, or the Operation's terminal state with its
// typed error when it has one, such as the deadline passing unanswered.
type AskResult struct {
	Outcome string  `json:"outcome"`
	Attempt string  `json:"attempt"`
	Error   *Detail `json:"error,omitempty"`
}

// ErrFrameTooLarge is a frame longer than MaxFrameBytes.
var ErrFrameTooLarge = errors.New("a frame is longer than " + strconv.Itoa(MaxFrameBytes) + " bytes")

// FrameReader reads frames, each one line split only on LF.
type FrameReader struct {
	r     *bufio.Reader
	limit int
}

// NewFrameReader reads frames of at most limit bytes from r; limit is MaxFrameBytes when
// not positive.
func NewFrameReader(r io.Reader, limit int) *FrameReader {
	if limit <= 0 {
		limit = MaxFrameBytes
	}
	return &FrameReader{r: bufio.NewReaderSize(r, 64<<10), limit: limit}
}

// Next is the next frame without its LF. A frame over the bound is ErrFrameTooLarge, and
// the reader is then unusable, since the rest of the frame cannot be told apart.
func (f *FrameReader) Next() ([]byte, error) {
	var frame []byte
	for {
		chunk, err := f.r.ReadSlice('\n')
		if len(frame)+len(chunk) > f.limit {
			return nil, ErrFrameTooLarge
		}
		frame = append(frame, chunk...)
		switch {
		case err == nil:
			return frame[:len(frame)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(frame) > 0:
			return nil, io.ErrUnexpectedEOF
		default:
			return nil, err
		}
	}
}

// Handler answers the requests and notifications a peer sends. Request runs on a
// goroutine of its own for each request and returns the result or a JSON-RPC error;
// Notify runs on the reading goroutine and must not block.
type Handler struct {
	Request func(ctx context.Context, method string, params json.RawMessage) (any, *Error)
	Notify  func(method string, params json.RawMessage)
}

// Conn is one side of a connection: it calls and notifies the peer, and serves what the
// peer sends through its Handler.
type Conn struct {
	reader  *FrameReader
	handler Handler
	queue   chan []byte
	ctx     context.Context
	stop    context.CancelFunc

	mu      sync.Mutex
	next    int64
	pending map[int64]chan Message
	err     error
	done    chan struct{}
}

// NewConn is a connection reading frames of at most limit bytes from r and writing to w.
func NewConn(r io.Reader, w io.Writer, limit int, h Handler) *Conn {
	ctx, stop := context.WithCancel(context.Background())
	c := &Conn{
		reader: NewFrameReader(r, limit), handler: h, queue: make(chan []byte, QueueFrames), ctx: ctx, stop: stop,
		pending: map[int64]chan Message{}, done: make(chan struct{}),
	}
	go c.write(w)
	return c
}

// write writes queued frames in order until the connection ends.
func (c *Conn) write(w io.Writer) {
	for {
		select {
		case <-c.ctx.Done():
			return
		case frame := <-c.queue:
			if _, err := w.Write(frame); err != nil {
				c.close(fmt.Errorf("writing to the peer: %w", err))
				return
			}
		}
	}
}

// Serve reads and dispatches frames until the peer closes its output, a frame breaks the
// protocol or Close is called, and returns why it stopped. Every call still waiting then
// fails with that reason.
func (c *Conn) Serve() error {
	for {
		frame, err := c.reader.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.EOF
			}
			return c.close(err)
		}
		if len(bytes.TrimSpace(frame)) == 0 {
			return c.close(errors.New("an empty frame: each line is one JSON-RPC document"))
		}
		var m Message
		if err := json.Unmarshal(frame, &m); err != nil || m.JSONRPC != "2.0" {
			return c.close(fmt.Errorf("a frame that is not a JSON-RPC 2.0 document: %.120q", frame))
		}
		switch {
		case m.Method != "" && m.ID != nil:
			go c.answer(m)
		case m.Method != "":
			if c.handler.Notify != nil {
				c.handler.Notify(m.Method, m.Params)
			}
		case m.ID != nil:
			c.mu.Lock()
			reply := c.pending[*m.ID]
			delete(c.pending, *m.ID)
			c.mu.Unlock()
			if reply != nil {
				reply <- m
			}
		default:
			return c.close(errors.New("a frame with neither a method nor an ID"))
		}
	}
}

func (c *Conn) answer(m Message) {
	var (
		result any
		failed *Error
	)
	if c.handler.Request == nil {
		failed = &Error{Code: CodeMethodNotFound, Message: m.Method + " is not served here"}
	} else {
		result, failed = c.handler.Request(c.ctx, m.Method, m.Params)
	}
	reply := Message{JSONRPC: "2.0", ID: m.ID, Error: failed}
	if failed == nil {
		text, err := json.Marshal(result)
		if err != nil {
			reply.Error = &Error{Code: CodeFailed, Message: err.Error()}
		} else {
			reply.Result = text
		}
	}
	_ = c.send(reply)
}

// close ends the connection once, with err as the reason every waiting call fails.
func (c *Conn) close(err error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	c.err = err
	c.stop()
	for id, reply := range c.pending {
		close(reply)
		delete(c.pending, id)
	}
	close(c.done)
	return err
}

// Close ends the connection: the writer stops and every waiting call fails.
func (c *Conn) Close() { _ = c.close(errors.New("the connection was closed")) }

// Done is closed once the connection has ended; Err then says why.
func (c *Conn) Done() <-chan struct{} { return c.done }

// Err is why the connection ended, nil while it serves.
func (c *Conn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// send queues one frame, refusing at once when the peer is not reading.
func (c *Conn) send(m Message) error {
	text, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(text)+1 > MaxFrameBytes {
		return ErrFrameTooLarge
	}
	select {
	case <-c.ctx.Done():
		return c.Err()
	case c.queue <- append(text, '\n'):
		return nil
	default:
		return errors.New("the peer is not reading its input: " + strconv.Itoa(QueueFrames) + " frames are waiting")
	}
}

// Notify sends a notification.
func (c *Conn) Notify(method string, params any) error {
	text, err := json.Marshal(params)
	if err != nil {
		return err
	}
	return c.send(Message{JSONRPC: "2.0", Method: method, Params: text})
}

// ErrClosed wraps the reason a call failed because the connection ended.
var ErrClosed = errors.New("the connection ended")

// Call sends a request and waits for its response, ctx or the connection's end. A
// response with an error returns it as *Error; the connection's end returns an error
// wrapping ErrClosed and the reason.
func (c *Conn) Call(ctx context.Context, method string, params, result any) error {
	text, err := json.Marshal(params)
	if err != nil {
		return err
	}
	reply := make(chan Message, 1)
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return fmt.Errorf("%w: %w", ErrClosed, err)
	}
	c.next++
	id := c.next
	c.pending[id] = reply
	c.mu.Unlock()
	forget := func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}
	if err := c.send(Message{JSONRPC: "2.0", ID: &id, Method: method, Params: text}); err != nil {
		forget()
		return err
	}
	select {
	case <-ctx.Done():
		forget()
		return ctx.Err()
	case m, ok := <-reply:
		if !ok {
			return fmt.Errorf("%w: %w", ErrClosed, c.Err())
		}
		if m.Error != nil {
			return m.Error
		}
		if result == nil {
			return nil
		}
		return json.Unmarshal(m.Result, result)
	}
}
