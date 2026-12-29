package protocol_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/extensions/protocol"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
)

// Frames split only on LF: a CR stays in its frame, and a frame past the bound is
// refused rather than cut.
func TestFramesSplitOnlyOnLFAndAreBounded(t *testing.T) {
	r := protocol.NewFrameReader(strings.NewReader("{\"a\":1}\r\n{\"b\":\"x\\ny\"}\n"), 64)
	first, err := r.Next()
	if err != nil || string(first) != "{\"a\":1}\r" {
		t.Fatalf("first frame %q %v", first, err)
	}
	second, err := r.Next()
	if err != nil || string(second) != `{"b":"x\ny"}` {
		t.Fatalf("second frame %q %v", second, err)
	}
	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("after the last frame: %v", err)
	}
	long := protocol.NewFrameReader(strings.NewReader(strings.Repeat("x", 200)+"\n"), 64)
	if _, err := long.Next(); !errors.Is(err, protocol.ErrFrameTooLarge) {
		t.Fatalf("a long frame: %v", err)
	}
	cut := protocol.NewFrameReader(strings.NewReader(`{"a":1}`), 64)
	if _, err := cut.Next(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a frame with no LF: %v", err)
	}
}

// pair is two connections over pipes, a host and a process.
func pair(t *testing.T, process protocol.Handler) (*protocol.Conn, *protocol.Conn) {
	t.Helper()
	hostIn, processOut := io.Pipe()
	processIn, hostOut := io.Pipe()
	host := protocol.NewConn(hostIn, hostOut, 0, protocol.Handler{})
	proc := protocol.NewConn(processIn, processOut, 0, process)
	go func() { _ = host.Serve() }()
	go func() { _ = proc.Serve() }()
	t.Cleanup(func() {
		host.Close()
		proc.Close()
		_ = hostOut.Close()
		_ = processOut.Close()
	})
	return host, proc
}

// A call answers its result, a typed failure keeps its ErrorDetail, a notification
// arrives, and a call outstanding when the peer goes fails with ErrClosed.
func TestACallAnswersAFailureIsTypedAndAnEndedPeerFailsWhatWaits(t *testing.T) {
	notified := make(chan string, 1)
	block := make(chan struct{})
	reached := make(chan struct{})
	host, proc := pair(t, protocol.Handler{
		Request: func(ctx context.Context, method string, params json.RawMessage) (any, *protocol.Error) {
			switch method {
			case protocol.MethodProbe:
				return protocol.ProbeResult{Ready: true}, nil
			case protocol.MethodInvoke:
				return nil, protocol.Failed(kernel.CodeFailed, "TEST_REFUSED", "refused", "a hint")
			}
			close(reached)
			<-block
			return nil, nil
		},
		Notify: func(method string, _ json.RawMessage) { notified <- method },
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var probe protocol.ProbeResult
	if err := host.Call(ctx, protocol.MethodProbe, struct{}{}, &probe); err != nil || !probe.Ready {
		t.Fatalf("probe %+v %v", probe, err)
	}
	var failed *protocol.Error
	if err := host.Call(ctx, protocol.MethodInvoke, struct{}{}, nil); !errors.As(err, &failed) || failed.Data.Reason != "TEST_REFUSED" || failed.Data.Hint != "a hint" {
		t.Fatalf("typed failure: %v", err)
	}
	if err := host.Notify(protocol.MethodCancel, protocol.CancelParams{Operation: "op_1"}); err != nil {
		t.Fatal(err)
	}
	if method := <-notified; method != protocol.MethodCancel {
		t.Fatalf("notified %s", method)
	}
	waiting := make(chan error, 1)
	go func() { waiting <- host.Call(ctx, protocol.MethodHello, struct{}{}, nil) }()
	<-reached
	proc.Close()
	host.Close()
	if err := <-waiting; !errors.Is(err, protocol.ErrClosed) {
		t.Fatalf("a call outstanding when the connection ended: %v", err)
	}
	close(block)
}

// A frame that is not JSON-RPC 2.0 ends the connection with the reason.
func TestAFrameThatIsNotJSONRPCEndsTheConnection(t *testing.T) {
	conn := protocol.NewConn(strings.NewReader("{\"jsonrpc\":\"1.0\"}\n"), io.Discard, 0, protocol.Handler{})
	if err := conn.Serve(); err == nil || !strings.Contains(err.Error(), "not a JSON-RPC 2.0 document") {
		t.Fatalf("serve: %v", err)
	}
	<-conn.Done()
}

// An ask travels process to host as a request on the same pipes as the invocation: the
// process's call waits while the host holds it, as the host does while the person has not
// answered, and the host's answer arrives on the process's stdin, answered or the
// Operation's terminal state with its typed error; a refused ask is a typed failure.
func TestAnAskWaitsForTheHostAndIsAnsweredOnStdin(t *testing.T) {
	hostIn, processOut := io.Pipe()
	processIn, hostOut := io.Pipe()
	asked := make(chan protocol.AskParams, 1)
	answer := make(chan protocol.AskResult)
	host := protocol.NewConn(hostIn, hostOut, 0, protocol.Handler{Request: func(_ context.Context, method string, params json.RawMessage) (any, *protocol.Error) {
		var a protocol.AskParams
		if method != protocol.MethodAsk || json.Unmarshal(params, &a) != nil {
			return nil, &protocol.Error{Code: protocol.CodeInvalidParams, Message: "not an ask"}
		}
		if a.Kind != "confirm" {
			return nil, protocol.Failed(kernel.CodeFailed, "SW_INTERACTION_INVALID", "an ask's kind is confirm here", "")
		}
		asked <- a
		return <-answer, nil
	}})
	proc := protocol.NewConn(processIn, processOut, 0, protocol.Handler{})
	go func() { _ = host.Serve() }()
	go func() { _ = proc.Serve() }()
	t.Cleanup(func() {
		host.Close()
		proc.Close()
		_ = hostOut.Close()
		_ = processOut.Close()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ask := protocol.AskParams{Operation: "op_1", Kind: "confirm", Subject: "url:x", Purpose: "Confirm the fetch.", Place: "app", SecretPath: "none", ExpirySeconds: 300}
	for _, want := range []protocol.AskResult{
		{Outcome: protocol.AskAnswered, Attempt: "attempt-1"},
		{Outcome: protocol.AskFailed, Attempt: "attempt-2", Error: &protocol.Detail{Code: kernel.CodeTimeout, Reason: "SW_INTERACTION_EXPIRED", Message: "Nobody answered."}},
	} {
		got := make(chan error, 1)
		var result protocol.AskResult
		go func() { got <- proc.Call(ctx, protocol.MethodAsk, ask, &result) }()
		if a := <-asked; a != ask {
			t.Fatalf("the host received %+v", a)
		}
		select {
		case err := <-got:
			t.Fatalf("the ask returned before the host answered: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		answer <- want
		if err := <-got; err != nil || result.Outcome != want.Outcome || result.Attempt != want.Attempt || (want.Error != nil && *result.Error != *want.Error) {
			t.Fatalf("the answer %+v %v, want %+v", result, err, want)
		}
	}
	bad := ask
	bad.Kind = "select"
	var refused *protocol.Error
	if err := proc.Call(ctx, protocol.MethodAsk, bad, nil); !errors.As(err, &refused) || refused.Data == nil || refused.Data.Reason != "SW_INTERACTION_INVALID" {
		t.Fatalf("a refused ask: %v", err)
	}
}
