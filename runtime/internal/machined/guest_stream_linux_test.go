package machined

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

type guestStreamHostDouble struct {
	*launchHostDouble
	open func(context.Context, LaunchAttempt) (net.Conn, error)
}

func (h *guestStreamHostDouble) OpenControl(ctx context.Context, attempt LaunchAttempt) (net.Conn, error) {
	return h.open(ctx, attempt)
}

func readStreamFrame(reader io.Reader) (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint32(header[1:])
	if size > 65536 {
		return 0, nil, errors.New("oversized guest frame")
	}
	data := make([]byte, size)
	_, err := io.ReadFull(reader, data)
	return header[0], data, err
}
func writeStreamFrame(writer io.Writer, kind byte, data []byte) error {
	var header [5]byte
	header[0] = kind
	binary.BigEndian.PutUint32(header[1:], uint32(len(data)))
	_, err := io.Copy(writer, io.MultiReader(bytes.NewReader(header[:]), bytes.NewReader(data)))
	return err
}

type streamingOutput struct {
	bytes.Buffer
	ready chan struct{}
}

func (w *streamingOutput) Write(data []byte) (int, error) {
	if w.ready != nil {
		close(w.ready)
		w.ready = nil
	}
	return w.Buffer.Write(data)
}

func TestRuntimeGuestDuplex(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	initial, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("d", 32), 123, false)
	if err != nil {
		t.Fatal(err)
	}
	before, err := r.Launches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	received := make(chan guestcontrol.Request, 1)
	finished := make(chan error, 1)
	inputBytes := bytes.Repeat([]byte{0, 255, 128, 1, '\n'}, 65536)
	private := "never-persist-this-command-value"
	r.launcher = &guestStreamHostDouble{launchHostDouble: physical, open: func(_ context.Context, attempt LaunchAttempt) (net.Conn, error) {
		if attempt.ID != initial.ID || attempt.Process.InvocationID != initial.Process.InvocationID {
			return nil, errors.New("selected another generation")
		}
		client, agent := net.Pipe()
		go func() {
			finished <- func() error {
				defer func() { _ = agent.Close() }()
				_ = agent.SetDeadline(time.Now().Add(5 * time.Second))
				kind, data, err := readStreamFrame(agent)
				if err != nil || kind != 1 {
					return fmt.Errorf("request frame: %d %w", kind, err)
				}
				var request guestcontrol.Request
				if err := json.Unmarshal(data, &request); err != nil {
					return err
				}
				received <- request
				ready, _ := json.Marshal(guestcontrol.Ready{Protocol: 1, Version: "wire-agent", BootID: attempt.Process.GuestBootID})
				if err := writeStreamFrame(agent, 7, ready); err != nil {
					return err
				}
				if err := writeStreamFrame(agent, 4, []byte("ready\n")); err != nil {
					return err
				}
				var got bytes.Buffer
				for {
					kind, data, err := readStreamFrame(agent)
					if err != nil {
						return err
					}
					if kind == 3 {
						break
					}
					if kind != 2 {
						return fmt.Errorf("unexpected input frame %d", kind)
					}
					_, _ = got.Write(data)
				}
				if !bytes.Equal(got.Bytes(), inputBytes) {
					return errors.New("binary stdin changed")
				}
				for _, frame := range []struct {
					kind byte
					data []byte
				}{{4, inputBytes[:65536]}, {4, inputBytes[65536:131072]}, {4, inputBytes[131072:196608]}, {4, inputBytes[196608:262144]}, {4, inputBytes[262144:]}, {5, []byte("guest stderr\n")}, {6, []byte("17")}} {
					if err := writeStreamFrame(agent, frame.kind, frame.data); err != nil {
						return err
					}
				}
				return nil
			}()
		}()
		return client, nil
	}}
	client := registryTestClient(t, r)
	connection, err := client.OpenGuestControl(t.Context(), machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	input, writer := io.Pipe()
	defer func() { _ = input.Close(); _ = writer.Close() }()
	ready := make(chan struct{})
	stdout := &streamingOutput{ready: ready}
	var stderr bytes.Buffer
	request := guestcontrol.Request{Method: "exec", ExpectedBootID: "caller-cannot-rebind", Argv: []string{"tool", private, "$(literal)"}, Directory: "/work/path with spaces", Environment: map[string]string{"SELECTED": "one,two=three\n"}, UnsetEnv: []string{"REMOVED"}, SensitiveArgs: []int{1}, PublicEnv: []string{"SELECTED"}, Terminal: &guestcontrol.Window{Rows: 45, Columns: 110}}
	execution := make(chan error, 1)
	go func() {
		result, err := guestcontrol.Execute(t.Context(), connection, request, guestcontrol.Streams{Input: input, Output: stdout, Error: &stderr})
		if err == nil && result.ExitCode != 17 {
			err = fmt.Errorf("wrong exit %d", result.ExitCode)
		}
		execution <- err
	}()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("HTTP response waited for request EOF")
	}
	if _, err := writer.Write(inputBytes); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	if err := <-execution; err != nil {
		t.Fatal(err)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	got := <-received
	if got.ExpectedBootID != initial.Process.GuestBootID || got.User != machine.GuestUser || !reflect.DeepEqual(got.Argv, request.Argv) || !reflect.DeepEqual(got.Environment, request.Environment) || !reflect.DeepEqual(got.UnsetEnv, request.UnsetEnv) || !reflect.DeepEqual(got.Terminal, request.Terminal) || !reflect.DeepEqual(got.SensitiveArgs, request.SensitiveArgs) || !reflect.DeepEqual(got.PublicEnv, request.PublicEnv) || got.Directory != request.Directory {
		t.Fatalf("changed guest envelope: %+v", got)
	}
	if !bytes.Equal(stdout.Bytes(), append([]byte("ready\n"), inputBytes...)) || stderr.String() != "guest stderr\n" {
		t.Fatalf("changed output: bytes %d stderr %q", stdout.Len(), stderr.String())
	}
	after, err := r.Launches(t.Context())
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("execution changed lifecycle records: %v", err)
	}
	payload, err := json.Marshal(after)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(payload, []byte(private)) {
		t.Fatal("command data entered the registry")
	}
}

func TestRuntimeGuestUnavailableDoesNotWake(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	opens := 0
	r.launcher = &guestStreamHostDouble{launchHostDouble: physical, open: func(context.Context, LaunchAttempt) (net.Conn, error) {
		opens++
		return nil, errors.New("peer unavailable")
	}}
	client := registryTestClient(t, r)
	for _, id := range []string{machine.ID, strings.Repeat("f", 32)} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, err := client.OpenGuestControl(ctx, id)
		cancel()
		if err == nil {
			t.Fatal("unavailable guest accepted")
		}
	}
	if opens != 0 || physical.activations != 0 {
		t.Fatal("execution woke a stopped or unknown machine")
	}
	if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("d", 32), 123, false); err != nil {
		t.Fatal(err)
	}
	if _, err := client.OpenGuestControl(t.Context(), machine.ID); err == nil || opens != 1 || physical.activations != 1 {
		t.Fatalf("failed peer caused lifecycle effects: %v opens %d activations %d", err, opens, physical.activations)
	}
}

func TestRuntimeGuestStreamShutdown(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("d", 32), 123, false); err != nil {
		t.Fatal(err)
	}
	peerDone := make(chan struct{})
	r.launcher = &guestStreamHostDouble{launchHostDouble: physical, open: func(_ context.Context, attempt LaunchAttempt) (net.Conn, error) {
		client, agent := net.Pipe()
		go func() {
			defer close(peerDone)
			defer func() { _ = agent.Close() }()
			if _, _, err := readStreamFrame(agent); err != nil {
				return
			}
			ready, _ := json.Marshal(guestcontrol.Ready{Protocol: 1, Version: "wire-agent", BootID: attempt.Process.GuestBootID})
			if writeStreamFrame(agent, 7, ready) != nil || writeStreamFrame(agent, 4, []byte("ready\n")) != nil {
				return
			}
			_, _ = io.Copy(io.Discard, agent)
		}()
		return client, nil
	}}
	client, stop := registryTestServer(t, r)
	connection, err := client.OpenGuestControl(t.Context(), machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	output := &streamingOutput{ready: ready}
	finished := make(chan error, 1)
	go func() {
		_, err := guestcontrol.Execute(t.Context(), connection, guestcontrol.Request{Method: "exec", Argv: []string{"long-command"}}, guestcontrol.Streams{Output: output})
		finished <- err
	}()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("stream not ready")
	}
	stop()
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("shutdown reported a valid command exit")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("client stream survived server shutdown")
	}
	select {
	case <-peerDone:
	case <-time.After(3 * time.Second):
		t.Fatal("guest stream survived server shutdown")
	}
	if physical.activations != 1 || physical.stops != 0 {
		t.Fatal("closing execution stopped or restarted the VMM")
	}
}

func TestRuntimeGuestExpectedAttemptBinding(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	initial, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("d", 32), 123, false)
	if err != nil {
		t.Fatal(err)
	}
	opens := 0
	r.launcher = &guestStreamHostDouble{launchHostDouble: physical, open: func(_ context.Context, attempt LaunchAttempt) (net.Conn, error) {
		opens++
		client, agent := net.Pipe()
		go func() {
			defer func() { _ = agent.Close() }()
			if _, _, err := readStreamFrame(agent); err != nil {
				return
			}
			ready, _ := json.Marshal(guestcontrol.Ready{Protocol: 1, Version: "wire-agent", BootID: attempt.Process.GuestBootID})
			_ = writeStreamFrame(agent, 7, ready)
		}()
		return client, nil
	}}
	client := registryTestClient(t, r)
	// Mismatched expected_attempt_id is refused with 409 launch_changed before opening guest control.
	if _, err := client.openRuntimeStream(t.Context(), "/v1/machines/"+machine.ID+"/guest-control?expected_attempt_id=stale-attempt", guestStreamType); err == nil || !strings.Contains(err.Error(), "launch_changed") {
		t.Fatalf("expected launch_changed error, got: %v", err)
	}
	if opens != 0 {
		t.Fatalf("mismatched expected_attempt_id dialed guest control %d times", opens)
	}
	// Matching expected_attempt_id succeeds.
	conn, err := client.openRuntimeStream(t.Context(), "/v1/machines/"+machine.ID+"/guest-control?expected_attempt_id="+initial.ID, guestStreamType)
	if err != nil {
		t.Fatalf("matching expected_attempt_id failed: %v", err)
	}
	if _, err := guestcontrol.Execute(t.Context(), conn, guestcontrol.Request{Method: "ping"}, guestcontrol.Streams{}); err != nil {
		t.Fatalf("ping on matching attempt failed: %v", err)
	}
	if opens != 1 {
		t.Fatalf("expected 1 open for matching attempt, got %d", opens)
	}
	// Omitted expected_attempt_id stays backward-compatible.
	compatConn, err := client.OpenGuestControl(t.Context(), machine.ID)
	if err != nil {
		t.Fatalf("omitted expected_attempt_id failed: %v", err)
	}
	if _, err := guestcontrol.Execute(t.Context(), compatConn, guestcontrol.Request{Method: "ping"}, guestcontrol.Streams{}); err != nil {
		t.Fatalf("ping without expected_attempt_id failed: %v", err)
	}
	if opens != 2 {
		t.Fatalf("expected 2 opens total, got %d", opens)
	}
}
