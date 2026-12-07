package runtimecli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/backend/firecracker"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

// This peer speaks the wire contract independently. The CLI boundary must
// preserve flags, binary streams and quiet exit status on its real socket.
func TestGuestExecCLIPreservesTheRequestedCommandAndStreams(t *testing.T) {
	t.Parallel()
	socket := filepath.Join(t.TempDir(), "vsock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	received := make(chan guestcontrol.Request, 1)
	finished := make(chan error, 1)
	input := []byte{0, 255, 128, '\n', 'a'}
	go func() {
		finished <- func() error {
			connection, err := listener.Accept()
			if err != nil {
				return err
			}
			defer func() { _ = connection.Close() }()
			_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
			line, err := bufio.NewReader(connection).ReadString('\n')
			if err != nil || line != "CONNECT 1024\n" {
				return fmt.Errorf("unexpected vsock connection request: %q, %w", line, err)
			}
			if _, err := fmt.Fprint(connection, "OK 50000\n"); err != nil {
				return err
			}
			kind, data, err := readGuestWireFrame(connection)
			if err != nil || kind != 1 {
				return fmt.Errorf("expected execution request: %d, %w", kind, err)
			}
			var request guestcontrol.Request
			if err := json.Unmarshal(data, &request); err != nil {
				return err
			}
			received <- request
			if err := writeGuestWireFrame(connection, 7, []byte(`{"protocol":1,"version":"fixture","boot_id":"fixture-boot"}`)); err != nil {
				return err
			}
			var stdin bytes.Buffer
			for {
				kind, data, err = readGuestWireFrame(connection)
				if err != nil {
					return err
				}
				if kind == 3 {
					break
				}
				if kind != 2 {
					return fmt.Errorf("unexpected stdin frame %d", kind)
				}
				_, _ = stdin.Write(data)
			}
			if !bytes.Equal(stdin.Bytes(), input) {
				return fmt.Errorf("CLI changed binary stdin")
			}
			for _, frame := range []struct {
				kind byte
				data []byte
			}{{4, input}, {5, []byte("fixture stderr\n")}, {6, []byte("7")}} {
				if err := writeGuestWireFrame(connection, frame.kind, frame.data); err != nil {
					return err
				}
			}
			return nil
		}()
	}()
	var stdout, stderr bytes.Buffer
	command := newInternalGuestExec()
	command.SilenceUsage, command.SilenceErrors = true, true
	command.SetIn(bytes.NewReader(input))
	command.SetOut(&stdout)
	command.SetErr(&stderr)
	argv := []string{"fixture", "a b", "$(literal)"}
	command.SetArgs(append([]string{"--vsock", socket, "--user", "dev", "--dir", "/work/path with spaces", "--env", "EXAMPLE=one,two=three", "--"}, argv...))
	err = command.ExecuteContext(ctx)
	if clierror.ExitCode(err) != 7 || !clierror.IsQuiet(err) {
		t.Fatalf("guest exit status changed: %v", err)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	request := <-received
	if request.Protocol != 1 || request.Method != "exec" || request.User != "dev" || request.Directory != "/work/path with spaces" || !reflect.DeepEqual(request.Argv, argv) || request.Environment["EXAMPLE"] != "one,two=three" {
		t.Fatalf("CLI changed the command envelope: %+v", request)
	}
	if !bytes.Equal(stdout.Bytes(), input) || stderr.String() != "fixture stderr\n" {
		t.Fatalf("CLI changed the output streams: stdout bytes=%d, stderr=%q", stdout.Len(), stderr.String())
	}
}

func readGuestWireFrame(reader io.Reader) (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint32(header[1:])
	if size > 65536 {
		return 0, nil, fmt.Errorf("oversized wire frame")
	}
	data := make([]byte, size)
	_, err := io.ReadFull(reader, data)
	return header[0], data, err
}

func writeGuestWireFrame(writer io.Writer, kind byte, data []byte) error {
	var header [5]byte
	header[0] = kind
	binary.BigEndian.PutUint32(header[1:], uint32(len(data)))
	_, err := writer.Write(append(header[:], data...))
	return err
}

func TestRuntimeExecCLI(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"manual", "backend", "credential-backend"} {
		t.Run(mode, func(t *testing.T) { t.Parallel(); runtimeExecCLICase(t, mode) })
	}
}
func runtimeExecCLICase(t *testing.T, mode string) {
	t.Helper()
	credentialTarget := mode == "credential-backend"
	socket := filepath.Join(t.TempDir(), "api.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 32)
	endpoint := "guest-control"
	if credentialTarget {
		endpoint = "credential-control"
	}
	received := make(chan guestcontrol.Request, 1)
	finished := make(chan error, 1)
	input := []byte{0, 255, 128, '\n', 'z'}
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("X-Sw-Runtime-Protocol", "1")
		if request.URL.Path == "/v1/status" {
			_, _ = io.WriteString(w, `{"protocol":1,"registry_schema":8,"capabilities":["guest-execution","base-builders"]}`)
			return
		}
		finished <- func() error {
			controller := http.NewResponseController(w)
			if err := controller.EnableFullDuplex(); err != nil {
				return err
			}
			if request.Method != http.MethodPost || request.URL.Path != "/v1/machines/"+id+"/"+endpoint || request.Header.Get("Content-Type") != "application/vnd.somewhere.guest-control" {
				return fmt.Errorf("unexpected runtime execution route")
			}
			w.Header().Set("Content-Type", "application/vnd.somewhere.guest-control")
			w.WriteHeader(http.StatusOK)
			if err := controller.Flush(); err != nil {
				return err
			}
			kind, data, err := readGuestWireFrame(request.Body)
			if err != nil || kind != 1 {
				return fmt.Errorf("expected command envelope: %d %w", kind, err)
			}
			var envelope guestcontrol.Request
			if err := json.Unmarshal(data, &envelope); err != nil {
				return err
			}
			received <- envelope
			if err := writeGuestWireFrame(w, 7, []byte(`{"protocol":1,"version":"fixture","boot_id":"fixture-boot"}`)); err != nil {
				return err
			}
			if err := controller.Flush(); err != nil {
				return err
			}
			var stdin bytes.Buffer
			for {
				kind, data, err := readGuestWireFrame(request.Body)
				if err != nil {
					return err
				}
				if kind == 3 {
					break
				}
				if kind != 2 {
					return fmt.Errorf("unexpected input frame %d", kind)
				}
				_, _ = stdin.Write(data)
			}
			if !bytes.Equal(stdin.Bytes(), input) {
				return fmt.Errorf("runtime CLI changed binary stdin")
			}
			for _, frame := range []struct {
				kind byte
				data []byte
			}{{4, input}, {5, []byte("guest stderr\n")}, {6, []byte("17")}} {
				if err := writeGuestWireFrame(w, frame.kind, frame.data); err != nil {
					return err
				}
			}
			return controller.Flush()
		}()
	})}
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(listener) }()
	defer func() { _ = server.Close(); _ = <-stopped }()
	var stdout, stderr bytes.Buffer
	command := newHostRuntime(&globalOptions{})
	command.SilenceErrors, command.SilenceUsage = true, true
	command.SetIn(bytes.NewReader(input))
	command.SetOut(&stdout)
	command.SetErr(&stderr)
	argv := []string{"fixture", "a b", "$(literal)"}
	command.SetArgs(append([]string{"exec", id, "--runtime-socket", socket, "--dir", "/work/path with spaces", "--env", "SELECTED=one,two=three", "--unset-env", "REMOVED", "--sensitive-arg", "1", "--public-env", "SELECTED", "--tty", "--"}, argv...))
	if mode != "manual" {
		provider := firecracker.New(firecracker.Options{Socket: socket, Binary: "/test/forge"})
		request := runner.Command{Name: argv[0], Args: argv[1:], Dir: "/work/path with spaces", Env: map[string]string{"SELECTED": "one,two=three"}, PublicEnv: map[string]bool{"SELECTED": true}, UnsetEnv: []string{"REMOVED"}, SensitiveArgs: map[int]bool{0: true}, Interactive: true, Stdin: bytes.NewReader(input), Stdout: &stdout, Stderr: &stderr}
		instance := backend.Instance{ID: id, Name: "int-9054", Username: "example"}
		wrapped := provider.ExecCommand(instance, request)
		if credentialTarget {
			wrapped = provider.CredentialCommand(instance, request)
		}
		command.SetArgs(wrapped.Args[2:])
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err = command.ExecuteContext(ctx)
	if clierror.ExitCode(err) != 17 || !clierror.IsQuiet(err) {
		t.Fatalf("runtime CLI changed exit status: %v", err)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	request := <-received
	if request.User != "" || !reflect.DeepEqual(request.Argv, argv) || request.Directory != "/work/path with spaces" || request.Environment["SELECTED"] != "one,two=three" || !reflect.DeepEqual(request.UnsetEnv, []string{"REMOVED"}) || !reflect.DeepEqual(request.SensitiveArgs, []int{1}) || !reflect.DeepEqual(request.PublicEnv, []string{"SELECTED"}) || request.Terminal == nil || request.Terminal.Rows != 24 || request.Terminal.Columns != 80 {
		t.Fatalf("runtime CLI changed command metadata: %+v", request)
	}
	if !bytes.Equal(stdout.Bytes(), input) || stderr.String() != "guest stderr\n" {
		t.Fatalf("runtime CLI changed output: bytes %d stderr %q", stdout.Len(), stderr.String())
	}
}
