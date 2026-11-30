package runtimecli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

// The private runtime peer feeds the actual receiver CLI, including its flag
// parser and account-derived home. No VM, host runtime or agent is started.
func TestRuntimeUploadsUseCheckedReceiversAndRequireAcknowledgement(t *testing.T) {
	t.Parallel()
	for _, selection := range []struct{ kind, fault string }{
		{"file", "none"}, {"file", "corrupt"}, {"file", "lost-ack"}, {"file", "receiver-unavailable"},
		{"directory", "none"}, {"directory", "corrupt"},
		{"credential", "none"}, {"credential", "old-runtime"},
	} {
		t.Run(selection.kind+"/"+selection.fault, func(t *testing.T) {
			fault := selection.fault
			directory := selection.kind == "directory"
			t.Parallel()
			account, err := user.LookupId(strconv.Itoa(os.Geteuid()))
			if err != nil {
				t.Fatal(err)
			}
			guestHome, err := os.MkdirTemp(account.HomeDir, ".forge-transfer-test-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(guestHome) })
			dir, err := os.MkdirTemp("/tmp", "forge-file-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			socket := filepath.Join(dir, "api.sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			id := strings.Repeat("a", 32)
			target := filepath.Join(guestHome, "literal $(not-a-shell); name")
			original := []byte("old complete target")
			destination := target
			if directory {
				if err := os.Mkdir(target, 0o700); err != nil {
					t.Fatal(err)
				}
				destination = filepath.Join(target, "payload")
			}
			if err := os.WriteFile(destination, original, 0o600); err != nil {
				t.Fatal(err)
			}
			payload := bytes.Repeat([]byte{0, 255, 128, '\n', 'x'}, 50000)
			source := filepath.Join(dir, "source")
			sourceFile := source
			if directory {
				if err := os.Mkdir(source, 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(filepath.Join(source, "empty"), 0o700); err != nil {
					t.Fatal(err)
				}
				sourceFile = filepath.Join(source, "payload")
				for name, content := range map[string][]byte{".hidden": []byte("included hidden file"), "long-" + strings.Repeat("x", 110) + "é": []byte("long UTF-8 name")} {
					if err := os.WriteFile(filepath.Join(source, name), content, 0o640); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := os.WriteFile(sourceFile, payload, 0o750); err != nil {
				t.Fatal(err)
			}
			receiver := "receive-" + selection.kind
			if selection.kind == "credential" {
				receiver = "receive-file"
			}
			finished := make(chan error, 1)
			server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Sw-Runtime-Protocol", "1")
				if r.URL.Path == "/v1/status" {
					capabilities := []string{"guest-execution"}
					if fault != "old-runtime" {
						capabilities = append(capabilities, "base-builders")
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"protocol": 1, "capabilities": capabilities})
					return
				}
				finished <- func() error {
					endpoint := "guest-control"
					if selection.kind == "credential" {
						endpoint = "credential-control"
					}
					if r.URL.Path != "/v1/machines/"+id+"/"+endpoint || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/vnd.somewhere.guest-control" {
						return errors.New("unexpected file transport route")
					}
					controller := http.NewResponseController(w)
					if err := controller.EnableFullDuplex(); err != nil {
						return err
					}
					w.Header().Set("Content-Type", "application/vnd.somewhere.guest-control")
					if err := controller.Flush(); err != nil {
						return err
					}
					kind, data, err := readGuestWireFrame(r.Body)
					if err != nil || kind != 1 {
						return fmt.Errorf("file command frame: %d %w", kind, err)
					}
					var envelope guestcontrol.Request
					if err := json.Unmarshal(data, &envelope); err != nil {
						return err
					}
					if envelope.Method != "exec" || envelope.User != "" || envelope.Terminal != nil || len(envelope.Argv) != 10 || envelope.Argv[0] != "/usr/local/bin/somewhere" || envelope.Argv[1] != "internal" || envelope.Argv[2] != receiver || envelope.Argv[3] != target {
						return errors.New("file transfer bypassed the ordinary guest account or argument vector")
					}
					if err := writeGuestWireFrame(w, 7, []byte(`{"protocol":1,"version":"wire-agent","boot_id":"fixture-boot"}`)); err != nil {
						return err
					}
					if err := controller.Flush(); err != nil {
						return err
					}
					var input bytes.Buffer
					for {
						kind, data, err := readGuestWireFrame(r.Body)
						if err != nil {
							return err
						}
						if kind == 3 {
							break
						}
						if kind != 2 {
							return errors.New("unexpected file input frame")
						}
						_, _ = input.Write(data)
					}
					if fault == "corrupt" {
						input.Bytes()[0] ^= 1
					}
					worker := NewRootCommand(Dependencies{In: &input, Out: io.Discard, ErrOut: io.Discard,
						LoadConfig: func(config.Options) (config.Config, error) {
							return config.Config{}, errors.New("file receiver must not load provider configuration")
						}})
					worker.SilenceErrors, worker.SilenceUsage = true, true
					worker.SetIn(&input)
					worker.SetOut(io.Discard)
					worker.SetErr(io.Discard)
					worker.SetArgs(envelope.Argv[1:])
					exitCode := []byte("0")
					if fault == "receiver-unavailable" {
						exitCode = []byte("127")
					} else if err := worker.ExecuteContext(r.Context()); err != nil {
						if fault != "corrupt" {
							return err
						}
						exitCode = []byte("1")
					}
					if fault != "lost-ack" {
						if err := writeGuestWireFrame(w, 6, exitCode); err != nil {
							return err
						}
					}
					return controller.Flush()
				}()
			})}
			go func() { _ = server.Serve(listener) }()
			defer func() { _ = server.Close() }()
			command := newHostRuntime(&globalOptions{})
			command.SilenceUsage, command.SilenceErrors = true, true
			command.SetOut(io.Discard)
			command.SetErr(io.Discard)
			args := []string{"push-" + selection.kind, id, source, target, "--socket", socket}
			if selection.kind == "file" {
				args = append(args, "--mode", "0750")
			}
			command.SetArgs(args)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err = command.ExecuteContext(ctx)
			if fault == "old-runtime" {
				if err == nil || !strings.Contains(err.Error(), "compatible management service") || len(finished) != 0 {
					t.Fatal("credential delivery fell back to an unprotected stream", err)
				}
				return
			}
			if (fault == "none") != (err == nil) {
				t.Fatal("file acknowledgement result differs", fault, err)
			}
			if err := <-finished; err != nil {
				t.Fatal(err)
			}
			want, mode := payload, os.FileMode(0o750)
			if selection.kind == "credential" {
				mode = 0o600
			}
			if fault == "corrupt" || fault == "receiver-unavailable" {
				want, mode = original, 0o600
			}
			got, err := os.ReadFile(destination)
			info, statErr := os.Stat(destination)
			if err != nil || statErr != nil || !bytes.Equal(got, want) || info.Mode().Perm() != mode {
				t.Fatal("guest file bytes or mode differ", fault, err, statErr)
			}
			if directory && fault == "none" {
				entries, err := os.ReadDir(target)
				if err != nil || len(entries) != 4 {
					t.Fatal("directory receiver lost entries", entries, err)
				}
				err = filepath.WalkDir(source, func(local string, entry os.DirEntry, walkErr error) error {
					if walkErr != nil {
						return walkErr
					}
					relative, err := filepath.Rel(source, local)
					if err != nil {
						return err
					}
					received := filepath.Join(target, relative)
					before, err := os.Stat(local)
					if err != nil {
						return err
					}
					after, err := os.Stat(received)
					if err != nil {
						return err
					}
					if before.Mode() != after.Mode() {
						return fmt.Errorf("directory upload changed permissions for %s", relative)
					}
					if !entry.IsDir() {
						expected, err := os.ReadFile(local)
						if err != nil {
							return err
						}
						actual, err := os.ReadFile(received)
						if err != nil {
							return err
						}
						if !bytes.Equal(expected, actual) {
							return fmt.Errorf("directory upload changed content for %s", relative)
						}
					}
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
