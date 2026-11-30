//go:build linux

package runtimecli

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend/firecracker"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
)

type sshFixture struct {
	Observation machined.MachineObservations `json:"Observation"`
	Clone       machined.GenerationClone     `json:"Clone"`
	Public      []byte                       `json:"Public"`
	Socket      string                       `json:"Socket"`
}

// The SSH transport is real. Runtime replies are declared at the existing
// external-process runner boundary, not claimed as native SQL admission proof.
func TestSSHFixtureProcess(t *testing.T) {
	source := os.Getenv("SOMEWHERE_SSH_FIXTURE")
	if source == "" {
		return
	}
	args := os.Args
	for len(args) > 0 && args[0] != "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		os.Exit(2)
	}
	args = args[1:]

	data, err := os.ReadFile(source)
	if err != nil {
		os.Exit(2)
	}
	var f sshFixture
	if json.Unmarshal(data, &f) != nil {
		os.Exit(2)
	}
	encode := func(value any) runner.FakeResult {
		data, err := json.Marshal(value)
		if err != nil {
			os.Exit(2)
		}
		return runner.FakeResult{Result: runner.Result{Stdout: data}}
	}
	fake := &runner.Fake{Responses: []runner.FakeResult{encode(f.Observation), encode([]machined.GenerationClone{f.Clone}), encode([]machined.PortableRestore{}), {Result: runner.Result{Stdout: f.Public}}}}
	root := &cobra.Command{Use: "forge", SilenceErrors: true, SilenceUsage: true}
	host := &cobra.Command{Use: "host"}
	runtime := &cobra.Command{Use: "runtime"}
	root.AddCommand(host)
	host.AddCommand(runtime)
	runtime.AddCommand(newRuntimeSSHKnownHosts(fake))
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	calls, _ := fake.Snapshot()
	for _, q := range calls {
		if q.Args[2] == "exec" && !strings.HasSuffix(strings.Join(q.Args, " "), "/usr/bin/head --bytes=16384 -- /etc/ssh/ssh_host_ed25519_key.pub") {
			os.Exit(3)
		}
		if len(q.Args) > 2 && !strings.Contains(strings.Join(q.Args, "\x00"), f.Socket) {
			os.Exit(3)
		}
	}
	os.Exit(0)
}

func TestOpenSSHUsesIdentityCheckedKnownHostsCommand(t *testing.T) {
	client, err := exec.LookPath("ssh")
	if err != nil {
		t.Fatal(err)
	}
	makeSigner := func() ssh.Signer {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	admitted, foreign := makeSigner(), makeSigner()
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(admitted.PublicKey())))
	digest := sha256.Sum256([]byte(key))
	m := machined.Machine{ID: strings.Repeat("a", 32), GuestUser: "example", Architecture: "amd64", Spec: machined.MachineSpec{Name: "int-1", Purpose: machined.GenerationClonePurpose}}
	disk := machined.RootDisk{ID: strings.Repeat("b", 32), MachineID: m.ID, GUID: "123", Stage: "ready"}
	clone := machined.GenerationClone{ID: strings.Repeat("c", 32), Machine: m, PublicationID: strings.Repeat("d", 32), CandidateID: strings.Repeat("e", 32), Stage: "ready", Root: &disk, Identity: &machined.GuestInstanceIdentity{Binding: machined.GuestInstanceBinding{MachineID: m.ID, RootID: disk.ID, RootGUID: disk.GUID, Name: m.Spec.Name}, PublicKeys: map[string]string{"ed25519": hex.EncodeToString(digest[:])}}}
	for _, tc := range []struct {
		name   string
		server ssh.Signer
		public []byte
		want   bool
	}{
		{"checked key", admitted, ssh.MarshalAuthorizedKey(admitted.PublicKey()), true},
		{"foreign network key", foreign, ssh.MarshalAuthorizedKey(admitted.PublicKey()), false},
		{"changed guest key", foreign, ssh.MarshalAuthorizedKey(foreign.PublicKey()), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			directory := t.TempDir()
			socket := filepath.Join(directory, "runtime socket%literal.sock")
			fixture := sshFixture{Clone: clone, Observation: machined.MachineObservations{Machines: []machined.MachineObservation{{Machine: m, RootDisk: &disk, State: "running", ControlReady: true}}}, Public: tc.public, Socket: socket}
			data, err := json.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			input := filepath.Join(directory, "fixture.json")
			if err := os.WriteFile(input, data, 0o600); err != nil {
				t.Fatal(err)
			}
			helper := filepath.Join(directory, "forge helper%")
			script := "#!/bin/sh\nexec " + runner.ShellQuote(os.Args[0]) + " -test.run '^TestSSHFixtureProcess$' -- \"$@\"\n"
			if err := os.WriteFile(helper, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			sshDirectory := filepath.Join(directory, ".ssh")
			if err := os.MkdirAll(sshDirectory, 0o700); err != nil {
				t.Fatal(err)
			}
			config := filepath.Join(sshDirectory, "config")
			const previous = "ServerAliveInterval 9\n# forge incus machines\nHost *.incus\n  StrictHostKeyChecking accept-new\n# end forge incus machines\nHost *\n  StrictHostKeyChecking no\n"
			if err := os.WriteFile(config, []byte(previous), 0o600); err != nil {
				t.Fatal(err)
			}
			block := firecracker.New(firecracker.Options{Binary: helper, Socket: socket}).SSHConfigBlock(directory)
			if err := os.WriteFile(config, []byte(block+"Host *\n"+previous), 0o600); err != nil {
				t.Fatal(err)
			}
			installed, err := os.ReadFile(config)
			if err != nil || !strings.Contains(string(installed), previous) {
				t.Fatal("configuration outside the new block changed", err)
			}
			effective, err := exec.CommandContext(t.Context(), client, "-G", "-F", config, "unrelated.example.test").CombinedOutput()
			if err != nil || !strings.Contains(string(effective), "serveraliveinterval 9\n") {
				t.Fatal("existing global options lost their scope", string(effective), err)
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			finished := make(chan error, 1)
			go serveSSHFixture(listener, tc.server, finished)
			port := fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
			command := exec.CommandContext(t.Context(), client, "-F", config, "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "HostName=127.0.0.1", "-p", port, "example@int-1.forge.test", "true")
			command.Env = append(os.Environ(), "SOMEWHERE_SSH_FIXTURE="+input)
			output, err := command.CombinedOutput()
			if (err == nil) != tc.want {
				t.Fatalf("SSH success=%t want=%t: %s (%v)", err == nil, tc.want, output, err)
			}
			select {
			case <-finished:
			case <-time.After(10 * time.Second):
				t.Fatal("SSH fixture did not finish")
			}
		})
	}
}

func serveSSHFixture(listener net.Listener, key ssh.Signer, finished chan<- error) {
	conn, err := listener.Accept()
	if err != nil {
		finished <- err
		return
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		finished <- err
		return
	}
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(key)
	peer, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		finished <- err
		return
	}
	defer peer.Close()
	go ssh.DiscardRequests(requests)
	for request := range channels {
		if request.ChannelType() != "session" {
			_ = request.Reject(ssh.UnknownChannelType, "session required")
			continue
		}
		channel, incoming, err := request.Accept()
		if err != nil {
			finished <- err
			return
		}
		for r := range incoming {
			if r.Type != "exec" {
				if r.WantReply {
					_ = r.Reply(false, nil)
				}
				continue
			}
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
			_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			_ = channel.Close()
			// Drain the client's disconnect before closing TCP; otherwise OpenSSH can
			// report a broken pipe after a successful command under the race build.
			_ = peer.Wait()
			finished <- nil
			return
		}
	}
	finished <- nil
}
