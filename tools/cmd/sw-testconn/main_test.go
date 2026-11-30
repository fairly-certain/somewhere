package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/extensions/protocol"
	"github.com/fairly-certain/somewhere/tools/internal/extensions/testconn"
)

var update = flag.Bool("update", false, "write the bundle's files beside the connector")

// install is a bundle's install record, as forged's extension host reads install.json: the
// executable, its SHA-256 and the trust. The digest is of the built executable, so the
// record is written at install, never checked in (F142).
type install struct {
	Executable       string `json:"executable"`
	ExecutableSHA256 string `json:"executable_sha256"`
	Trust            string `json:"trust"`
}

// files are the files beside the executable, generated from testconn.Manifest: the
// manifest and its schemas, which forged's extension host reads
// (daemon/extensions/tests/installed.rs).
func files(t *testing.T) map[string][]byte {
	t.Helper()
	m, schemas := testconn.Manifest(testconn.Options{})
	out := map[string][]byte{}
	for name, v := range map[string]any{
		"manifest.json": m, "schemas.json": schemas,
	} {
		text, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		out[name] = append(text, '\n')
	}
	return out
}

// The manifest, schemas and install record beside the connector are the ones its code
// generates, and the manifest is the one it is built with.
func TestTheFilesBesideItAreTheGeneratedBundle(t *testing.T) {
	for name, want := range files(t) {
		if *update {
			if err := os.WriteFile(name, want, 0o644); err != nil { // #nosec G306 -- checked-in files.
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(name) // #nosec G304 -- a checked-in file.
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s is stale; run go test ./cmd/sw-testconn -update", name)
		}
	}
}

// installed builds the connector and installs it with its files in a bundle directory.
func installed(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), testconn.Bundle)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-o", filepath.Join(dir, testconn.Executable), ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	for name, text := range files(t) {
		if err := os.WriteFile(filepath.Join(dir, name), text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	executable, err := os.ReadFile(filepath.Join(dir, testconn.Executable)) // #nosec G304 -- the connector this test built.
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(executable)
	record, err := json.Marshal(install{Executable: testconn.Executable, ExecutableSHA256: hex.EncodeToString(sum[:]), Trust: "trusted"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "install.json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The built connector says hello with the digest of the manifest beside it, answers a
// probe, refuses a destination its manifest does not permit with a typed error, raises an
// ask on the host before a confirmed probe and finishes with nothing fetched when the ask
// ends cancelled, and exits when its stdin closes. forged's extension host loads, starts
// and unwinds it in the gates (cli/internal/gates, extensions_test.go).
func TestTheBuiltConnectorSpeaksTheHostProtocol(t *testing.T) {
	dir := installed(t)
	m, _ := testconn.Manifest(testconn.Options{})
	digest, err := m.Digest()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(dir, testconn.Executable)) // #nosec G204 -- the connector this test built.
	cmd.Env = []string{}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	asked := make(chan protocol.AskParams, 1)
	conn := protocol.NewConn(stdout, stdin, 0, protocol.Handler{Request: func(_ context.Context, method string, params json.RawMessage) (any, *protocol.Error) {
		var a protocol.AskParams
		if method != protocol.MethodAsk || json.Unmarshal(params, &a) != nil {
			return nil, &protocol.Error{Code: protocol.CodeMethodNotFound, Message: method}
		}
		asked <- a
		return protocol.AskResult{Outcome: protocol.AskCancelled, Attempt: "attempt-1"}, nil
	}})
	go func() { _ = conn.Serve() }()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var hello protocol.HelloResult
	if err := conn.Call(ctx, protocol.MethodHello, protocol.HelloParams{Protocol: m.HostProtocol}, &hello); err != nil {
		t.Fatal(err)
	}
	if hello.Bundle != digest || !slices.Equal(hello.Capabilities, []string{testconn.Probe, testconn.Confirm}) || hello.Protocol != protocol.Version {
		t.Fatalf("hello: %+v, the manifest is %s", hello, digest)
	}
	var probe protocol.ProbeResult
	if err := conn.Call(ctx, protocol.MethodProbe, struct{}{}, &probe); err != nil || !probe.Ready {
		t.Fatalf("probe: %+v %v", probe, err)
	}
	invoke := protocol.InvokeParams{Operation: "op_test", Capability: testconn.Probe, Arguments: json.RawMessage(`{"url":"http://example.com/"}`), Deadline: time.Now().Add(5 * time.Second)}
	var refused *protocol.Error
	if err := conn.Call(ctx, protocol.MethodInvoke, invoke, nil); !errors.As(err, &refused) || refused.Data == nil || refused.Data.Reason != "TESTCONN_NOT_PERMITTED" {
		t.Fatalf("an unpermitted destination: %v", err)
	}
	confirm := protocol.InvokeParams{Operation: "op_confirm", Capability: testconn.Confirm, Arguments: json.RawMessage(`{"url":"` + testconn.Permitted + `"}`), Deadline: time.Now().Add(5 * time.Second)}
	if err := conn.Call(ctx, protocol.MethodInvoke, confirm, nil); !errors.As(err, &refused) || refused.Data == nil || refused.Data.Reason != "TESTCONN_NOT_CONFIRMED" {
		t.Fatalf("a confirmed probe whose ask ended cancelled: %v", err)
	}
	if a := <-asked; a.Operation != "op_confirm" || a.Kind != "confirm" || a.Place != "app" || a.SecretPath != "none" || a.ExpirySeconds != testconn.AskExpiry || a.Purpose == "" {
		t.Fatalf("the ask: %+v", a)
	}
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the connector did not exit cleanly once its stdin closed: %v", err)
	}
}
