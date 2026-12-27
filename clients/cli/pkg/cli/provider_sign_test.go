package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// keygen runs ssh-keygen in dir, skipping the test where it is not installed.
func keygen(t *testing.T, dir string, args ...string) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	command := exec.Command("ssh-keygen", args...) // #nosec G204 -- ssh-keygen in the test's own directory.
	command.Dir = dir
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen %v: %v %s", args, err, out)
	}
}

// prebuilt writes a prebuilt bundle: the test connector's manifest and schemas and one
// executable.
func prebuilt(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"manifest.json", "schemas.json"} {
		text, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "tools", "cmd", "sw-testconn", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	manifestText, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "acme-kind"), []byte(fakeBundleHelloScript(t, manifestText, "acme-kind")), 0o700); err != nil { // #nosec G306 -- a test executable.
		t.Fatal(err)
	}
	return dir
}

func reasonOf(err error) string {
	var typed *clierror.Error
	if errors.As(err, &typed) {
		return typed.Code
	}
	return ""
}

// K4 phase 2: a publisher signs a prebuilt bundle with ssh-keygen; the operator trusts the
// key for the bundle namespace only, installs the bundle untrusted with its signer
// recorded, and a bundle changed after signing, or signed by a key nobody trusts, is
// refused. A package's source is never installed untrusted.
func TestASignedPrebuiltBundleInstallsUntrustedAndAChangedOneDoesNot(t *testing.T) {
	keys := t.TempDir()
	keygen(t, keys, "-q", "-t", "ed25519", "-N", "", "-C", "acme", "-f", "acme")
	keygen(t, keys, "-q", "-t", "ed25519", "-N", "", "-C", "stranger", "-f", "stranger")
	options := &globalOptions{configPath: filepath.Join(t.TempDir(), "forge.yaml")}
	config := filepath.Dir(options.configPath)
	stateDir := t.TempDir()
	t.Setenv("SW_STATE_DIR", stateDir)

	bundle := prebuilt(t)
	if err := providerSign(t.Context(), io.Discard, bundle, filepath.Join(keys, "acme")); err != nil {
		t.Fatal(err)
	}
	// Nobody trusts the key yet.
	if err := providerInstallUntrusted(t.Context(), io.Discard, options, bundle); reasonOf(err) != "SW_EXTENSION_SIGNATURE" {
		t.Fatalf("an untrusted signer: %v", err)
	}
	if err := signerAdd(io.Discard, options, "acme@example.com", filepath.Join(keys, "acme.pub")); err != nil {
		t.Fatal(err)
	}
	if err := signerAdd(io.Discard, options, "acme@example.com", filepath.Join(keys, "acme.pub")); reasonOf(err) != "SW_BUNDLE_SIGNER" {
		t.Fatalf("a second line for one principal: %v", err)
	}
	roots, err := os.ReadFile(filepath.Join(config, bundleSigners)) // #nosec G304 -- the test's own file.
	if err != nil || !strings.HasPrefix(string(roots), "acme@example.com namespaces=\"sw-bundle\" ssh-ed25519 ") {
		t.Fatalf("bundle-signers: %v %q", err, roots)
	}
	var out bytes.Buffer
	if err := providerInstallUntrusted(t.Context(), &out, options, bundle); err != nil {
		t.Fatal(err)
	}
	installedRoot := filepath.Join(stateDir, "bundles", "forge-test-connector")
	installed, ok := resolveActiveBundleDir(installedRoot)
	if !ok {
		t.Fatalf("expected active generation dir under %s", installedRoot)
	}
	var record map[string]any
	text, err := os.ReadFile(filepath.Join(installed, "install.json")) // #nosec G304 -- the test's own file.
	if err != nil || json.Unmarshal(text, &record) != nil {
		t.Fatalf("install.json: %v %s", err, text)
	}
	if record["trust"] != "untrusted" || record["signer"] != "acme@example.com" || record["executable"] != "acme-kind" {
		t.Fatalf("install.json: %v", record)
	}
	for _, name := range []string{"manifest.json", "schemas.json", "acme-kind", bundleSignature} {
		if _, err := os.Stat(filepath.Join(installed, name)); err != nil {
			t.Fatalf("%s was not installed: %v", name, err)
		}
	}

	// A file changed after signing.
	changed := prebuilt(t)
	if err := providerSign(t.Context(), io.Discard, changed, filepath.Join(keys, "acme")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(changed, "acme-kind"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil { // #nosec G306 -- a test executable.
		t.Fatal(err)
	}
	if err := providerInstallUntrusted(t.Context(), io.Discard, options, changed); reasonOf(err) != "SW_EXTENSION_SIGNATURE" {
		t.Fatalf("a changed executable: %v", err)
	}
	// A key nobody trusts.
	stranger := prebuilt(t)
	if err := providerSign(t.Context(), io.Discard, stranger, filepath.Join(keys, "stranger")); err != nil {
		t.Fatal(err)
	}
	if err := providerInstallUntrusted(t.Context(), io.Discard, options, stranger); reasonOf(err) != "SW_EXTENSION_SIGNATURE" {
		t.Fatalf("a stranger's key: %v", err)
	}
	// A package's source.
	source := prebuilt(t)
	if err := os.WriteFile(filepath.Join(source, "Cargo.toml"), []byte("[package]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := providerInstallUntrusted(t.Context(), io.Discard, options, source); reasonOf(err) != "SW_BUNDLE_PREBUILT" {
		t.Fatalf("a package's source: %v", err)
	}

	// list and remove.
	out.Reset()
	if err := signerList(&out, options); err != nil || !strings.Contains(out.String(), "acme@example.com\tssh-ed25519") {
		t.Fatalf("list: %v %q", err, out.String())
	}
	if err := signerRemove(io.Discard, options, "acme@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := signerRemove(io.Discard, options, "acme@example.com"); reasonOf(err) != "SW_BUNDLE_SIGNER" {
		t.Fatalf("a second remove: %v", err)
	}
	if err := providerInstallUntrusted(t.Context(), io.Discard, options, bundle); reasonOf(err) != "SW_EXTENSION_SIGNATURE" {
		t.Fatalf("a removed signer: %v", err)
	}
}
