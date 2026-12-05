package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"gopkg.in/yaml.v3"
)

// fakeCheckout is a directory shaped like a Forge checkout at one commit: sdk/rust, its
// guide, boundary.toml and a lock.
func fakeCheckout(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for name, text := range map[string]string{
		"sdk/rust/Cargo.toml":              "[package]\nname = \"sw-sdk\"\n",
		"sdk/rust/GUIDE.md":                "# Writing a provider kind\n",
		"sdk/ts/provider-sdk/package.json": "{\"name\":\"@somewhere/provider-sdk\"}\n",
		"sdk/ts/provider-sdk/GUIDE.md":     "# Writing a Forge provider kind in TypeScript\n",
		"boundary.toml":                    "[allowed]\n",
		"Cargo.lock":                       "version = 4\n",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"-c", "user.name=t", "-c", "user.email=t@example.com", "add", "."},
		{"-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "the checkout"},
	} {
		command := exec.Command("git", append([]string{"-C", root}, args...)...) // #nosec G204 -- git in the test's own directory.
		if out, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	return root
}

func TestProviderNewWritesAKindPinnedToTheCheckoutsCommit(t *testing.T) {
	fetchLock = false
	t.Cleanup(func() { fetchLock = true })
	sdk := fakeCheckout(t)
	dir := filepath.Join(t.TempDir(), "acme")
	if err := providerNew(t.Context(), io.Discard, dir, "acme-cloud", sdk, ""); err != nil {
		t.Fatal(err)
	}
	head, err := exec.Command("git", "-C", sdk, "rev-parse", "HEAD").Output() // #nosec G204 -- the test's checkout.
	if err != nil {
		t.Fatal(err)
	}
	cargo, err := os.ReadFile(filepath.Join(dir, "Cargo.toml")) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"name = \"sw-kind-acme-cloud\"", "git = \"file://" + sdk + "\"", "rev = \"" + strings.TrimSpace(string(head)) + "\"", "[workspace]"} {
		if !strings.Contains(string(cargo), want) {
			t.Fatalf("Cargo.toml lacks %s:\n%s", want, cargo)
		}
	}
	main, err := os.ReadFile(filepath.Join(dir, "src", "main.rs")) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(main), "pub struct AcmeCloud") || !strings.Contains(string(main), "sw_sdk::main!(AcmeCloud);") {
		t.Fatalf("src/main.rs:\n%s", main)
	}
	for _, name := range []string{"Cargo.lock", "conform.yaml", "GUIDE.md"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	file, err := readConformFile(dir)
	if err != nil || file.Configuration == nil {
		t.Fatalf("the scaffold's conform.yaml: %+v %v", file, err)
	}
}

func TestProviderNewRefusesADirectoryInsideACheckoutAndABadKind(t *testing.T) {
	fetchLock = false
	t.Cleanup(func() { fetchLock = true })
	sdk := fakeCheckout(t)
	err := providerNew(t.Context(), io.Discard, filepath.Join(sdk, "kinds", "acme"), "acme", sdk, "")
	if err == nil || !strings.Contains(err.Error(), "inside the Somewhere checkout") {
		t.Fatalf("a kind inside the checkout: %v", err)
	}
	if err := providerNew(t.Context(), io.Discard, filepath.Join(t.TempDir(), "k"), "Acme Cloud", sdk, ""); err == nil {
		t.Fatal("a kind named with capitals and a space was written")
	}
}

func TestConformYAMLRefusesAnUnknownMemberAndReadsRootsFromItsDirectory(t *testing.T) {
	dir := t.TempDir()
	write := func(text string) {
		if err := os.WriteFile(filepath.Join(dir, "conform.yaml"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("configuration: {cloud: x}\ncredentials: {cloud: TOKEN}\nroots: ca.pem\n")
	file, err := readConformFile(dir)
	if err != nil || file.Credentials["cloud"] != "TOKEN" || file.Roots != filepath.Join(dir, "ca.pem") {
		t.Fatalf("%+v %v", file, err)
	}
	write("configuration: {}\nsecret: hunter2\n")
	if _, err := readConformFile(dir); err == nil {
		t.Fatal("an unknown member was read")
	}
}

func TestProviderNewTypeScriptWritesScaffoldAndTargetResolves(t *testing.T) {
	fetchLock = false
	t.Cleanup(func() { fetchLock = true })
	sdk := fakeCheckout(t)
	dir := filepath.Join(t.TempDir(), "boat-cloud")
	if err := providerNewWithLang(t.Context(), io.Discard, dir, "boat-cloud", sdk, "", "ts"); err != nil {
		t.Fatal(err)
	}
	pkg, err := os.ReadFile(filepath.Join(dir, "package.json")) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"sw-kind-boat-cloud"`, `"@somewhere/provider-sdk"`, "file:" + filepath.ToSlash(filepath.Join(sdk, "sdk", "ts", "provider-sdk"))} {
		if !strings.Contains(string(pkg), want) {
			t.Fatalf("package.json lacks %s:\n%s", want, pkg)
		}
	}
	index, err := os.ReadFile(filepath.Join(dir, "src", "index.ts")) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(index), `kind: "boat-cloud"`) || !strings.Contains(string(index), "defineComputeProvider") {
		t.Fatalf("src/index.ts:\n%s", index)
	}
	for _, name := range []string{"tsconfig.json", "conform.yaml", "GUIDE.md", ".gitignore"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	binName, entry, err := bunTarget(dir)
	if err != nil || binName != "sw-kind-boat-cloud" || entry != "src/index.ts" {
		t.Fatalf("bunTarget = (%q, %q, %v)", binName, entry, err)
	}
	if err := providerNewWithLang(t.Context(), io.Discard, filepath.Join(t.TempDir(), "x"), "demo", sdk, "", "python"); err == nil {
		t.Fatal("unsupported --lang was accepted")
	}
}

func TestUpsertConfigInstancePreservesExistingYAMLAndRefusesKindConflict(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	initial := "fleet:\n  local_name: dev\ninstances:\n  - id: firecracker\n    kind: firecracker\n    configuration:\n      cpus: 4\n"
	if err := os.WriteFile(configPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	added, err := upsertConfigInstance(configPath, "gcp-eu", "gcp")
	if err != nil || !added {
		t.Fatalf("first upsert: added=%v err=%v", added, err)
	}
	text, err := os.ReadFile(configPath) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"local_name: dev", "id: firecracker", "cpus: 4", "id: gcp-eu", "kind: gcp"} {
		if !strings.Contains(string(text), want) {
			t.Fatalf("config.yaml missing %q:\n%s", want, text)
		}
	}
	// Repeating the same instance & kind is idempotent.
	added, err = upsertConfigInstance(configPath, "gcp-eu", "gcp")
	if err != nil || added {
		t.Fatalf("repeat upsert: added=%v err=%v", added, err)
	}
	// Conflicting kind for an existing instance ID is refused.
	if _, err := upsertConfigInstance(configPath, "gcp-eu", "boat"); err == nil {
		t.Fatal("conflicting kind overwrite was allowed")
	}
}

func TestProviderInstallInstanceDefaultsToGlobalConfigTOML(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	bundleDir := filepath.Join(t.TempDir(), "bundle")
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(bundleDir, "sw-kind-demo")
	if err := os.WriteFile(exePath, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "manifest.json"), []byte(`{"bundle":"sw-kind-demo","provider":{"kind":"demo"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "schemas.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := installBuiltProviderBundle(&out, &globalOptions{}, exePath, bundleDir, "demo-eu"); err != nil {
		t.Fatalf("installBuiltProviderBundle: %v", err)
	}

	wantPath := filepath.Join(home, ".config", "somewhere", "config.toml")
	if got := config.GlobalPath(home); got != wantPath {
		t.Fatalf("GlobalPath = %q, want %q", got, wantPath)
	}
	raw, err := os.ReadFile(wantPath) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatalf("expected %s to exist: %v", wantPath, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "somewhere", "forge.yaml")); !os.IsNotExist(err) {
		t.Fatalf("legacy forge.yaml should not be created")
	}

	var parsed struct {
		Instances []struct {
			ID   string `toml:"id"`
			Kind string `toml:"kind"`
		} `toml:"instances"`
	}
	if _, err := toml.Decode(string(raw), &parsed); err != nil {
		t.Fatalf("config.toml invalid TOML: %v\n%s", err, raw)
	}
	if len(parsed.Instances) != 1 || parsed.Instances[0].ID != "demo-eu" || parsed.Instances[0].Kind != "demo" {
		t.Fatalf("unexpected instances in config.toml: %+v\n%s", parsed.Instances, raw)
	}

	// Verify config.Load discovers and loads the written config.toml without error.
	if _, err := config.Load(config.Options{
		HomeDir:   home,
		Username:  "dev",
		LookupEnv: func(string) (string, bool) { return "", false },
	}); err != nil {
		t.Fatalf("config.Load(%s): %v", wantPath, err)
	}

	// Idempotent repeat and conflict refusal on TOML.
	added, err := upsertConfigInstance(wantPath, "demo-eu", "demo")
	if err != nil || added {
		t.Fatalf("repeat TOML upsert: added=%v err=%v", added, err)
	}
	if _, err := upsertConfigInstance(wantPath, "demo-eu", "other"); err == nil {
		t.Fatal("conflicting kind overwrite in TOML was allowed")
	}
}

func TestUpsertConfigInstanceConcurrentPreservesAllInstancesAndWritesSidecar(t *testing.T) {
	for _, filename := range []string{"config.toml", "config.yaml"} {
		t.Run(filename, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, filename)
			const workers = 6
			var wg sync.WaitGroup
			errs := make(chan error, workers)
			start := make(chan struct{})
			for i := range workers {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					<-start
					id := fmt.Sprintf("inst-%d", idx)
					added, err := upsertConfigInstance(cfgPath, id, "demo")
					if err != nil {
						errs <- fmt.Errorf("%s: %w", id, err)
						return
					}
					if !added {
						errs <- fmt.Errorf("%s: expected added=true", id)
					}
				}(i)
			}
			close(start)
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Fatal(err)
			}

			raw, err := os.ReadFile(cfgPath) // #nosec G304 -- written by the test.
			if err != nil {
				t.Fatal(err)
			}
			for i := range workers {
				want := fmt.Sprintf("inst-%d", i)
				if !strings.Contains(string(raw), want) {
					t.Fatalf("%s lost concurrent instance %q:\n%s", filename, want, raw)
				}
			}
			// Verify the shared lock file and writer sidecar were used.
			if _, err := os.Stat(cfgPath + ".lock"); err != nil {
				t.Fatalf("expected shared lock file %s.lock: %v", cfgPath, err)
			}
			if _, err := os.Stat(cfgPath + ".writer.json"); err != nil {
				t.Fatalf("expected writer sidecar %s.writer.json: %v", cfgPath, err)
			}
		})
	}
}

func runProviderAddCLI(t *testing.T, socket string, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	root := NewRootCommand(Dependencies{
		Out:          &stdout,
		ErrOut:       &stderr,
		DaemonSocket: socket,
	})
	root.SetArgs(append([]string{"provider", "add"}, args...))
	err := root.Execute()
	return stdout.String(), stderr.String(), err
}

func TestProviderAddBuiltinKindsAndDefaultInstances(t *testing.T) {
	t.Run("apple defaults to local and docker falls back to docker when local is taken", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		absentSocket := filepath.Join(t.TempDir(), "absent.sock")

		stdout, _, err := runProviderAddCLI(t, absentSocket, "apple", "-o", "json")
		if err != nil {
			t.Fatalf("sw provider add apple: %v", err)
		}
		var res providerAddResult
		if err := json.Unmarshal([]byte(stdout), &res); err != nil {
			t.Fatalf("decode json: %v\n%s", err, stdout)
		}
		if res.Instance != "local" || res.Kind != "apple" || !res.Added || res.DaemonReloaded {
			t.Fatalf("unexpected apple result: %+v", res)
		}

		// Second add of docker when local=apple chooses default instance "docker".
		stdout, _, err = runProviderAddCLI(t, absentSocket, "docker", "-o", "yaml")
		if err != nil {
			t.Fatalf("sw provider add docker: %v", err)
		}
		var yamlRes providerAddResult
		if err := yaml.Unmarshal([]byte(stdout), &yamlRes); err != nil {
			t.Fatalf("decode yaml: %v\n%s", err, stdout)
		}
		if yamlRes.Instance != "docker" || yamlRes.Kind != "docker" || !yamlRes.Added {
			t.Fatalf("unexpected docker result: %+v", yamlRes)
		}

		// Repeat add of docker is idempotent (added=false).
		stdout, _, err = runProviderAddCLI(t, absentSocket, "docker", "-o", "json")
		if err != nil {
			t.Fatalf("repeat sw provider add docker: %v", err)
		}
		var repeatRes providerAddResult
		if err := json.Unmarshal([]byte(stdout), &repeatRes); err != nil {
			t.Fatal(err)
		}
		if repeatRes.Instance != "docker" || repeatRes.Added {
			t.Fatalf("repeat docker add should be idempotent, got %+v", repeatRes)
		}

		// Explicit --instance conflict against existing local=apple is refused.
		_, _, err = runProviderAddCLI(t, absentSocket, "docker", "--instance", "local")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_PROVIDER_INSTANCE_CONFLICT" {
			t.Fatalf("expected SW_PROVIDER_INSTANCE_CONFLICT, got %v", err)
		}

		// Invalid instance ID is refused.
		_, _, err = runProviderAddCLI(t, absentSocket, "docker", "--instance", "Bad_ID")
		if !errors.As(err, &typed) || typed.Code != "SW_PROVIDER_INSTANCE_INVALID" {
			t.Fatalf("expected SW_PROVIDER_INSTANCE_INVALID, got %v", err)
		}
	})

	t.Run("docker defaults to local on unconfigured host and is idempotent", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		absentSocket := filepath.Join(t.TempDir(), "absent.sock")

		stdout, _, err := runProviderAddCLI(t, absentSocket, "docker", "-o", "json")
		if err != nil {
			t.Fatalf("sw provider add docker: %v", err)
		}
		var res providerAddResult
		if err := json.Unmarshal([]byte(stdout), &res); err != nil {
			t.Fatal(err)
		}
		if res.Instance != "local" || res.Kind != "docker" || !res.Added {
			t.Fatalf("expected local/docker added=true, got %+v", res)
		}

		// Repeat call resolves to local again and is idempotent.
		stdout, _, err = runProviderAddCLI(t, absentSocket, "docker", "-o", "json")
		if err != nil {
			t.Fatalf("repeat sw provider add docker: %v", err)
		}
		var res2 providerAddResult
		if err := json.Unmarshal([]byte(stdout), &res2); err != nil {
			t.Fatal(err)
		}
		if res2.Instance != "local" || res2.Added {
			t.Fatalf("expected local/docker added=false on repeat, got %+v", res2)
		}
	})

	t.Run("firecracker defaults to local and supports explicit --config", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "custom", "config.toml")
		absentSocket := filepath.Join(t.TempDir(), "absent.sock")

		var stdout, stderr bytes.Buffer
		root := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stderr, DaemonSocket: absentSocket})
		root.SetArgs([]string{"--config", cfgPath, "provider", "add", "firecracker", "-o", "quiet"})
		if err := root.Execute(); err != nil {
			t.Fatalf("sw --config ... provider add firecracker: %v", err)
		}
		if strings.TrimSpace(stdout.String()) != "local" {
			t.Fatalf("quiet output = %q, want %q", stdout.String(), "local")
		}
		kind, found, err := config.InstanceKind(cfgPath, "local")
		if err != nil || !found || kind != "firecracker" {
			t.Fatalf("InstanceKind(local) = (%q, %v, %v), want (firecracker, true, nil)", kind, found, err)
		}
	})
}

func TestProviderAddInstalledBundleAndUnknownKindRefusal(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	absentSocket := filepath.Join(t.TempDir(), "absent.sock")

	// Unknown kind without an installed bundle fails with SW_PROVIDER_KIND_UNKNOWN.
	_, _, err := runProviderAddCLI(t, absentSocket, "boat")
	var typed *clierror.Error
	if !errors.As(err, &typed) || typed.Code != "SW_PROVIDER_KIND_UNKNOWN" {
		t.Fatalf("expected SW_PROVIDER_KIND_UNKNOWN, got %v", err)
	}
	if !strings.Contains(typed.Hint, "sw provider install") || !strings.Contains(typed.Hint, "sw provider search") {
		t.Fatalf("expected install/search hint, got %q", typed.Hint)
	}

	// Install a bundle with manifest.json naming provider.kind = "boat".
	bundleDir := filepath.Join(home, ".config", "somewhere", "bundles", "sw-kind-boat")
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "manifest.json"), []byte(`{"bundle":"sw-kind-boat","provider":{"kind":"boat"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, _, err := runProviderAddCLI(t, absentSocket, "boat", "-o", "json")
	if err != nil {
		t.Fatalf("sw provider add boat with installed bundle: %v", err)
	}
	var res providerAddResult
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatal(err)
	}
	if res.Instance != "boat" || res.Kind != "boat" || !res.Added {
		t.Fatalf("unexpected boat result: %+v", res)
	}

	// Also supports a bundle matched by directory name (<kind>) and explicit --instance.
	exeDir := filepath.Join(home, ".config", "somewhere", "bundles", "exe")
	if err := os.MkdirAll(exeDir, 0o750); err != nil {
		t.Fatal(err)
	}
	stdout, _, err = runProviderAddCLI(t, absentSocket, "exe", "--instance", "exe-dev", "-o", "json")
	if err != nil {
		t.Fatalf("sw provider add exe --instance exe-dev: %v", err)
	}
	var exeRes providerAddResult
	if err := json.Unmarshal([]byte(stdout), &exeRes); err != nil {
		t.Fatal(err)
	}
	if exeRes.Instance != "exe-dev" || exeRes.Kind != "exe" || !exeRes.Added {
		t.Fatalf("unexpected exe result: %+v", exeRes)
	}
}

func TestProviderAddSignalsRunningDaemonGiveWay(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	h := newDaemonHome(t, "v1.4.0")
	running := kernel.DaemonRow{Daemon: "dmn_add", Build: "swd v1.4.0 c0ffee", Epoch: 1, API: speaks}
	next := kernel.DaemonRow{Daemon: "dmn_add", Build: "swd v1.4.0 c0ffee", Epoch: 2, API: speaks}
	d := h.serve(running, next)

	stdout, _, err := runProviderAddCLI(t, h.setup.socket, "docker", "-o", "json")
	if err != nil {
		t.Fatalf("sw provider add docker with live daemon: %v", err)
	}
	var res providerAddResult
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatal(err)
	}
	if !res.Added || !res.DaemonReloaded || res.Instance != "local" {
		t.Fatalf("expected added=true daemon_reloaded=true, got %+v", res)
	}
	d.mu.Lock()
	gaveWay := append([]string(nil), d.gaveWay...)
	d.mu.Unlock()
	if len(gaveWay) != 1 || gaveWay[0] != "dmn_add "+kernel.CapabilityGiveWay {
		t.Fatalf("expected one give-way intent on live daemon, got %v", gaveWay)
	}

	// Idempotent repeat does NOT change config and does NOT trigger another give-way.
	stdout, _, err = runProviderAddCLI(t, h.setup.socket, "docker")
	if err != nil {
		t.Fatalf("repeat sw provider add docker: %v", err)
	}
	if !strings.Contains(stdout, "already registered") {
		t.Fatalf("expected idempotent human message, got %q", stdout)
	}
	d.mu.Lock()
	gaveWayCount := len(d.gaveWay)
	d.mu.Unlock()
	if gaveWayCount != 1 {
		t.Fatalf("idempotent repeat must not send give-way again, got %d", gaveWayCount)
	}
}
