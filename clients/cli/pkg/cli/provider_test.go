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
	"slices"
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
	if !strings.Contains(string(main), "http_stream") || !strings.Contains(string(main), "file_transfer") {
		t.Fatalf("src/main.rs lacks streaming file_transfer guidance:\n%s", main)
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
	if err == nil || !strings.Contains(err.Error(), "inside the Somewhere checkout") || !strings.Contains(err.Error(), "--in-tree") {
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
	if err := providerNewWithLang(t.Context(), io.Discard, dir, "boat-cloud", sdk, "", "ts", false); err != nil {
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
	assertProviderPackageWiring(t, dir, "boat-cloud", "@somewhere/provider-sdk")
	providerSrc, err := os.ReadFile(filepath.Join(dir, "src", "provider.ts")) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"describe.fileTransfer: true", "createBrokerStreamFileTransfer", "createExecFallbackFileTransfer", "Line::FileTransfer"} {
		if !strings.Contains(string(providerSrc), want) {
			t.Fatalf("src/provider.ts lacks FileTransfer guidance %q:\n%s", want, providerSrc)
		}
	}
	var parsed struct {
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(pkg, &parsed); err != nil || parsed.DevDependencies["@types/bun"] == "" {
		t.Fatalf("an out-of-tree package.json must bring its own @types/bun: %+v %v", parsed, err)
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
	if err := providerNewWithLang(t.Context(), io.Discard, filepath.Join(t.TempDir(), "x"), "demo", sdk, "", "python", false); err == nil {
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
	manifest := `{"bundle":"sw-kind-demo","provider":{"kind":"demo"}}`
	exePath := filepath.Join(bundleDir, "sw-kind-demo")
	if err := os.WriteFile(exePath, []byte(fakeBundleHelloScript(t, []byte(manifest), "demo")), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "schemas.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := installBuiltProviderBundle(&out, &globalOptions{}, bundleDir, exePath, bundleDir, "demo-eu", false); err != nil {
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

// assertProviderPackageWiring checks a scaffold against what
// tools/internal/checktier/wiring_test.go asks of every providers/compute/<kind>: bin, build
// and test in package.json, src/provider.ts importing the SDK, and a
// tsconfig.json that covers src and test. Out of tree the SDK is @somewhere/provider-sdk; in
// tree, its source by relative path.
func assertProviderPackageWiring(t *testing.T, dir, kind, sdkImport string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "package.json")) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatal(err)
	}
	var pkg struct {
		Bin     map[string]string `json:"bin"`
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		t.Fatalf("package.json: %v", err)
	}
	if pkg.Bin["sw-kind-"+kind] != "src/index.ts" {
		t.Fatalf("package.json bin = %v", pkg.Bin)
	}
	if pkg.Scripts["build"] != "bun build --compile --outfile target/release/sw-kind-"+kind+" src/index.ts" || pkg.Scripts["test"] != "bun test" {
		t.Fatalf("package.json scripts = %v", pkg.Scripts)
	}
	provider, err := os.ReadFile(filepath.Join(dir, "src", "provider.ts")) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`from "` + sdkImport + `"`, `kind: "` + kind + `"`, "export function create" + structName(kind) + "Provider()"} {
		if !strings.Contains(string(provider), want) {
			t.Fatalf("src/provider.ts lacks %s:\n%s", want, provider)
		}
	}
	index, err := os.ReadFile(filepath.Join(dir, "src", "index.ts")) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(index), "create"+structName(kind)+"Provider().runMain()") {
		t.Fatalf("src/index.ts:\n%s", index)
	}
	if _, err := os.Stat(filepath.Join(dir, "test", "provider.test.ts")); err != nil {
		t.Fatalf("test/provider.test.ts: %v", err)
	}
	tsconfig, err := os.ReadFile(filepath.Join(dir, "tsconfig.json")) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Include []string `json:"include"`
	}
	if err := json.Unmarshal(tsconfig, &config); err != nil {
		t.Fatalf("tsconfig.json: %v", err)
	}
	if strings.Join(config.Include, ",") != "src/**/*.ts,test/**/*.ts" {
		t.Fatalf("tsconfig.json include = %v", config.Include)
	}
	if binName, entry, err := bunTarget(dir); err != nil || binName != "sw-kind-"+kind || entry != "src/index.ts" {
		t.Fatalf("bunTarget = (%q, %q, %v)", binName, entry, err)
	}
}

func TestProviderNewInTreeWritesAWiredKindUnderProviders(t *testing.T) {
	fetchLock = false
	t.Cleanup(func() { fetchLock = true })
	sdk := fakeCheckout(t)
	if err := os.MkdirAll(filepath.Join(sdk, "providers", "compute"), 0o750); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(sdk, "providers", "compute", "acme-cloud")
	var out bytes.Buffer
	if err := providerNewWithLang(t.Context(), &out, dir, "acme-cloud", "", "", "ts", true); err != nil {
		t.Fatal(err)
	}
	assertProviderPackageWiring(t, dir, "acme-cloud", "../../../../sdk/ts/provider-sdk/src/index.ts")
	pkg, err := os.ReadFile(filepath.Join(dir, "package.json")) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pkg), `"file:../../../sdk/ts/provider-sdk"`) || strings.Contains(string(pkg), "devDependencies") {
		t.Fatalf("an in-tree package.json depends on the checkout's SDK by relative path, with the workspace's @types/bun:\n%s", pkg)
	}
	tsconfig, err := os.ReadFile(filepath.Join(dir, "tsconfig.json")) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tsconfig), `"extends": "../../../sdk/ts/provider-sdk/tsconfig.json"`) {
		t.Fatalf("tsconfig.json:\n%s", tsconfig)
	}
	if _, err := os.Stat(filepath.Join(dir, "GUIDE.md")); !os.IsNotExist(err) {
		t.Fatalf("an in-tree kind points at the SDK's GUIDE.md rather than copying it: %v", err)
	}
	if !strings.Contains(out.String(), "defaultMachineUsername") {
		t.Fatalf("the in-tree output names the CLI wiring left to do:\n%s", out.String())
	}
}

func TestProviderNewInTreeRefusesRustOutsideACheckoutAndOutsideProviders(t *testing.T) {
	fetchLock = false
	t.Cleanup(func() { fetchLock = true })
	sdk := fakeCheckout(t)
	if err := os.MkdirAll(filepath.Join(sdk, "providers", "compute"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		dir, kind, lang, want string
	}{
		"rust":              {filepath.Join(sdk, "providers", "compute", "acme"), "acme", "rust", "TypeScript kinds only"},
		"outside":           {filepath.Join(t.TempDir(), "acme"), "acme", "ts", "outside every one"},
		"not providers":     {filepath.Join(sdk, "kinds", "acme"), "acme", "ts", "providers/<family>/acme"},
		"name mismatch":     {filepath.Join(sdk, "providers", "compute", "other"), "acme", "ts", "providers/<family>/acme"},
		"unknown family":    {filepath.Join(sdk, "providers", "storage", "acme"), "acme", "ts", "not a provider family"},
		"nested too deeply": {filepath.Join(sdk, "providers", "compute", "x", "acme"), "acme", "ts", "providers/<family>/acme"},
	} {
		t.Run(name, func(t *testing.T) {
			err := providerNewWithLang(t.Context(), io.Discard, tc.dir, tc.kind, "", "", tc.lang, true)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// writeBuiltBundle is a built bundle as buildKind leaves it, naming the given destinations.
func writeBuiltBundle(t *testing.T, destinations string) (string, string) {
	t.Helper()
	bundleDir := filepath.Join(t.TempDir(), "bundle")
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(bundleDir, "sw-kind-demo")
	manifest := `{"bundle":"sw-kind-demo","provider":{"kind":"demo"},"destinations":` + destinations + `}`
	for name, text := range map[string]string{
		"sw-kind-demo":  fakeBundleHelloScript(t, []byte(manifest), "demo"),
		"manifest.json": manifest,
		"schemas.json":  `{}`,
	} {
		mode := os.FileMode(0o600)
		if name == "sw-kind-demo" {
			mode = 0o700
		}
		if err := os.WriteFile(filepath.Join(bundleDir, name), []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	return exePath, bundleDir
}

func TestProviderInstallWithDestinationsHintsAllowDestinations(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	exePath, bundleDir := writeBuiltBundle(t, `[{"id":"api"}]`)
	var out bytes.Buffer
	if err := installBuiltProviderBundle(&out, &globalOptions{}, "./acme", exePath, bundleDir, "", false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"{id: daemon-grants-sw-kind-demo, when: {principal: 'dmn_*', action: access.grant.v1, resources: ['access:bundle:sw-kind-demo@*']}, effect: allow}", "`sw provider install ./acme --allow-destinations`"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %s:\n%s", want, out.String())
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "somewhere", "policy.yaml")); !os.IsNotExist(err) {
		t.Fatalf("policy.yaml was written without --allow-destinations: %v", err)
	}
}

func TestProviderInstallAllowDestinationsWritesPolicyOnce(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	exePath, bundleDir := writeBuiltBundle(t, `[{"id":"api"}]`)
	var out bytes.Buffer
	if err := installBuiltProviderBundle(&out, &globalOptions{}, ".", exePath, bundleDir, "", true); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(home, ".config", "somewhere", "policy.yaml")
	info, err := os.Stat(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("a new policy.yaml is %v, want 0600", info.Mode().Perm())
	}
	first, err := os.ReadFile(policyPath) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatal(err)
	}
	assertGrantStatements(t, first, 1)
	if !strings.Contains(out.String(), "Added statement daemon-grants-sw-kind-demo") {
		t.Fatalf("output:\n%s", out.String())
	}
	out.Reset()
	if err := installBuiltProviderBundle(&out, &globalOptions{}, ".", exePath, bundleDir, "", true); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(policyPath) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) || !strings.Contains(out.String(), "already holds statement") {
		t.Fatalf("a repeat install changed policy.yaml or said so wrongly:\n%s\n%s", second, out.String())
	}
}

func TestProviderInstallAllowDestinationsWithoutDestinationsLeavesPolicyAlone(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	exePath, bundleDir := writeBuiltBundle(t, `[]`)
	if err := installBuiltProviderBundle(io.Discard, &globalOptions{}, ".", exePath, bundleDir, "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "somewhere", "policy.yaml")); !os.IsNotExist(err) {
		t.Fatalf("policy.yaml was written for a bundle with no destinations: %v", err)
	}
}

func TestAllowBundleDestinationsKeepsExistingRulesCommentsAndMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	existing := "# The owner's rules.\nlayer: user\nversion: 1\nstatements:\n  - id: agents-ask-before-delete # keep asking\n    when: {action: \"machine.delete.*\", principal: \"agent:*\"}\n    effect: ask\nlends: []\n"
	if err := os.WriteFile(path, []byte(existing), 0o640); err != nil {
		t.Fatal(err)
	}
	added, err := allowBundleDestinations(path, "sw-kind-acme")
	if err != nil || !added {
		t.Fatalf("added=%v err=%v", added, err)
	}
	text, err := os.ReadFile(path) // #nosec G304 -- written by the test.
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# The owner's rules.", "# keep asking", "id: agents-ask-before-delete", "lends: []"} {
		if !strings.Contains(string(text), want) {
			t.Fatalf("policy.yaml lost %q:\n%s", want, text)
		}
	}
	assertGrantStatements(t, text, 2)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %v, want the existing 0640", info.Mode().Perm())
	}
	for _, bad := range []string{"- a\n- b\n", "statements: {a: b}\n", "layer: [\n"} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := allowBundleDestinations(path, "sw-kind-acme"); err == nil {
			t.Fatalf("a malformed policy.yaml was rewritten: %q", bad)
		}
		if text, _ := os.ReadFile(path); string(text) != bad { // #nosec G304 -- written by the test.
			t.Fatalf("a refused policy.yaml changed: %q", text)
		}
	}
	if err := os.WriteFile(path, []byte("layer: user\nversion: 1\nstatements:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if added, err := allowBundleDestinations(path, "sw-kind-acme"); err != nil || !added {
		t.Fatalf("an empty statements key: added=%v err=%v", added, err)
	}
}

// assertGrantStatements parses policy text as the policy layer swd reads, and checks it holds
// count statements with exactly one daemon grant for sw-kind-demo or sw-kind-acme.
func assertGrantStatements(t *testing.T, text []byte, count int) {
	t.Helper()
	var layer struct {
		Layer      string `yaml:"layer"`
		Version    int    `yaml:"version"`
		Statements []struct {
			ID   string `yaml:"id"`
			When struct {
				Principal string   `yaml:"principal"`
				Action    string   `yaml:"action"`
				Resources []string `yaml:"resources"`
			} `yaml:"when"`
			Effect string `yaml:"effect"`
		} `yaml:"statements"`
	}
	if err := yaml.Unmarshal(text, &layer); err != nil {
		t.Fatalf("policy.yaml: %v\n%s", err, text)
	}
	if layer.Layer != "user" || layer.Version != 1 || len(layer.Statements) != count {
		t.Fatalf("policy.yaml layer=%q version=%d statements=%d, want user 1 %d:\n%s", layer.Layer, layer.Version, len(layer.Statements), count, text)
	}
	grants := 0
	for _, s := range layer.Statements {
		if !strings.HasPrefix(s.ID, "daemon-grants-") {
			continue
		}
		grants++
		bundle := strings.TrimPrefix(s.ID, "daemon-grants-")
		if s.When.Principal != "dmn_*" || s.When.Action != "access.grant.v1" || strings.Join(s.When.Resources, ",") != "access:bundle:"+bundle+"@*" || s.Effect != "allow" {
			t.Fatalf("grant statement %+v:\n%s", s, text)
		}
	}
	if grants != 1 {
		t.Fatalf("%d grant statements, want 1:\n%s", grants, text)
	}
}

func TestBundleInstallRefusesAllowDestinationsForUntrustedBundles(t *testing.T) {
	command := newBundleInstallCommand(&globalOptions{}, daemonPaths{}, "install")
	command.SetArgs([]string{t.TempDir(), "--untrusted", "--allow-destinations"})
	command.SetOut(io.Discard)
	command.SetErr(io.Discard)
	err := command.Execute()
	var cliErr *clierror.Error
	if !errors.As(err, &cliErr) || cliErr.Code != "SW_ARGUMENTS_INVALID" {
		t.Fatalf("err = %v", err)
	}
}

func TestTypeScriptBuildModalBridgeBaseResolution(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "config")
	bundlesRoot := filepath.Join(dir, "bundles")
	cfgPath := filepath.Join(cfgDir, "config.toml")
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		t.Fatal(err)
	}
	genDir := filepath.Join(bundlesRoot, "sw-kind-modal", "abc123")
	if err := os.MkdirAll(genDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundlesRoot, "sw-kind-modal", ".current"), []byte("abc123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := `{"destinations":[{"name":"modal","base":"https://ws--forge-modal-bridge-api.modal.run/"}]}`
	if err := os.WriteFile(filepath.Join(genDir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}

	// Non-modal bundles never inline MODAL_BRIDGE_BASE.
	t.Setenv("MODAL_BRIDGE_BASE", "https://env.modal.run")
	if args, env := typeScriptBuildArgsAndEnv("sw-kind-boat", cfgPath, bundlesRoot); args != nil || env != nil {
		t.Fatalf("non-modal got args=%v env=%v, want nil", args, env)
	}

	// 1. Env var wins and trims trailing slash; only MODAL_BRIDGE_BASE* is inlined.
	args, env := typeScriptBuildArgsAndEnv("sw-kind-modal", cfgPath, bundlesRoot)
	if !slices.Equal(args, []string{"--env=MODAL_BRIDGE_BASE*"}) || env["MODAL_BRIDGE_BASE"] != "https://env.modal.run" || len(env) != 1 {
		t.Fatalf("env override got args=%v env=%v", args, env)
	}

	// 2. Without env var, secrets.env wins over installed manifest (ignoring tokens and comments).
	t.Setenv("MODAL_BRIDGE_BASE", "")
	secretsEnv := "# comment\nMODAL_BRIDGE_TOKEN=super-secret\nexport MODAL_BRIDGE_BASE=\"https://secrets.modal.run/\"\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "secrets.env"), []byte(secretsEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	args, env = typeScriptBuildArgsAndEnv("sw-kind-modal", cfgPath, bundlesRoot)
	if !slices.Equal(args, []string{"--env=MODAL_BRIDGE_BASE*"}) || env["MODAL_BRIDGE_BASE"] != "https://secrets.modal.run" || len(env) != 1 {
		t.Fatalf("secrets.env fallback got args=%v env=%v", args, env)
	}

	// 3. Without env or secrets.env, falls back to active installed manifest.
	if err := os.Remove(filepath.Join(cfgDir, "secrets.env")); err != nil {
		t.Fatal(err)
	}
	args, env = typeScriptBuildArgsAndEnv("sw-kind-modal", cfgPath, bundlesRoot)
	if !slices.Equal(args, []string{"--env=MODAL_BRIDGE_BASE*"}) || env["MODAL_BRIDGE_BASE"] != "https://ws--forge-modal-bridge-api.modal.run" {
		t.Fatalf("installed manifest fallback got args=%v env=%v", args, env)
	}

	// 4. Placeholder default in installed manifest is ignored.
	placeholder := `{"destinations":[{"name":"modal","base":"https://forge-modal-bridge.modal.run"}]}`
	if err := os.WriteFile(filepath.Join(genDir, "manifest.json"), []byte(placeholder), 0o600); err != nil {
		t.Fatal(err)
	}
	if args, env := typeScriptBuildArgsAndEnv("sw-kind-modal", cfgPath, bundlesRoot); args != nil || env != nil {
		t.Fatalf("placeholder manifest should not be inlined, got args=%v env=%v", args, env)
	}
}
