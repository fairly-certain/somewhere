package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// forge provider writes, checks and installs a provider kind built outside every Forge
// checkout on forge-sdk (docs/proposals/forge/core-platform/provider-kinds-k3.md). new writes
// the package, conform builds it and runs forge-conform against it as forged would host it,
// and install copies its executable and manifest into the bundle store, from where forged
// serves it once it restarts.

// fetchLock is whether new runs cargo fetch to complete the kind's lock; tests turn it off.
var fetchLock = true

// kindName is a provider kind's name, as the SDK's Kind::NAME takes it.
var kindName = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")

// conformFile is conform.yaml: what the conformance run needs that the kind's code cannot say.
type conformFile struct {
	// Configuration is the instance configuration the run uses.
	Configuration map[string]any "yaml:\"configuration\" json:\"configuration\""
	// Spec is what the suite creates; the kind's default when absent.
	Spec map[string]any "yaml:\"spec,omitempty\" json:\"spec,omitempty\""
	// Seeded names a machine the instance lists before the run, when there is one.
	Seeded string "yaml:\"seeded,omitempty\" json:\"seeded,omitempty\""
	// NoPartial says why one machine's read cannot fail alone, when it cannot.
	NoPartial string "yaml:\"no_partial,omitempty\" json:\"no_partial,omitempty\""
	// Credentials name, for each HTTPS destination, the environment variable that holds its
	// secret. forge reads it and passes it to forge-conform on standard input.
	Credentials map[string]string "yaml:\"credentials,omitempty\" json:\"-\""
	// Roots is a PEM file of extra TLS roots for the run's broker: a test server's.
	Roots string "yaml:\"roots,omitempty\" json:\"roots,omitempty\""
}

// conformPlan is what forge-conform reads: the bundle, the run's settings and where the
// report goes.
type conformPlan struct {
	conformFile
	Bundle     string "json:\"bundle\""
	Executable string "json:\"executable\""
	Report     string "json:\"report\""
	Broker     string "json:\"broker,omitempty\""
	Untrusted  bool   "json:\"untrusted,omitempty\""
}

func newProviderCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{
		Use:     "provider",
		Aliases: []string{"providers"},
		Short:   "List, write, check and install compute provider kinds",
		Args:    cobra.NoArgs,
		Long:    "Lists configured provider instances (with live pricing and quotas), writes a provider kind's package, checks it with the conformance suite as swd would host it, and installs it\nbeside config.toml. A kind is a Cargo package with one dependency, sw-sdk, and one implementation of its Kind\ntrait; GUIDE.md in the package is the SDK's guide.",
	}
	var kind, sdk, rev, lang string
	var inTree bool
	newCommand := &cobra.Command{
		Use:   "new <directory>",
		Short: "Write a provider kind's package (Rust with sw-sdk, or TypeScript with @somewhere/provider-sdk)",
		Args:  cobra.ExactArgs(1),
		Long: "Writes a kind that lists nothing, with each method's duty in a comment, into a new directory outside every\n" +
			"Somewhere checkout. Defaults to Rust (--lang rust) on sw-sdk; pass --lang ts for a TypeScript/Bun package on\n" +
			"@somewhere/provider-sdk. With --in-tree (TypeScript only), writes it inside a Somewhere checkout at\n" +
			"providers/<family>/<kind>, on the checkout's own SDK by relative path, laid out as the in-tree providers are.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return providerNewWithLang(cmd.Context(), cmd.OutOrStdout(), args[0], kind, sdk, rev, lang, inTree)
		},
	}
	newCommand.Flags().StringVar(&kind, "kind", "", "The provider kind's name, such as acme-cloud")
	newCommand.Flags().StringVar(&sdk, "sdk", "", "The Somewhere checkout the SDK is built from; SOMEWHERE_SDK, or the checkout this sw was built in, when unset")
	newCommand.Flags().StringVar(&rev, "rev", "", "The commit of the checkout to pin (Rust only); its HEAD when unset")
	newCommand.Flags().StringVar(&lang, "lang", "rust", "Provider implementation language: rust or ts")
	newCommand.Flags().BoolVar(&inTree, "in-tree", false, "Write the kind inside a Somewhere checkout at providers/<family>/<kind> (TypeScript only)")
	_ = newCommand.MarkFlagRequired("kind")

	conformCommand := &cobra.Command{
		Use:   "conform [directory]",
		Short: "Build a provider kind and run the conformance suite against it as swd would host it",
		Args:  cobra.MaximumNArgs(1),
		Long:  "Builds the kind (Cargo for Rust packages, Bun single-file compile for TypeScript packages), writes its manifest,\nand runs sw-conform: the kind's process started in swd's box, every conformance line run through it, faults\ninjected at the pipe and the broker. Exits 0 when no part failed or was skipped, 1 otherwise, and 2 when the run\ncould not start. The report is target/sw-conform/report.json.",
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			return providerConform(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), dir)
		},
	}

	command.AddCommand(
		newProviderAddCommand(options, daemon),
		newProviderSetupCommand(options, daemon),
		newProviderListCommand(options, daemon),
		newProviderBenchCommand(options),
		newCommand,
		conformCommand,
		newBundleInstallCommand(options, daemon, "Install a provider kind's bundle into the canonical bundles store, and say which generation swd runs now"),
		newProviderSignCommand(),
		newProviderSignerCommand(options),
		newProviderSearchCommand(options),
		newProviderOutdatedCommand(options, daemon),
		newProviderUpdateCommand(options, daemon),
		newProviderRollbackCommand(options, daemon),
		newProviderLockCommand(options, daemon),
	)
	return command
}

// newBundleInstallCommand is install, under both sw provider and sw admin bundle.
func newBundleInstallCommand(options *globalOptions, daemon daemonPaths, short string) *cobra.Command {
	var instance string
	var untrusted, allowDestinations bool
	command := &cobra.Command{
		Use:   "install [directory]",
		Short: short,
		Args:  cobra.MaximumNArgs(1),
		Long: "Builds the kind, writes its manifest and copies the executable, manifest.json and schemas.json into\n" +
			"the canonical bundles/<bundle>/ store, with install.json recording the executable's SHA-256 and the digest of the\n" +
			"last conformance report of the same build, when there is one. When --instance is set, also registers the instance\n" +
			"in ~/.config/somewhere/config.toml (preserving existing instances). When --allow-destinations is set and the bundle\n" +
			"names destinations, adds the statement that lets swd grant them to policy.yaml beside config.toml.\n" +
			"swd keeps running the generation it has until it restarts. Install restarts nothing: it prints the generation\n" +
			"installed, the one running now and the command that switches.",
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			if untrusted {
				if allowDestinations {
					return clierror.New("SW_ARGUMENTS_INVALID", "--allow-destinations installs a policy statement for a bundle built here; review an untrusted bundle's destinations and write its statement in policy.yaml yourself")
				}
				return providerInstallUntrustedWithDaemon(cmd.Context(), cmd.OutOrStdout(), options, daemon, dir)
			}
			return providerInstallWithDaemon(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), options, daemon, dir, instance, allowDestinations)
		},
	}
	command.Flags().StringVar(&instance, "instance", "", "An instance ID to register in ~/.config/somewhere/config.toml's instances list")
	command.Flags().BoolVar(&untrusted, "untrusted", false, "Install a third party's prebuilt, signed bundle from the directory with trust untrusted; Somewhere never builds it")
	command.Flags().BoolVar(&allowDestinations, "allow-destinations", false, "Add the policy.yaml statement that lets swd grant the bundle's declared destinations, when it names any")
	return command
}

// forgeCheckout answers whether dir is inside a Forge checkout, and which.
func forgeCheckout(dir string) (string, bool) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}
	for d := abs; ; d = filepath.Dir(d) {
		if fileExists(filepath.Join(d, "sdk", "rust", "Cargo.toml")) && fileExists(filepath.Join(d, "boundary.toml")) {
			return d, true
		}
		if filepath.Dir(d) == d {
			return "", false
		}
	}
}

// sdkCheckout is the Forge checkout forge-sdk comes from: the flag, SOMEWHERE_SDK, or the
// checkout this executable sits in.
func sdkCheckout(flag string) (string, error) {
	for _, candidate := range []string{flag, os.Getenv("SOMEWHERE_SDK")} {
		if candidate != "" {
			if root, ok := forgeCheckout(candidate); ok {
				return root, nil
			}
			return "", fmt.Errorf("%s is not a Somewhere checkout: it has no sdk/rust", candidate)
		}
	}
	if self, err := os.Executable(); err == nil {
		if root, ok := forgeCheckout(filepath.Dir(self)); ok {
			return root, nil
		}
	}
	return "", errors.New("name the Somewhere checkout sw-sdk is built from with --sdk or SOMEWHERE_SDK")
}

// structName is the kind's Rust type: acme-cloud is AcmeCloud.
func structName(kind string) string {
	var b strings.Builder
	for _, part := range strings.Split(kind, "-") {
		if part == "" {
			continue
		}
		runes := []rune(part)
		runes[0] = unicode.ToUpper(runes[0])
		b.WriteString(string(runes))
	}
	return b.String()
}

func providerNew(ctx context.Context, out io.Writer, dir, kind, sdkFlag, rev string) error {
	return providerNewWithLang(ctx, out, dir, kind, sdkFlag, rev, "rust", false)
}

func providerNewWithLang(ctx context.Context, out io.Writer, dir, kind, sdkFlag, rev, lang string, inTree bool) error {
	if !kindName.MatchString(kind) {
		return fmt.Errorf("--kind %q is not a kind's name: a-z first, then a-z, 0-9 and -", kind)
	}
	normalizedLang := strings.ToLower(strings.TrimSpace(lang))
	if normalizedLang == "" {
		normalizedLang = "rust"
	}
	if normalizedLang == "typescript" {
		normalizedLang = "ts"
	}
	if normalizedLang != "rust" && normalizedLang != "ts" {
		return fmt.Errorf("--lang %q is not supported: choose rust or ts", lang)
	}
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return fmt.Errorf("%s is not empty", dir)
	}
	root, inside := forgeCheckout(dir)
	if inTree {
		if normalizedLang != "ts" {
			return errors.New("--in-tree writes TypeScript kinds only (--lang ts): an in-tree Rust kind is a member of the checkout's Cargo workspace")
		}
		if !inside {
			return fmt.Errorf("--in-tree writes into a Somewhere checkout, and %s is outside every one", dir)
		}
		if err := inTreeProviderDir(root, dir, kind); err != nil {
			return err
		}
		return providerNewTypeScript(ctx, out, dir, kind, root, true)
	}
	if inside {
		return fmt.Errorf("%s is inside the Somewhere checkout %s; a kind lives in a directory of its own, or pass --in-tree to write it at providers/compute/%s", dir, root, kind)
	}
	sdk, err := sdkCheckout(sdkFlag)
	if err != nil {
		return err
	}
	if normalizedLang == "ts" {
		return providerNewTypeScript(ctx, out, dir, kind, sdk, false)
	}
	if rev == "" {
		res, err := (runner.ExecRunner{}).Run(ctx, runner.Command{
			Name: "git",
			Args: []string{"-C", sdk, "rev-parse", "HEAD"},
		})
		if err != nil {
			return fmt.Errorf("the commit of %s: %w", sdk, err)
		}
		rev = strings.TrimSpace(string(res.Stdout))
	}
	guide, err := os.ReadFile(filepath.Join(sdk, "sdk", "rust", "GUIDE.md")) // #nosec G304 -- the SDK's own guide.
	if err != nil {
		return err
	}
	lock, err := os.ReadFile(filepath.Join(sdk, "Cargo.lock")) // #nosec G304 -- the checkout's own lock.
	if err != nil {
		return err
	}
	files := map[string]string{
		"Cargo.toml":   cargoToml(kind, sdk, rev),
		"Cargo.lock":   string(lock),
		"src/main.rs":  mainRs(kind),
		"conform.yaml": conformYAML,
		"GUIDE.md":     string(guide),
		".gitignore":   "/target\n",
	}
	for name, text := range files {
		if err := atomicfile.Write(filepath.Join(dir, name), []byte(text), 0o600, 0o750); err != nil {
			return err
		}
	}
	// The lock is the checkout's, so the kind builds on the versions the SDK was built on;
	// cargo fetch adds the kind itself and the SDK's git source to it.
	if !fetchLock {
		return nil
	}
	if _, err := (runner.ExecRunner{}).Run(ctx, runner.Command{
		Name:   "cargo",
		Args:   []string{"fetch"},
		Dir:    dir,
		Stdout: io.Discard,
		Stderr: os.Stderr,
	}); err != nil {
		return fmt.Errorf("cargo fetch in %s: %w", dir, err)
	}
	_, _ = fmt.Fprintf(out, "Wrote the %s kind in %s on sw-sdk at %s. Read GUIDE.md, then run sw provider conform %s.\n", kind, dir, rev[:min(12, len(rev))], dir)
	return nil
}

func cargoToml(kind, sdk, rev string) string {
	return fmt.Sprintf("[package]\nname = \"sw-kind-%s\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n\n# One dependency: the SDK, from the Somewhere checkout at the commit swd was built from.\n[dependencies]\nsw-sdk = { git = \"file://%s\", rev = \"%s\" }\n\n# A package of its own, never a member of a workspace above it.\n[workspace]\n", kind, filepath.ToSlash(sdk), rev)
}

func mainRs(kind string) string {
	return strings.NewReplacer("KIND_NAME", kind, "KindType", structName(kind)).Replace(mainTemplate)
}

const mainTemplate = "//! The KIND_NAME provider kind, on sw-sdk. GUIDE.md is the SDK's guide: read it first.\n//!\n//! This kind lists nothing yet. Add each verb to VERBS and write its method, and declare where\n//! the kind reaches in describe(). sw provider conform . checks it.\n\nuse sw_sdk::serde::Deserialize;\nuse sw_sdk::{\n    Allocation, Attempted, Constraints, CoverageScope, CoverageStatus, Describe, Found, Isolation,\n    Kind, Lookup, Page, PageCoverage, Persistence, ProviderError, Query, Read, Refusal, Setup, Verb,\n};\n\n/// The instance configuration: conform.yaml's configuration, and config.toml's instance.\n#[derive(Debug, Deserialize, sw_sdk::schemars::JsonSchema)]\n#[serde(crate = \"sw_sdk::serde\", deny_unknown_fields)]\n#[schemars(crate = \"sw_sdk::schemars\")]\npub struct Config {}\n\n/// One configured instance.\n#[derive(Debug)]\npub struct KindType {\n    /// The instance's ID: label what the instance makes with it, so it lists only its own.\n    instance: sw_sdk::InstanceId,\n}\n\nimpl Kind for KindType {\n    type Config = Config;\n    const NAME: &'static str = \"KIND_NAME\";\n    /// Inventory is always served. Add Allocate with Delete, Start with Stop, Run, and\n    /// Capture with Restore as the provider serves them.\n    const VERBS: &'static [Verb] = &[Verb::Inventory];\n\n    /// The constraints, and every destination the kind reaches: a Unix socket, or an HTTPS\n    /// service whose credential the broker adds.\n    fn describe() -> Describe {\n        Describe::new(Constraints {\n            architectures: vec![\"amd64\".into()],\n            isolation: Isolation::Container,\n            persistence: Persistence::Persistent,\n            max_memory_mib: None,\n            allocation: Allocation::Allocate,\n            hosts: Vec::new(),\n            channel: false,\n        })\n    }\n\n    /// Checks the configuration and keeps setup.net, the kind's only way out.\n    fn configure(_config: Config, setup: Setup) -> Result<Self, Refusal> {\n        Ok(KindType {\n            instance: setup.instance,\n        })\n    }\n\n    /// One read of the instance's machines. A read that failed is unavailable coverage,\n    /// never an empty, complete page.\n    async fn list(&self, _cx: &Read, _query: Query) -> Result<Page, ProviderError> {\n        let _ = &self.instance;\n        Ok(Page {\n            resources: Vec::new(),\n            coverage: vec![PageCoverage {\n                scope: CoverageScope::Inventory,\n                status: CoverageStatus::Checked,\n                complete: true,\n                detail: None,\n            }],\n        })\n    }\n\n    /// What happened to the write cx.key() names, read from the provider by that key.\n    async fn lookup(&self, cx: &Lookup, attempted: Attempted) -> Result<Found, ProviderError> {\n        Ok(Found::unknown(format!(\n            \"{} under key {} is not looked up yet\",\n            attempted.name(),\n            cx.key()\n        )))\n    }\n\n    // allocate, delete, start, stop, run, capture, restore and retire: each refuses before\n    // any effect until written. Send cx.key() as the provider's idempotency key with every\n    // write. For file transfers, use setup.net streaming (http_stream, download_into,\n    // Request::upload_file / upload_range) rather than buffering whole payloads; sw provider\n    // conform checks the file_transfer conformance line.\n}\n\nsw_sdk::main!(KindType);\n"

const conformYAML = "# What sw provider conform runs the kind with: what the kind's code cannot say.\n\n# The instance configuration the run uses.\nconfiguration: {}\n\n# What the suite creates, when not the kind's default.\n# spec: {}\n\n# A machine the instance lists before the run, when there is one.\n# seeded: my-machine\n\n# Why one machine's read cannot fail alone, when the kind lists every machine in one request.\n# no_partial: one request lists every machine\n\n# For each HTTPS destination, the environment variable that holds its secret. sw reads it\n# and gives it to the run's broker; the kind's process never sees it.\n# credentials:\n#   acme: ACME_TOKEN\n\n# Extra TLS roots, a PEM file, for the run's broker: a test server's only.\n# roots: /path/to/ca.pem\n"

// cargoTarget is the kind's package name, its executable, and its target directory.
func cargoTarget(ctx context.Context, dir string) (string, string, error) {
	res, err := (runner.ExecRunner{}).Run(ctx, runner.Command{
		Name: "cargo",
		Args: []string{"metadata", "--no-deps", "--format-version", "1"},
		Dir:  dir,
	})
	if err != nil {
		return "", "", fmt.Errorf("cargo metadata in %s: %w", dir, err)
	}
	text := res.Stdout
	var metadata struct {
		Packages []struct {
			ManifestPath string "json:\"manifest_path\""
			Targets      []struct {
				Name string   "json:\"name\""
				Kind []string "json:\"kind\""
			} "json:\"targets\""
		} "json:\"packages\""
		TargetDirectory string "json:\"target_directory\""
	}
	if err := json.Unmarshal(text, &metadata); err != nil {
		return "", "", err
	}
	// In a workspace, cargo metadata lists every member: the kind is the package whose
	// manifest is the directory's own.
	manifest, err := filepath.Abs(filepath.Join(dir, "Cargo.toml"))
	if err != nil {
		return "", "", err
	}
	if resolved, err := filepath.EvalSymlinks(manifest); err == nil {
		manifest = resolved
	}
	for _, p := range metadata.Packages {
		if filepath.Clean(p.ManifestPath) != manifest {
			continue
		}
		for _, t := range p.Targets {
			for _, k := range t.Kind {
				if k == "bin" {
					return t.Name, metadata.TargetDirectory, nil
				}
			}
		}
	}
	return "", "", fmt.Errorf("%s builds no executable", dir)
}

// inTreeProviderDir refuses an --in-tree directory that is not providers/<family>/<kind> of
// the checkout: the wiring checks find in-tree kinds there, by their directory's name.
func inTreeProviderDir(root, dir, kind string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return err
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) != 3 || parts[0] != "providers" || parts[2] != kind {
		return fmt.Errorf("--in-tree writes a kind at providers/<family>/%s of the checkout, such as providers/compute/%s, not %s", kind, kind, filepath.ToSlash(rel))
	}
	if info, err := os.Stat(filepath.Join(root, "providers", parts[1])); err != nil || !info.IsDir() {
		return fmt.Errorf("providers/%s is not a provider family of %s", parts[1], root)
	}
	return nil
}

// providerNewTypeScript writes a TypeScript kind laid out as the in-tree ones are: the kind in
// src/provider.ts, its entrypoint in src/index.ts, a test in test/, and a package.json with
// bin, build and test, so it passes the wiring checks when it moves into the tree. Out of tree
// it depends on the SDK by absolute path; in tree, by the path from its own directory.
func providerNewTypeScript(ctx context.Context, out io.Writer, dir, kind, sdk string, inTree bool) error {
	tsSDKDir := filepath.Join(sdk, "sdk", "ts", "provider-sdk")
	if !fileExists(filepath.Join(tsSDKDir, "package.json")) {
		return fmt.Errorf("%s has no TypeScript SDK at sdk/ts/provider-sdk", sdk)
	}
	sdkRef := filepath.ToSlash(tsSDKDir)
	if inTree {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return err
		}
		if sdkRef, err = filepath.Rel(abs, tsSDKDir); err != nil {
			return err
		}
		sdkRef = filepath.ToSlash(sdkRef)
	}
	// In tree, the kinds import the SDK's source by path, as the wiring checks expect.
	sdkImport := "@somewhere/provider-sdk"
	if inTree {
		sdkImport = "../" + sdkRef + "/src/index.ts"
	}
	files := map[string]string{
		"package.json":          packageJSON(kind, sdkRef, inTree, bunTypesVersion(sdk)),
		"tsconfig.json":         tsConfigJSON(sdkRef, inTree),
		"src/provider.ts":       providerTS(kind, sdkImport),
		"src/index.ts":          indexTS(kind),
		"test/provider.test.ts": providerTestTS(kind),
		"conform.yaml":          conformYAML,
		".gitignore":            "/target\n/node_modules\n",
	}
	if !inTree {
		guide, err := os.ReadFile(filepath.Join(tsSDKDir, "GUIDE.md")) // #nosec G304 -- the TS SDK's own guide.
		if err != nil {
			return err
		}
		files["GUIDE.md"] = string(guide)
	}
	for name, text := range files {
		if err := atomicfile.Write(filepath.Join(dir, name), []byte(text), 0o600, 0o750); err != nil {
			return err
		}
	}
	// In tree, the checkout's own bun install at its root resolves the SDK and its
	// dependencies, as it does for every in-tree kind.
	if inTree {
		_, _ = fmt.Fprintf(out, "Wrote the %s TypeScript kind in %s on the checkout's @somewhere/provider-sdk. Read sdk/ts/provider-sdk/GUIDE.md.\n"+
			"Add %s to defaultMachineUsername in clients/cli/pkg/cli/machine.go (and to isLocalComputeProvider when it allocates local machines).\n"+
			"Run bun install --frozen-lockfile at %s when its node_modules is missing, then sw provider conform %s and make smoke.\n", kind, dir, kind, sdk, dir)
		return nil
	}
	if fetchLock {
		bunBin, err := findBun()
		if err != nil {
			return err
		}
		if _, err := (runner.ExecRunner{}).Run(ctx, runner.Command{
			Name:   bunBin,
			Args:   []string{"install"},
			Dir:    dir,
			Stdout: io.Discard,
			Stderr: os.Stderr,
		}); err != nil {
			return fmt.Errorf("bun install in %s: %w", dir, err)
		}
	}
	_, _ = fmt.Fprintf(out, "Wrote the %s TypeScript kind in %s on @somewhere/provider-sdk. Read GUIDE.md, then run sw provider conform %s.\n", kind, dir, dir)
	return nil
}

// bunTypesVersion is the @types/bun the checkout's workspace pins, so a kind out of tree
// typechecks its tests as the in-tree kinds do.
func bunTypesVersion(sdk string) string {
	text, err := os.ReadFile(filepath.Join(sdk, "package.json")) // #nosec G304 -- the checkout's own package.json.
	if err == nil {
		var workspace struct {
			DevDependencies map[string]string `json:"devDependencies"`
		}
		if json.Unmarshal(text, &workspace) == nil && workspace.DevDependencies["@types/bun"] != "" {
			return workspace.DevDependencies["@types/bun"]
		}
	}
	return "latest"
}

func packageJSON(kind, sdkRef string, inTree bool, bunTypes string) string {
	bin := "sw-kind-" + kind
	pkg := map[string]any{
		"name":    bin,
		"version": "0.1.0",
		"type":    "module",
		"private": true,
		"main":    "src/index.ts",
		"bin":     map[string]string{bin: "src/index.ts"},
		"dependencies": map[string]string{
			"@somewhere/provider-sdk": "file:" + sdkRef,
		},
		"scripts": map[string]string{
			"build": "bun build --compile --outfile target/release/" + bin + " src/index.ts",
			"test":  "bun test",
		},
	}
	// In tree, the workspace above supplies @types/bun.
	if !inTree {
		pkg["devDependencies"] = map[string]string{"@types/bun": bunTypes}
	}
	encoded, _ := json.MarshalIndent(pkg, "", "  ")
	return string(encoded) + "\n"
}

// tsConfigJSON covers src and test. In tree it extends the SDK's own, as the in-tree kinds do.
func tsConfigJSON(sdkRef string, inTree bool) string {
	if inTree {
		return "{\n  \"extends\": \"" + sdkRef + "/tsconfig.json\",\n  \"include\": [\"src/**/*.ts\", \"test/**/*.ts\"]\n}\n"
	}
	return tsConfigStandalone
}

const tsConfigStandalone = `{
  "compilerOptions": {
    "target": "ES2022",
    "module": "ESNext",
    "moduleResolution": "bundler",
    "lib": ["ES2022"],
    "allowImportingTsExtensions": true,
    "types": ["bun"],
    "strict": true,
    "noUncheckedIndexedAccess": true,
    "skipLibCheck": true,
    "noEmit": true
  },
  "include": ["src/**/*.ts", "test/**/*.ts"]
}
`

func templateFor(template, kind string) string {
	return strings.NewReplacer("KIND_NAME", kind, "KindType", structName(kind)).Replace(template)
}

func providerTS(kind, sdkImport string) string {
	return strings.Replace(templateFor(providerTSTemplate, kind), "SDK_IMPORT", sdkImport, 1)
}

func indexTS(kind string) string        { return templateFor(indexTSTemplate, kind) }
func providerTestTS(kind string) string { return templateFor(providerTestTSTemplate, kind) }

const providerTSTemplate = `/**
 * The KIND_NAME provider kind, on @somewhere/provider-sdk. Read the SDK's GUIDE.md first.
 *
 * This kind lists nothing yet. Add each verb to verbs, declare outbound destinations
 * in describe.destinations, and check with: sw provider conform .
 */
import {
  defineComputeProvider,
  FoundResult,
  type Attempted,
  type ComputeInstance,
  type InventoryPage,
  type InventoryQuery,
  type LookupContext,
  type ReadContext,
} from "SDK_IMPORT";

export interface KindTypeConfig {}

export function createKindTypeProvider() {
  return defineComputeProvider<KindTypeConfig, ComputeInstance>({
    kind: "KIND_NAME",
    package: {
      bundle: "sw-kind-KIND_NAME",
      version: "0.1.0",
    },
    // inventory is always served. Pair allocate+delete, start+stop, capture+restore, plus run.
    // Once "run" is added, set describe.fileTransfer: true and attach a FileTransfer adapter on
    // the configured instance using createBrokerStreamFileTransfer (native streaming over
    // setup.net / sw-broker) or createExecFallbackFileTransfer (bounded exec fallback) from
    // @somewhere/provider-sdk. sw provider conform . verifies Line::FileTransfer.
    verbs: ["inventory"],
    configSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
    describe: {
      constraints: {
        architectures: ["amd64"],
        isolation: "container",
        persistence: "persistent",
        allocation: "allocate",
      },
    },
    configure(_config, setup) {
      return {
        async list(_cx: ReadContext, _query: InventoryQuery): Promise<InventoryPage> {
          void setup.instance;
          return {
            resources: [],
            coverage: [{ scope: "inventory", status: "checked", complete: true }],
          };
        },
        async lookup(cx: LookupContext, attempted: Attempted) {
          return FoundResult.unknown(
            ` + "`${attempted.verb} under key ${cx.key} is not looked up yet`" + `,
          );
        },
      };
    },
  });
}
`

const indexTSTemplate = `import { createKindTypeProvider } from "./provider.ts";

await createKindTypeProvider().runMain();
`

const providerTestTSTemplate = `import { expect, test } from "bun:test";
import { createKindTypeProvider } from "../src/provider.ts";

test("the KIND_NAME kind writes a manifest that serves inventory", () => {
  const bundle = createKindTypeProvider().manifest();
  expect(bundle.manifest.provider).toMatchObject({ kind: "KIND_NAME" });
  expect(bundle.verbs).toContain("inventory");
});
`

// findBun locates the Bun executable from SOMEWHERE_BUN, PATH, or ~/.bun/bin/bun.
func findBun() (string, error) {
	if path := os.Getenv("SOMEWHERE_BUN"); path != "" {
		return path, nil
	}
	if path, err := exec.LookPath("bun"); err == nil {
		return path, nil
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidate := filepath.Join(home, ".bun", "bin", "bun")
		if fileExists(candidate) {
			return candidate, nil
		}
	}
	return "", errors.New("bun is not on PATH or in ~/.bun/bin/bun; install Bun or set SOMEWHERE_BUN to build TypeScript provider kinds")
}

// bunTarget reads package.json and returns the executable name and TypeScript entrypoint.
func bunTarget(dir string) (string, string, error) {
	text, err := os.ReadFile(filepath.Join(dir, "package.json")) // #nosec G304 -- the kind's own package.json.
	if err != nil {
		return "", "", err
	}
	var pkg struct {
		Name string          `json:"name"`
		Main string          `json:"main"`
		Bin  json.RawMessage `json:"bin"`
	}
	if err := json.Unmarshal(text, &pkg); err != nil {
		return "", "", fmt.Errorf("package.json: %w", err)
	}
	cleanName := func(raw string) string {
		if idx := strings.LastIndex(raw, "/"); idx >= 0 {
			raw = raw[idx+1:]
		}
		return strings.TrimSpace(raw)
	}
	var binName, entry string
	if len(pkg.Bin) > 0 {
		var single string
		if json.Unmarshal(pkg.Bin, &single) == nil && single != "" {
			binName = cleanName(pkg.Name)
			entry = single
		} else {
			var entries map[string]string
			if err := json.Unmarshal(pkg.Bin, &entries); err != nil {
				return "", "", fmt.Errorf("package.json bin: %w", err)
			}
			if len(entries) > 1 {
				return "", "", fmt.Errorf("package.json in %s defines %d bin entries; a provider package defines one", dir, len(entries))
			}
			for k, v := range entries {
				binName = cleanName(k)
				entry = v
			}
		}
	}
	if binName == "" {
		binName = cleanName(pkg.Name)
	}
	if entry == "" {
		entry = pkg.Main
		if entry == "" {
			entry = "src/index.ts"
		}
	}
	if binName == "" {
		return "", "", fmt.Errorf("package.json in %s has no name or bin executable name", dir)
	}
	if !fileExists(filepath.Join(dir, entry)) {
		return "", "", fmt.Errorf("entrypoint %s declared in %s/package.json does not exist", entry, dir)
	}
	return binName, entry, nil
}

// buildKind builds the kind (Rust Cargo package or TypeScript Bun package) and writes its
// manifest: the executable and the bundle's directory.
func buildKind(ctx context.Context, errOut io.Writer, dir string) (string, string, error) {
	return buildKindWithContext(ctx, errOut, nil, daemonPaths{}, dir)
}

func buildKindWithContext(ctx context.Context, errOut io.Writer, options *globalOptions, daemon daemonPaths, dir string) (string, string, error) {
	hasCargo := fileExists(filepath.Join(dir, "Cargo.toml"))
	hasPkg := fileExists(filepath.Join(dir, "package.json"))
	if hasPkg && !hasCargo {
		return buildTypeScriptKind(ctx, errOut, options, daemon, dir)
	}
	r := runner.ExecRunner{}
	if _, err := r.Run(ctx, runner.Command{
		Name:   "cargo",
		Args:   []string{"build", "--release", "--locked"},
		Dir:    dir,
		Stdout: errOut,
		Stderr: errOut,
	}); err != nil {
		return "", "", fmt.Errorf("cargo build --release --locked in %s: %w", dir, err)
	}
	name, target, err := cargoTarget(ctx, dir)
	if err != nil {
		return "", "", err
	}
	executable := filepath.Join(target, "release", name)
	bundle := filepath.Join(target, "sw-bundle")
	if _, err := r.Run(ctx, runner.Command{
		Name:   executable,
		Args:   []string{"manifest", bundle},
		Stdout: errOut,
		Stderr: errOut,
	}); err != nil {
		return "", "", fmt.Errorf("%s manifest: %w", executable, err)
	}
	return executable, bundle, nil
}

const defaultPlaceholderModalBridgeBase = "https://forge-modal-bridge.modal.run"

func readEnvKeyFromFile(path, key string) string {
	data, err := os.ReadFile(path) // #nosec G304 -- user's configured secrets.env beside config.toml.
	if err != nil {
		return ""
	}
	prefix := key + "="
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(line, prefix))
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = strings.TrimSpace(val[1 : len(val)-1])
		}
		return strings.TrimRight(val, "/")
	}
	return ""
}

func readInstalledModalBridgeBase(bundlesRoot string) string {
	if bundlesRoot == "" {
		return ""
	}
	bundleDir := filepath.Join(bundlesRoot, "sw-kind-modal")
	candidates := make([]string, 0, 2)
	if curBytes, err := os.ReadFile(filepath.Join(bundleDir, ".current")); err == nil { // #nosec G304 -- canonical bundle pointer.
		cur := strings.TrimSpace(string(curBytes))
		if cur != "" && !strings.Contains(cur, "/") && !strings.Contains(cur, "\\") && cur != "." && cur != ".." {
			candidates = append(candidates, filepath.Join(bundleDir, cur, "manifest.json"))
		}
	}
	candidates = append(candidates, filepath.Join(bundleDir, "manifest.json"))
	for _, manifestPath := range candidates {
		data, err := os.ReadFile(manifestPath) // #nosec G304,G703 -- canonical bundle manifest under validated bundleDir.
		if err != nil {
			continue
		}
		var parsed struct {
			Destinations []struct {
				Name string `json:"name"`
				Base string `json:"base"`
			} `json:"destinations"`
		}
		if err := json.Unmarshal(data, &parsed); err != nil {
			continue
		}
		for _, dest := range parsed.Destinations {
			if dest.Name != "modal" {
				continue
			}
			base := strings.TrimRight(strings.TrimSpace(dest.Base), "/")
			if base != "" && base != defaultPlaceholderModalBridgeBase {
				return base
			}
		}
	}
	return ""
}

func resolveModalBridgeBaseForBuild(name, configPath, bundlesRoot string) string {
	if name != "sw-kind-modal" {
		return ""
	}
	if envBase := strings.TrimRight(strings.TrimSpace(os.Getenv("MODAL_BRIDGE_BASE")), "/"); envBase != "" {
		return envBase
	}
	if configPath != "" {
		if fileBase := readEnvKeyFromFile(filepath.Join(filepath.Dir(configPath), "secrets.env"), "MODAL_BRIDGE_BASE"); fileBase != "" {
			return fileBase
		}
	}
	return readInstalledModalBridgeBase(bundlesRoot)
}

func typeScriptBuildArgsAndEnv(name, configPath, bundlesRoot string) ([]string, map[string]string) {
	base := resolveModalBridgeBaseForBuild(name, configPath, bundlesRoot)
	if base == "" {
		return nil, nil
	}
	return []string{"--env=MODAL_BRIDGE_BASE*"}, map[string]string{"MODAL_BRIDGE_BASE": base}
}

func buildTypeScriptKind(ctx context.Context, errOut io.Writer, _ *globalOptions, _ daemonPaths, dir string) (string, string, error) {
	bunBin, err := findBun()
	if err != nil {
		return "", "", err
	}
	name, entry, err := bunTarget(dir)
	if err != nil {
		return "", "", err
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return "", "", err
	}
	target := filepath.Join(absDir, "target")
	releaseDir := filepath.Join(target, "release")
	if err := os.MkdirAll(releaseDir, 0o750); err != nil {
		return "", "", err
	}
	// Do not bake host MODAL_BRIDGE_BASE or other host secrets into compiled bundles or
	// manifest.json during default installs; hosts configure overrides via [destinations.<name>].
	executable := filepath.Join(releaseDir, name)
	buildArgs := []string{"build", "--compile", "--outfile", executable, entry}
	r := runner.ExecRunner{}
	if _, err := r.Run(ctx, runner.Command{
		Name:   bunBin,
		Args:   buildArgs,
		Dir:    absDir,
		Stdout: errOut,
		Stderr: errOut,
	}); err != nil {
		return "", "", fmt.Errorf("bun build --compile in %s: %w", dir, err)
	}
	bundle := filepath.Join(target, "sw-bundle")
	if _, err := r.Run(ctx, runner.Command{
		Name:     executable,
		Args:     []string{"manifest", bundle},
		CleanEnv: true,
		Env:      map[string]string{"PATH": "/usr/bin:/bin"},
		Stdout:   errOut,
		Stderr:   errOut,
	}); err != nil {
		return "", "", fmt.Errorf("%s manifest: %w", executable, err)
	}
	return executable, bundle, nil
}

func readConformFile(dir string) (conformFile, error) {
	var file conformFile
	text, err := os.ReadFile(filepath.Join(dir, "conform.yaml")) // #nosec G304 -- the kind's own conform.yaml.
	if err != nil {
		return file, err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(text))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		return file, fmt.Errorf("conform.yaml: %w", err)
	}
	if file.Configuration == nil {
		file.Configuration = map[string]any{}
	}
	if file.Roots != "" && !filepath.IsAbs(file.Roots) {
		file.Roots = filepath.Join(dir, file.Roots)
	}
	return file, nil
}

// beside finds a companion executable: the variable's path, else beside the CLI, else PATH.
func beside(variable string, names ...string) (string, error) {
	if path := os.Getenv(variable); path != "" {
		return path, nil
	}
	if self, err := os.Executable(); err == nil {
		for _, name := range names {
			if path := filepath.Join(filepath.Dir(self), name); fileExists(path) {
				return path, nil
			}
		}
	}
	var lastErr error
	for _, name := range names {
		path, err := exec.LookPath(name)
		if err == nil {
			return path, nil
		}
		lastErr = err
	}
	return "", fmt.Errorf("%s is not beside somewhere or on PATH; name it with %s: %w", names[0], variable, lastErr)
}

func providerConform(ctx context.Context, out, errOut io.Writer, dir string) error {
	file, err := readConformFile(dir)
	if err != nil {
		return err
	}
	conform, err := beside("SOMEWHERE_CONFORM", "sw-conform")
	if err != nil {
		return err
	}
	// A directory with a manifest and no source package (Cargo.toml or package.json) is a
	// third party's prebuilt bundle: it is never built, and runs untrusted, as forged would run it (K4).
	hasPackage := fileExists(filepath.Join(dir, "Cargo.toml")) || fileExists(filepath.Join(dir, "package.json"))
	hasManifest := fileExists(filepath.Join(dir, "manifest.json"))
	prebuilt := !hasPackage && hasManifest
	var executable, bundle string
	if prebuilt {
		if executable, err = bundleExecutable(dir); err != nil {
			return err
		}
		if bundle, err = filepath.Abs(dir); err != nil {
			return err
		}
		if executable, err = filepath.Abs(executable); err != nil {
			return err
		}
	} else if executable, bundle, err = buildKind(ctx, errOut, dir); err != nil {
		return err
	}
	credentials := map[string]string{}
	for destination, variable := range file.Credentials {
		secret := os.Getenv(variable)
		if secret == "" {
			return fmt.Errorf("conform.yaml names %s for %s, and it is not set", variable, destination)
		}
		credentials[destination] = secret
	}
	report := filepath.Join(filepath.Dir(bundle), "sw-conform", "report.json")
	if prebuilt {
		report = filepath.Join(bundle, "sw-conform", "report.json")
	}
	plan := conformPlan{conformFile: file, Bundle: bundle, Executable: executable, Report: report, Untrusted: prebuilt}
	if broker, err := beside("SOMEWHERE_BROKER", "sw-broker"); err == nil {
		plan.Broker = broker
	}
	planText, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	planPath := filepath.Join(filepath.Dir(report), "plan.json")
	if err := atomicfile.Write(planPath, planText, 0o600, 0o750); err != nil {
		return err
	}
	secrets, err := json.Marshal(credentials)
	if err != nil {
		return err
	}
	if _, err := (runner.ExecRunner{}).Run(ctx, runner.Command{
		Name:   conform,
		Args:   []string{planPath},
		Stdin:  bytes.NewReader(secrets),
		Stdout: out,
		Stderr: errOut,
	}); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			// sw-conform printed why; sw exits with its status.
			return &clierror.Error{Code: "SW_CONFORM_FAILED", Message: "sw-conform: " + err.Error(), Status: exit.ExitCode(), Quiet: true}
		}
		return err
	}
	return nil
}

func sha256File(path string) (string, error) {
	text, err := os.ReadFile(path) // #nosec G304 -- the kind's executable.
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(text)
	return hex.EncodeToString(sum[:]), nil
}

func resolveProviderConfigPath(options *globalOptions) (string, error) {
	if options != nil && options.configPath != "" {
		return options.configPath, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return config.GlobalPath(home), nil
}

func providerInstallWithDaemon(ctx context.Context, out, errOut io.Writer, options *globalOptions, daemon daemonPaths, dir, instance string, allowDestinations bool) error {
	executable, bundle, err := buildKindWithContext(ctx, errOut, options, daemon, dir)
	if err != nil {
		return err
	}
	return installBuiltProviderBundleWithDaemon(ctx, out, options, daemon, dir, executable, bundle, instance, allowDestinations)
}

// installBuiltProviderBundle installs the built kind from dir: its executable and the bundle
// directory its manifest was written to.
func installBuiltProviderBundle(out io.Writer, options *globalOptions, dir, executable, bundle, instance string, allowDestinations bool) error {
	return installBuiltProviderBundleWithDaemon(context.Background(), out, options, daemonPaths{}, dir, executable, bundle, instance, allowDestinations)
}

func installBuiltProviderBundleWithDaemon(ctx context.Context, out io.Writer, options *globalOptions, daemon daemonPaths, dir, executable, bundle, instance string, allowDestinations bool) error {
	manifestText, err := os.ReadFile(filepath.Join(bundle, "manifest.json")) // #nosec G304 -- written by the kind just now.
	if err != nil {
		return err
	}
	var manifest struct {
		Bundle       string            "json:\"bundle\""
		Destinations []json.RawMessage "json:\"destinations\""
		Provider     struct {
			Kind string "json:\"kind\""
		} "json:\"provider\""
	}
	if err := json.Unmarshal(manifestText, &manifest); err != nil {
		return err
	}
	if err := validateBundleID(manifest.Bundle); err != nil {
		return err
	}
	name := filepath.Base(executable)
	if err := validateExecutableName(name); err != nil {
		return err
	}
	cfgPath, err := resolveProviderConfigPath(options)
	if err != nil {
		return err
	}
	bundlesRoot, err := canonicalBundlesRoot(options, daemon)
	if err != nil {
		return err
	}
	into, err := safeBundleDir(bundlesRoot, manifest.Bundle)
	if err != nil {
		return err
	}
	schemasText, err := os.ReadFile(filepath.Join(bundle, "schemas.json")) // #nosec G304 -- the kind's own build outputs.
	if err != nil {
		return err
	}
	exeBytes, err := os.ReadFile(executable) // #nosec G304 -- the kind's own build outputs.
	if err != nil {
		return err
	}
	exeHash := sha256.Sum256(exeBytes)
	sum := hex.EncodeToString(exeHash[:])
	manifestDigest, err := kernel.DigestOf(json.RawMessage(manifestText))
	if err != nil {
		return err
	}
	genDigest, err := computeBundleGeneration(string(manifestDigest), sum)
	if err != nil {
		return err
	}
	stagedFiles := map[string]bundleFileSpec{
		"manifest.json": {data: manifestText, mode: 0o444},
		"schemas.json":  {data: schemasText, mode: 0o444},
		name:            {data: exeBytes, mode: 0o555},
	}
	record := map[string]any{"executable": name, "executable_sha256": sum, "trust": "trusted"}
	// The last conformance report counts only when it strictly verifies against this exact build.
	var conformanceErr error
	if text, err := os.ReadFile(filepath.Join(filepath.Dir(bundle), "sw-conform", "report.json")); err == nil { // #nosec G304 -- the kind's own report.
		if confDigest, vErr := verifyInstallConformanceReport(text, manifest.Bundle, genDigest, sum); vErr == nil {
			record["conformance"] = confDigest
			// swd reads the report itself when a person raises the kind's class (K4).
			stagedFiles[conformanceFile] = bundleFileSpec{data: text, mode: 0o444}
		} else {
			conformanceErr = vErr
		}
	}
	installText, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	stagedFiles["install.json"] = bundleFileSpec{data: append(installText, '\n'), mode: 0o444}
	bundlesLockMu.Lock()
	unlockBundle, lockErr := lockBundleDir(into)
	if lockErr != nil {
		bundlesLockMu.Unlock()
		return lockErr
	}
	_, commitErr := commitContentAddressedBundleWithSigners(
		ctx,
		filepath.Join(filepath.Dir(cfgPath), bundleSigners),
		into,
		manifest.Bundle,
		genDigest,
		name,
		stagedFiles,
		true,
	)
	unlockBundle()
	bundlesLockMu.Unlock()
	if commitErr != nil {
		return commitErr
	}
	_, _ = fmt.Fprintf(out, "Installed %s into %s.\n", manifest.Bundle, into)
	reportInstalledGeneration(ctx, out, daemon, bundlesRoot, manifest.Bundle, genDigest)
	if _, ok := record["conformance"]; !ok {
		if conformanceErr != nil {
			_, _ = fmt.Fprintf(out, "Conformance report rejected (not recorded in install.json): %v\n", conformanceErr)
		} else {
			_, _ = fmt.Fprintln(out, "No conformance report of this build was found: run sw provider conform first to record one.")
		}
	}
	if instance != "" {
		added, err := upsertConfigInstance(cfgPath, instance, manifest.Provider.Kind)
		if err != nil {
			return err
		}
		if added {
			_, _ = fmt.Fprintf(out, "Registered instance %s (kind %s) in %s.\n", instance, manifest.Provider.Kind, cfgPath)
		} else {
			_, _ = fmt.Fprintf(out, "Instance %s (kind %s) is already registered in %s; kept its existing configuration.\n", instance, manifest.Provider.Kind, cfgPath)
		}
	}
	if len(manifest.Destinations) == 0 {
		return nil
	}
	policyPath := filepath.Join(filepath.Dir(cfgPath), "policy.yaml")
	if !allowDestinations {
		_, _ = fmt.Fprintf(out, "It names %d destinations: swd grants each at the module's start as its own access.grant.v1, which %s must allow:\n  - %s\n"+
			"Run `sw provider install %s --allow-destinations` to add it, and give each destination's account its secret.\n",
			len(manifest.Destinations), policyPath, bundleGrantRuleText(manifest.Bundle), dir)
		return nil
	}
	added, err := allowBundleDestinations(policyPath, manifest.Bundle)
	if err != nil {
		return err
	}
	if added {
		_, _ = fmt.Fprintf(out, "Added statement %s to %s: swd may grant the %d destinations it names. Give each destination's account its secret.\n", bundleGrantRuleID(manifest.Bundle), policyPath, len(manifest.Destinations))
	} else {
		_, _ = fmt.Fprintf(out, "%s already holds statement %s; kept it. Give each destination's account its secret.\n", policyPath, bundleGrantRuleID(manifest.Bundle))
	}
	return nil
}

// upsertConfigInstance adds an instance entry to config.toml or config.yaml's instances list
// through the shared config lock, change-detection, and writer-sidecar machinery.
func upsertConfigInstance(configPath, instanceID, kind string) (bool, error) {
	if !kindName.MatchString(instanceID) {
		return false, fmt.Errorf("--instance %q is not a valid instance ID: a-z first, then a-z, 0-9 and -", instanceID)
	}
	return config.UpsertInstance(configPath, instanceID, kind)
}

type providerAddResult struct {
	Instance       string `json:"instance" yaml:"instance"`
	Kind           string `json:"kind" yaml:"kind"`
	Image          string `json:"image,omitempty" yaml:"image,omitempty"`
	ImageBuilt     bool   `json:"image_built,omitempty" yaml:"image_built,omitempty"`
	ConfigPath     string `json:"config_path" yaml:"config_path"`
	Added          bool   `json:"added" yaml:"added"`
	DaemonReloaded bool   `json:"daemon_reloaded" yaml:"daemon_reloaded"`
}

func newProviderAddCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		instance  string
		image     string
		buildBase bool
	)
	cmd := &cobra.Command{
		Use:   "add <kind>",
		Short: "Register a compute provider instance in ~/.config/somewhere/config.toml",
		Long: "Registers a built-in host compute kind (apple, docker, firecracker) or an installed bundle kind\n" +
			"(present in the bundle store) in ~/.config/somewhere/config.toml. When swd is running,\n" +
			"signals a clean give-way so socket-activated swd reloads and immediately serves the new provider.",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			return providerAdd(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), options, daemon.socket, args[0], instance, image, buildBase)
		},
	}
	cmd.Flags().StringVar(&instance, "instance", "", "Instance ID to register in config (defaults to local for host runtimes, or <kind>)")
	cmd.Flags().StringVar(&image, "image", "", "Workspace base image (for docker, must be digest-pinned name@sha256:<64 hex>; for apple --build-base, defaults to "+DefaultAppleBaseImageTag+")")
	cmd.Flags().BoolVar(&buildBase, "build-base", false, "Build a minimal systemd-bootable Ubuntu 24.04 + Node 26 base image with Apple container build before registering (apple only)")
	return cmd
}

func isBuiltinHostComputeKind(kind string) bool {
	switch kind {
	case "apple", "docker", "firecracker":
		return true
	default:
		return false
	}
}

// hasInstalledProviderBundle reports whether one of the bundle roots holds an installed
// provider bundle matching kind via manifest.json (provider.kind or bundle name)
// or bundle directory name (sw-kind-<kind> or <kind>).
func hasInstalledProviderBundle(roots []string, kind string) bool {
	return slices.ContainsFunc(roots, func(root string) bool { return rootHoldsProviderBundle(root, kind) })
}

func rootHoldsProviderBundle(bundlesDir, kind string) bool {
	entries, err := os.ReadDir(bundlesDir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dirName := entry.Name()
		activeDir, _ := resolveActiveBundleDir(filepath.Join(bundlesDir, dirName))
		manifestPath := filepath.Join(activeDir, "manifest.json")
		if data, readErr := os.ReadFile(manifestPath); readErr == nil { // #nosec G304 -- installed bundle manifest under a bundle root.
			var manifest struct {
				Bundle   string `json:"bundle"`
				Provider struct {
					Kind string `json:"kind"`
				} `json:"provider"`
			}
			if json.Unmarshal(data, &manifest) == nil {
				if manifest.Provider.Kind == kind {
					return true
				}
				if manifest.Provider.Kind != "" {
					continue
				}
				if manifest.Bundle == "sw-kind-"+kind || manifest.Bundle == kind {
					return true
				}
			}
		}
		if dirName == "sw-kind-"+kind || dirName == kind {
			return true
		}
	}
	return false
}

func defaultProviderInstanceID(cfgPath, kind string) string {
	switch kind {
	case "apple", "firecracker":
		return "local"
	case "docker":
		if existingKind, found, err := config.InstanceKind(cfgPath, "local"); err == nil && found && existingKind != "docker" {
			return "docker"
		}
		return "local"
	default:
		return kind
	}
}

// notifyDaemonConfigReload sends a best-effort kernel.operation.give-way.v1 to a
// running swd on socket so socket-activated supervisors restart it cleanly on the
// next connection with the updated config. Offline or unreachable daemons return false.
func notifyDaemonConfigReload(ctx context.Context, socket string) bool {
	socket = strings.TrimSpace(socket)
	if socket == "" {
		return false
	}
	if _, err := os.Stat(socket); err != nil {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	setup := daemonSetup{socket: socket}
	running, err := setup.runningNoRetry(probeCtx)
	if err != nil || running == nil || !running.speaks() {
		return false
	}
	return setup.giveWay(probeCtx, running.Daemon) == nil
}

func isValidDigestPinnedImage(image string) bool {
	name, digest, ok := strings.Cut(image, "@sha256:")
	if !ok || strings.TrimSpace(name) == "" || len(digest) != 64 {
		return false
	}
	for _, r := range digest {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func providerAdd(ctx context.Context, out, errOut io.Writer, options *globalOptions, socket, rawKind, instance, rawImage string, buildBase bool) error {
	kind := strings.TrimSpace(rawKind)
	if buildBase && kind != "apple" {
		return clierror.New(
			"SW_ARGUMENTS_INVALID",
			fmt.Sprintf("--build-base is only supported for the \"apple\" provider kind (got %q)", kind),
		).WithHint("Omit --build-base, or run `sw provider add apple --build-base` on macOS.")
	}
	cfgPath, err := resolveProviderConfigPath(options)
	if err != nil {
		return err
	}
	roots, err := bundleReadRoots(options, daemonPaths{})
	if err != nil {
		return err
	}
	if !kindName.MatchString(kind) || (!isBuiltinHostComputeKind(kind) && !hasInstalledProviderBundle(roots, kind)) {
		return clierror.New(
			"SW_PROVIDER_KIND_UNKNOWN",
			fmt.Sprintf("provider kind %q is not a built-in host runtime (apple, docker, firecracker) and no installed bundle was found in %s", kind, strings.Join(roots, " or ")),
		).WithHint("Install a provider bundle first with `sw provider install <bundle-dir> --instance <id>`, or discover available providers with `sw provider search`.")
	}

	instanceID := strings.TrimSpace(instance)
	if instanceID == "" {
		instanceID = defaultProviderInstanceID(cfgPath, kind)
	}
	if !kindName.MatchString(instanceID) {
		return clierror.New(
			"SW_PROVIDER_INSTANCE_INVALID",
			fmt.Sprintf("--instance %q is not a valid instance ID: a-z first, then a-z, 0-9 and -", instanceID),
		)
	}
	if existingKind, found, kindErr := config.InstanceKind(cfgPath, instanceID); kindErr == nil && found && existingKind != "" && existingKind != kind {
		return clierror.New(
			"SW_PROVIDER_INSTANCE_CONFLICT",
			fmt.Sprintf("%s already defines instance %q with kind %q (cannot overwrite with %q)", cfgPath, instanceID, existingKind, kind),
		).WithHint(fmt.Sprintf("Pass `--instance <id>` to register %s under a distinct instance ID.", kind))
	}

	var explicitCfg map[string]string
	trimmedImage := strings.TrimSpace(rawImage)
	if buildBase {
		if trimmedImage == "" {
			trimmedImage = DefaultAppleBaseImageTag
		}
		if err := buildAppleBaseImage(ctx, errOut, trimmedImage); err != nil {
			return err
		}
		explicitCfg = map[string]string{"image": trimmedImage}
	} else if trimmedImage != "" {
		if kind == "docker" && !isValidDigestPinnedImage(trimmedImage) {
			return clierror.New(
				"SW_CONFIG_VALIDATION_FAILED",
				fmt.Sprintf("--image %q must be pinned by SHA-256 digest (name@sha256:<64 lowercase hex>)", trimmedImage),
			)
		}
		explicitCfg = map[string]string{"image": trimmedImage}
	}

	added, err := config.UpsertInstanceWithConfig(cfgPath, instanceID, kind, explicitCfg)
	if err != nil {
		if errors.Is(err, config.ErrInstanceConflict) || strings.Contains(err.Error(), "already defines instance") {
			return clierror.New("SW_PROVIDER_INSTANCE_CONFLICT", err.Error()).
				WithHint(fmt.Sprintf("Pass `--instance <id>` to register %s under a distinct instance ID.", kind))
		}
		return err
	}

	reloaded := false
	if added {
		reloaded = notifyDaemonConfigReload(ctx, socket)
	}

	res := providerAddResult{
		Instance:       instanceID,
		Kind:           kind,
		Image:          trimmedImage,
		ImageBuilt:     buildBase,
		ConfigPath:     cfgPath,
		Added:          added,
		DaemonReloaded: reloaded,
	}

	format := output.Table
	if options != nil && options.format != "" {
		format = options.format
	}
	switch format {
	case output.Quiet:
		_, err = fmt.Fprintln(out, res.Instance)
		return err
	case output.JSON, output.YAML:
		return encodeOutput(out, format, res)
	default:
		return renderProviderAddHuman(out, res, kind == "apple" && trimmedImage == "" && !buildBase)
	}
}
