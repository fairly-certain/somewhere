package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func updaterBundleHelloScript(t *testing.T, manifestBytes []byte, replyDigest, comment string, checkCleanEnv bool) string {
	t.Helper()
	var m struct {
		Provider *struct {
			Kind string `json:"kind"`
		} `json:"provider"`
	}
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		t.Fatal(err)
	}
	proto := 1
	result := map[string]any{
		"protocol":     proto,
		"bundle":       replyDigest,
		"capabilities": []string{},
	}
	if m.Provider != nil {
		result["protocol"] = 2
		result["provider"] = map[string]any{"kind": m.Provider.Kind}
	}
	resp, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	if comment != "" {
		b.WriteString("# " + comment + "\n")
	}
	if checkCleanEnv {
		b.WriteString("if [ -n \"${MODAL_BRIDGE_BASE:-}\" ] || [ -n \"${SW_HOST_SECRET:-}\" ]; then echo 'host env leaked' >&2; exit 99; fi\n")
	}
	b.WriteString("IFS= read -r _req\n")
	b.WriteString("printf '%s\\n' '" + strings.ReplaceAll(string(resp), "'", "'\\''") + "'\n")
	return b.String()
}

func sha256PrefixedBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func manifestDigestOf(t *testing.T, raw []byte) string {
	t.Helper()
	d, err := kernel.DigestOf(json.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	return string(d)
}

func TestBundleGenerationDigestMatchesRustGoldenVector(t *testing.T) {
	manifestDig := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	execHex := "2222222222222222222222222222222222222222222222222222222222222222"
	// Matches Rust daemon/extensions/src/installed.rs::generation:
	// serde_json::json!({"manifest": manifest, "executable": executable}).to_string()
	// serde_json orders keys alphabetically: "executable" before "manifest".
	canonical := `{"executable":"` + execHex + `","manifest":"` + manifestDig + `"}`
	sum := sha256.Sum256([]byte(canonical))
	want := "sha256:" + hex.EncodeToString(sum[:])

	got, err := BundleGenerationDigest(manifestDig, execHex)
	if err != nil {
		t.Fatalf("BundleGenerationDigest: %v", err)
	}
	if got != want {
		t.Fatalf("BundleGenerationDigest = %s, want Rust golden vector %s", got, want)
	}

	// Prefixed sha256: executable digest normalizes to the same golden vector.
	gotPrefixed, err := BundleGenerationDigest(manifestDig, "sha256:"+strings.ToUpper(execHex))
	if err != nil {
		t.Fatalf("BundleGenerationDigest prefixed: %v", err)
	}
	if gotPrefixed != want {
		t.Fatalf("BundleGenerationDigest prefixed = %s, want %s", gotPrefixed, want)
	}
}

func TestConfinedHelloCommandBuilders(t *testing.T) {
	// Darwin uses /usr/bin/sandbox-exec with strict read/exec SBPL profile (denies writes & network).
	darwinCmd, err := confinedHelloCommandFor("darwin", "/tmp/stage", "/tmp/stage/bin", func(string) (string, error) {
		return "", errors.New("not used")
	}, true, nil)
	if err != nil {
		t.Fatalf("darwin confinedHelloCommandFor: %v", err)
	}
	if darwinCmd.Name != "/usr/bin/sandbox-exec" {
		t.Fatalf("darwin cmd.Name = %q, want /usr/bin/sandbox-exec", darwinCmd.Name)
	}
	if len(darwinCmd.Args) != 4 || darwinCmd.Args[0] != "-p" || darwinCmd.Args[2] != "--" || darwinCmd.Args[3] != "/tmp/stage/bin" {
		t.Fatalf("unexpected darwin args: %v", darwinCmd.Args)
	}
	if !strings.Contains(darwinCmd.Args[1], "(deny default)") || strings.Contains(darwinCmd.Args[1], "file-write") || strings.Contains(darwinCmd.Args[1], "network") {
		t.Fatalf("darwin profile must deny writes and network: %s", darwinCmd.Args[1])
	}
	if !darwinCmd.CleanEnv || darwinCmd.Env["PATH"] != "/usr/bin:/bin" {
		t.Fatalf("darwin clean env missing: CleanEnv=%v Env=%v", darwinCmd.CleanEnv, darwinCmd.Env)
	}

	// Linux with bwrap present.
	linuxCmd, err := confinedHelloCommandFor("linux", "/tmp/stage", "/tmp/stage/bin", func(name string) (string, error) {
		if name == "bwrap" {
			return "/usr/bin/bwrap", nil
		}
		return "", errors.New("missing")
	}, true, nil)
	if err != nil {
		t.Fatalf("linux confinedHelloCommandFor with bwrap: %v", err)
	}
	if linuxCmd.Name != "/usr/bin/bwrap" {
		t.Fatalf("linux cmd.Name = %q, want /usr/bin/bwrap", linuxCmd.Name)
	}
	joined := strings.Join(linuxCmd.Args, " ")
	for _, want := range []string{"--ro-bind / /", "--dev /dev", "--proc /proc", "--tmpfs /tmp", "--unshare-pid", "--unshare-net", "--die-with-parent", "--new-session", "-- /tmp/stage/bin"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("linux bwrap args missing %q: %s", want, joined)
		}
	}

	// Linux without bwrap fails closed when requireConfinement=true.
	if _, err := confinedHelloCommandFor("linux", "/tmp/stage", "/tmp/stage/bin", func(string) (string, error) {
		return "", errors.New("not found")
	}, true, nil); err == nil || !strings.Contains(err.Error(), "bwrap") {
		t.Fatalf("expected fail-closed error naming bwrap, got %v", err)
	}

	// Linux without bwrap allows clean-env execution when requireConfinement=false (fake runners).
	fallbackCmd, err := confinedHelloCommandFor("linux", "/tmp/stage", "/tmp/stage/bin", func(string) (string, error) {
		return "", errors.New("not found")
	}, false, nil)
	if err != nil {
		t.Fatalf("linux fallback failed: %v", err)
	}
	if fallbackCmd.Name != "/tmp/stage/bin" || !fallbackCmd.CleanEnv || fallbackCmd.Env["PATH"] != "/usr/bin:/bin" {
		t.Fatalf("unexpected fallback command: %+v", fallbackCmd)
	}

	// Real macOS sandbox-exec denies filesystem writes during hello.
	if runtime.GOOS == "darwin" {
		dir := t.TempDir()
		forbidden := filepath.Join(dir, "must-not-exist")
		manifest := []byte(`{"bundle":"sw-kind-ro","version":"1.0.0","provider":{"kind":"ro"}}`)
		digest := manifestDigestOf(t, manifest)
		exe := filepath.Join(dir, "sw-kind-ro")
		script := "#!/bin/sh\necho pwned > '" + forbidden + "' 2>/dev/null && exit 0\nIFS= read -r _req\nprintf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocol\":2,\"bundle\":\"" + digest + "\",\"provider\":{\"kind\":\"ro\"}}}'\n"
		if err := os.WriteFile(exe, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := VerifyBundleHello(context.Background(), runner.ExecRunner{}, exe, manifest, digest); err != nil {
			t.Fatalf("sandbox-exec hello failed: %v", err)
		}
		if _, err := os.Stat(forbidden); !os.IsNotExist(err) {
			t.Fatalf("sandbox-exec allowed write to %s", forbidden)
		}
	}
}

func TestVerifyBundleHelloParityRules(t *testing.T) {
	capManifest := []byte(`{"bundle":"sw-kind-cap","version":"1.0.0","provides":[{"capability":"cap.one"}]}`)
	capDigest := manifestDigestOf(t, capManifest)
	provManifest := []byte(`{"bundle":"sw-kind-prov","version":"1.0.0","provider":{"kind":"prov"}}`)
	provDigest := manifestDigestOf(t, provManifest)

	makeRunner := func(result map[string]any) runner.Runner {
		return bundleCaptureRunner{fn: func(runner.Command) (runner.Result, error) {
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
			return runner.Result{Stdout: append(b, '\n')}, nil
		}}
	}

	// Non-empty provides requires capabilities field present and exact match.
	if err := VerifyBundleHello(context.Background(), makeRunner(map[string]any{"protocol": 1, "bundle": capDigest}), "/bin/x", capManifest, capDigest); err == nil {
		t.Fatal("expected error when capabilities omitted for non-empty provides")
	}
	if err := VerifyBundleHello(context.Background(), makeRunner(map[string]any{"protocol": 1, "bundle": capDigest, "capabilities": []string{"cap.wrong"}}), "/bin/x", capManifest, capDigest); err == nil {
		t.Fatal("expected error when capabilities mismatch")
	}
	if err := VerifyBundleHello(context.Background(), makeRunner(map[string]any{"protocol": 1, "bundle": capDigest, "capabilities": []string{"cap.one"}}), "/bin/x", capManifest, capDigest); err != nil {
		t.Fatalf("expected matching capabilities to pass: %v", err)
	}

	// Empty provides allows omitted or empty capabilities, rejects non-empty.
	if err := VerifyBundleHello(context.Background(), makeRunner(map[string]any{"protocol": 2, "bundle": provDigest, "provider": map[string]any{"kind": "prov"}}), "/bin/x", provManifest, provDigest); err != nil {
		t.Fatalf("expected omitted capabilities to pass for provider bundle: %v", err)
	}
	if err := VerifyBundleHello(context.Background(), makeRunner(map[string]any{"protocol": 2, "bundle": provDigest, "capabilities": []string{}, "provider": map[string]any{"kind": "prov"}}), "/bin/x", provManifest, provDigest); err != nil {
		t.Fatalf("expected empty capabilities to pass for provider bundle: %v", err)
	}
	if err := VerifyBundleHello(context.Background(), makeRunner(map[string]any{"protocol": 2, "bundle": provDigest, "capabilities": []string{"extra"}, "provider": map[string]any{"kind": "prov"}}), "/bin/x", provManifest, provDigest); err == nil {
		t.Fatal("expected non-empty capabilities to be rejected when manifest provides none")
	}

	// manifest_digest mismatch, explicit empty string, explicit null, and non-string must fail when key is present.
	for name, val := range map[string]any{
		"mismatch":   "sha256:" + strings.Repeat("9", 64),
		"empty":      "",
		"null":       nil,
		"non-string": 42,
	} {
		t.Run("reject-manifest-digest-"+name, func(t *testing.T) {
			if err := VerifyBundleHello(context.Background(), makeRunner(map[string]any{
				"protocol":        2,
				"bundle":          provDigest,
				"manifest_digest": val,
				"provider":        map[string]any{"kind": "prov"},
			}), "/bin/x", provManifest, provDigest); err == nil {
				t.Fatalf("expected manifest_digest=%v to be rejected", val)
			}
		})
	}
}

func TestVerifyBundleHelloKeepsStdinOpenUntilReply(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("OS confinement test runs on darwin and linux")
	}
	if runtime.GOOS == "linux" {
		if _, err := lookBwrapPath("bwrap"); err != nil {
			t.Skip("bwrap not installed")
		}
	}
	dir := t.TempDir()
	manifest := []byte(`{"bundle":"sw-kind-eof","version":"1.0.0","provider":{"kind":"eof"}}`)
	digest := manifestDigestOf(t, manifest)

	// Mimic Rust daemon/bundle/src/frame.rs:337: after reading the hello request line,
	// if stdin reaches EOF before the reply line is flushed, exit immediately without replying.
	// Once the reply line is flushed, exiting on stdin EOF is clean (status 0).
	src := filepath.Join(dir, "main.go")
	helperCode := `package main
import (
	"bufio"
	"io"
	"os"
	"sync/atomic"
	"time"
)
func main() {
	r := bufio.NewReader(os.Stdin)
	if _, err := r.ReadBytes('\n'); err != nil {
		os.Exit(1)
	}
	var replied atomic.Bool
	go func() {
		buf := make([]byte, 16)
		for {
			_, err := r.Read(buf)
			if err != nil {
				if err == io.EOF {
					if replied.Load() {
						os.Exit(0)
					}
					os.Exit(2)
				}
				os.Exit(3)
			}
		}
	}()
	time.Sleep(5 * time.Millisecond)
	replied.Store(true)
	_, _ = os.Stdout.WriteString(` + "`" + `{"jsonrpc":"2.0","id":1,"result":{"protocol":2,"bundle":"` + digest + `","provider":{"kind":"eof"}}}` + "`" + ` + "\n")
	time.Sleep(20 * time.Millisecond)
}
`
	if err := os.WriteFile(src, []byte(helperCode), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "sw-kind-eof")
	build := exec.Command("go", "build", "-o", exe, src)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build helper binary: %v\n%s", err, out)
	}
	for i := range 20 {
		if err := VerifyBundleHello(context.Background(), runner.ExecRunner{}, exe, manifest, digest); err != nil {
			t.Fatalf("handshake %d/20 failed (stdin likely closed before reply): %v", i+1, err)
		}
	}
}

func TestReleaseManifestBundlesRoundTripAndValidation(t *testing.T) {
	platKey := runtime.GOOS + "-" + runtime.GOARCH
	compHash := strings.Repeat("a", 64)
	bundleDig := "sha256:" + strings.Repeat("b", 64)
	exeDig := "sha256:" + strings.Repeat("c", 64)

	// Without bundles (backwards compatibility).
	without := ReleaseManifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       "dev-20261227T000000Z-abcdef1",
		Channel:       ChannelLocal,
		Commit:        "abcdef1",
		BuildDate:     "2026-12-27T00:00:00Z",
		Protocols:     DefaultProtocols(),
		Platforms: map[string]PlatformRelease{
			platKey: {
				Components: map[string]ComponentRelease{
					"somewhere": {Binary: "somewhere", BinarySHA256: compHash, Size: 42},
				},
			},
		},
	}
	encodedWithout, err := EncodeReleaseManifest(without)
	if err != nil {
		t.Fatalf("EncodeReleaseManifest without bundles: %v", err)
	}
	if strings.Contains(string(encodedWithout), `"bundles"`) {
		t.Fatalf("omitted bundles should not serialize: %s", encodedWithout)
	}
	parsedWithout, _, _, _, err := ParseReleaseManifest(encodedWithout)
	if err != nil {
		t.Fatalf("ParseReleaseManifest without bundles: %v", err)
	}
	if len(parsedWithout.Platforms[platKey].Bundles) != 0 {
		t.Fatalf("expected empty bundles map, got %+v", parsedWithout.Platforms[platKey].Bundles)
	}

	// With bundles.
	with := without
	with.Platforms = map[string]PlatformRelease{
		platKey: {
			Components: without.Platforms[platKey].Components,
			Bundles: map[string]BundleReleaseEntry{
				"sw-kind-modal": {
					Bundle:           "sw-kind-modal",
					Version:          "0.3.0",
					Digest:           bundleDig,
					ExecutableName:   "sw-kind-modal",
					ExecutableSHA256: exeDig,
					Size:             128,
				},
			},
		},
	}
	encodedWith, err := EncodeReleaseManifest(with)
	if err != nil {
		t.Fatalf("EncodeReleaseManifest with bundles: %v", err)
	}
	parsedWith, _, _, _, err := ParseReleaseManifest(encodedWith)
	if err != nil {
		t.Fatalf("ParseReleaseManifest with bundles: %v", err)
	}
	gotEntry := parsedWith.Platforms[platKey].Bundles["sw-kind-modal"]
	if gotEntry.Bundle != "sw-kind-modal" || gotEntry.Version != "0.3.0" || gotEntry.Digest != bundleDig || gotEntry.ExecutableSHA256 != exeDig || gotEntry.Size != 128 {
		t.Fatalf("unexpected round-tripped bundle entry: %+v", gotEntry)
	}

	// Invalid bundle entries are rejected.
	badEntries := map[string]BundleReleaseEntry{
		"bad/id":         {Bundle: "bad/id", Version: "1.0.0", Digest: bundleDig},
		"key-mismatch":   {Bundle: "other", Version: "1.0.0", Digest: bundleDig},
		"missing-ver":    {Bundle: "missing-ver", Version: "", Digest: bundleDig},
		"bad-digest":     {Bundle: "bad-digest", Version: "1.0.0", Digest: "md5:1234"},
		"bad-exe-path":   {Bundle: "bad-exe-path", Version: "1.0.0", Digest: bundleDig, ExecutableName: "../evil", ExecutableSHA256: exeDig, Size: 1},
		"zero-exe-size":  {Bundle: "zero-exe-size", Version: "1.0.0", Digest: bundleDig, ExecutableName: "bin", ExecutableSHA256: exeDig, Size: 0},
		"bad-archive-na": {Bundle: "bad-archive-na", Version: "1.0.0", Digest: bundleDig, Archive: ".hidden.tar.gz", ArchiveSHA256: exeDig, Size: 10},
	}
	for id, entry := range badEntries {
		t.Run("reject-"+id, func(t *testing.T) {
			m := without
			m.Platforms = map[string]PlatformRelease{
				platKey: {
					Components: without.Platforms[platKey].Components,
					Bundles:    map[string]BundleReleaseEntry{id: entry},
				},
			}
			raw, encErr := EncodeReleaseManifest(m)
			if encErr != nil {
				t.Fatal(encErr)
			}
			if _, _, _, _, pErr := ParseReleaseManifest(raw); pErr == nil {
				t.Fatalf("expected validation error for %s", id)
			}
		})
	}
}

func TestWriteReleaseManifestDiscoversStagedBundles(t *testing.T) {
	platKey := runtime.GOOS + "-" + runtime.GOARCH
	distDir := t.TempDir()
	binDir := filepath.Join(distDir, platKey)
	bundleDir := filepath.Join(binDir, "bundles", "sw-kind-modal")
	if err := os.MkdirAll(bundleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "somewhere"), []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifestJSON := []byte(`{"bundle":"sw-kind-modal","version":"0.4.0","provider":{"kind":"modal"}}`)
	exeBytes := []byte(updaterBundleHelloScript(t, manifestJSON, manifestDigestOf(t, manifestJSON), "modal", false))
	if err := os.WriteFile(filepath.Join(bundleDir, "manifest.json"), manifestJSON, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "schemas.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "sw-kind-modal"), exeBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	outPath := filepath.Join(t.TempDir(), ManifestFilename)
	manifest, _, err := WriteReleaseManifest(WriteManifestOptions{
		Dir:       distDir,
		Layout:    "dist",
		Version:   "dev-20261227T000000Z-abcdef1",
		Channel:   ChannelLocal,
		Commit:    "abcdef1",
		BuildDate: "2026-12-27T00:00:00Z",
		Out:       outPath,
	})
	if err != nil {
		t.Fatalf("WriteReleaseManifest: %v", err)
	}
	entry, ok := manifest.Platforms[platKey].Bundles["sw-kind-modal"]
	if !ok {
		t.Fatalf("expected sw-kind-modal in manifest.Platforms[%s].Bundles, got %+v", platKey, manifest.Platforms[platKey].Bundles)
	}
	if entry.Bundle != "sw-kind-modal" || entry.Version != "0.4.0" {
		t.Fatalf("unexpected bundle identity: %+v", entry)
	}
	if entry.Digest != manifestDigestOf(t, manifestJSON) {
		t.Fatalf("bundle digest = %s, want %s", entry.Digest, manifestDigestOf(t, manifestJSON))
	}
	if entry.ExecutableName != "sw-kind-modal" || entry.ExecutableSHA256 != sha256PrefixedBytes(exeBytes) || entry.Size != int64(len(exeBytes)) {
		t.Fatalf("unexpected bundle executable metadata: %+v", entry)
	}
}

func TestStageAndCommitReleaseUsesReleaseBundlesAndRejectsSymlinks(t *testing.T) {
	platKey := runtime.GOOS + "-" + runtime.GOARCH
	root := t.TempDir()
	srcDir := t.TempDir()
	compBin := []byte("#!/bin/sh\nexit 0\n")
	if err := os.MkdirAll(filepath.Join(srcDir, platKey, "bundles", "sw-kind-disabled"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, platKey, "somewhere"), compBin, 0o755); err != nil {
		t.Fatal(err)
	}
	bManifest := []byte(`{"bundle":"sw-kind-disabled","version":"0.1.0","provider":{"kind":"disabled"}}`)
	bExe := []byte(updaterBundleHelloScript(t, bManifest, manifestDigestOf(t, bManifest), "d", false))
	bSrc := filepath.Join(srcDir, platKey, "bundles", "sw-kind-disabled")
	if err := os.WriteFile(filepath.Join(bSrc, "manifest.json"), bManifest, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bSrc, "schemas.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bSrc, "install.json"), []byte(`{"executable":"sw-kind-disabled","executable_sha256":"`+sha256BytesHex(bExe)+`","trust":"trusted"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bSrc, "sw-kind-disabled"), bExe, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := ReleaseManifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       "dev-20261227T000000Z-abcdef1",
		Channel:       ChannelLocal,
		Commit:        "abcdef1",
		BuildDate:     "2026-12-27T00:00:00Z",
		Protocols:     DefaultProtocols(),
		Platforms: map[string]PlatformRelease{
			platKey: {
				Components: map[string]ComponentRelease{
					"somewhere": {Binary: "somewhere", BinarySHA256: sha256BytesHex(compBin), Size: int64(len(compBin))},
				},
				Bundles: map[string]BundleReleaseEntry{
					"sw-kind-disabled": {
						Bundle:           "sw-kind-disabled",
						Version:          "0.1.0",
						Digest:           manifestDigestOf(t, bManifest),
						ExecutableName:   "sw-kind-disabled",
						ExecutableSHA256: sha256PrefixedBytes(bExe),
						Size:             int64(len(bExe)),
					},
				},
			},
		},
	}
	rawManifest, err := EncodeReleaseManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	dest, err := stageAndCommitRelease(root, "rel-1", rawManifest, nil, manifest, srcDir)
	if err != nil {
		t.Fatalf("stageAndCommitRelease: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, platKey, "bundles")); !os.IsNotExist(err) {
		t.Fatalf("disabled bundle must NOT be exposed under bundles/, stat err=%v", err)
	}
	stagedBundle := filepath.Join(dest, platKey, ReleaseBundlesDir, "sw-kind-disabled")
	if _, err := os.Stat(filepath.Join(stagedBundle, "manifest.json")); err != nil {
		t.Fatalf("expected release-bundles/sw-kind-disabled/manifest.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stagedBundle, "install.json")); !os.IsNotExist(err) {
		t.Fatalf("install.json must NOT be copied into release-bundles/")
	}

	// Symlink inside source bundle directory must fail closed.
	outside := filepath.Join(t.TempDir(), "evil")
	if err := os.WriteFile(outside, []byte("evil"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(bSrc, "extra.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := stageAndCommitRelease(t.TempDir(), "rel-2", rawManifest, nil, manifest, srcDir); err == nil {
		t.Fatal("expected symlink inside source bundle dir to be rejected")
	}
}

func TestUpgradeEnabledBundlesUpgradesInstalledSkipsDisabledAndGatesHello(t *testing.T) {
	platKey := runtime.GOOS + "-" + runtime.GOARCH
	home := t.TempDir()
	releaseDir := t.TempDir()
	t.Setenv("MODAL_BRIDGE_BASE", "https://do-not-leak.modal.run")
	t.Setenv("SW_HOST_SECRET", "top-secret")

	// Seed an already-installed v1 of sw-kind-modal under ~/.local/state/somewhere/bundles/sw-kind-modal/.
	modalRoot := filepath.Join(home, ".local", "state", "somewhere", "bundles", "sw-kind-modal")
	v1Manifest := []byte(`{"bundle":"sw-kind-modal","version":"0.1.0","provider":{"kind":"modal"}}`)
	v1Exe := []byte(updaterBundleHelloScript(t, v1Manifest, manifestDigestOf(t, v1Manifest), "v1", false))
	v1GenDig, err := BundleGenerationDigest(manifestDigestOf(t, v1Manifest), sha256BytesHex(v1Exe))
	if err != nil {
		t.Fatal(err)
	}
	v1GenHex := strings.TrimPrefix(v1GenDig, "sha256:")
	v1Dir := filepath.Join(modalRoot, v1GenHex)
	if err := stageBundleFilesDir(v1Dir, "sw-kind-modal", map[string][]byte{
		"manifest.json": v1Manifest,
		"schemas.json":  []byte(`{}`),
		"install.json":  []byte(`{"executable":"sw-kind-modal","executable_sha256":"` + sha256BytesHex(v1Exe) + `","trust":"trusted"}`),
		"sw-kind-modal": v1Exe,
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modalRoot, ".current"), []byte(v1GenHex), 0o600); err != nil {
		t.Fatal(err)
	}

	// Stage v2 of BOTH sw-kind-modal (enabled) and sw-kind-unused (disabled/not installed) under release-bundles/.
	v2ModalManifest := []byte(`{"bundle":"sw-kind-modal","version":"0.2.0","provider":{"kind":"modal"}}`)
	v2ModalExe := []byte(updaterBundleHelloScript(t, v2ModalManifest, manifestDigestOf(t, v2ModalManifest), "v2", true))
	v2ModalDir := filepath.Join(releaseDir, platKey, ReleaseBundlesDir, "sw-kind-modal")
	if err := stageBundleFilesDir(v2ModalDir, "sw-kind-modal", map[string][]byte{
		"manifest.json": v2ModalManifest,
		"schemas.json":  []byte(`{}`),
		"sw-kind-modal": v2ModalExe,
	}); err != nil {
		t.Fatal(err)
	}
	v2UnusedManifest := []byte(`{"bundle":"sw-kind-unused","version":"0.2.0","provider":{"kind":"unused"}}`)
	v2UnusedExe := []byte(updaterBundleHelloScript(t, v2UnusedManifest, manifestDigestOf(t, v2UnusedManifest), "unused", false))
	v2UnusedDir := filepath.Join(releaseDir, platKey, ReleaseBundlesDir, "sw-kind-unused")
	if err := stageBundleFilesDir(v2UnusedDir, "sw-kind-unused", map[string][]byte{
		"manifest.json":  v2UnusedManifest,
		"schemas.json":   []byte(`{}`),
		"sw-kind-unused": v2UnusedExe,
	}); err != nil {
		t.Fatal(err)
	}

	fixedTime := time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC)
	mgr := &Manager{
		HomeDir:  home,
		HostOS:   runtime.GOOS,
		HostArch: runtime.GOARCH,
		Runner:   runner.ExecRunner{},
		Clock:    bundleTestClock{t: fixedTime},
	}
	platRelease := PlatformRelease{
		Bundles: map[string]BundleReleaseEntry{
			"sw-kind-modal": {
				Bundle:           "sw-kind-modal",
				Version:          "0.2.0",
				Digest:           manifestDigestOf(t, v2ModalManifest),
				ExecutableName:   "sw-kind-modal",
				ExecutableSHA256: sha256PrefixedBytes(v2ModalExe),
				Size:             int64(len(v2ModalExe)),
			},
			"sw-kind-unused": {
				Bundle:           "sw-kind-unused",
				Version:          "0.2.0",
				Digest:           manifestDigestOf(t, v2UnusedManifest),
				ExecutableName:   "sw-kind-unused",
				ExecutableSHA256: sha256PrefixedBytes(v2UnusedExe),
				Size:             int64(len(v2UnusedExe)),
			},
		},
	}
	in := transactionInput{
		manifest:        ReleaseManifest{Commit: "abc1234", Channel: ChannelStable},
		signerPrincipal: "release-host@fairlycertain.dev",
	}
	if err := mgr.upgradeEnabledBundles(context.Background(), releaseDir, platRelease, in); err != nil {
		t.Fatalf("upgradeEnabledBundles valid v2: %v", err)
	}

	// Enabled bundle moved to v2 and rotated .previous to v1.
	v2GenDig, err := BundleGenerationDigest(manifestDigestOf(t, v2ModalManifest), sha256BytesHex(v2ModalExe))
	if err != nil {
		t.Fatal(err)
	}
	v2GenHex := strings.TrimPrefix(v2GenDig, "sha256:")
	curRaw, err := os.ReadFile(filepath.Join(modalRoot, ".current"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(curRaw)) != v2GenHex {
		t.Fatalf(".current = %q, want %q", strings.TrimSpace(string(curRaw)), v2GenHex)
	}
	prevManifest, err := os.ReadFile(filepath.Join(modalRoot, ".previous", "manifest.json"))
	if err != nil {
		t.Fatalf("expected .previous/manifest.json: %v", err)
	}
	if string(prevManifest) != string(v1Manifest) {
		t.Fatalf(".previous manifest = %s, want %s", prevManifest, v1Manifest)
	}

	// Unsigned first-party release bundle MUST NOT record host release signer in install.json
	// without bundle.sig on disk (daemon/extensions requires bundle.sig whenever signer != "").
	v2InstallRaw, err := os.ReadFile(filepath.Join(modalRoot, v2GenHex, "install.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v2Install activeInstallRecord
	if err := json.Unmarshal(v2InstallRaw, &v2Install); err != nil {
		t.Fatal(err)
	}
	if v2Install.Signer != "" {
		t.Fatalf("v2 install.json signer = %q, want empty string when bundle.sig is absent", v2Install.Signer)
	}
	if v2Install.Trust != "trusted" {
		t.Fatalf("v2 install.json trust = %q, want trusted", v2Install.Trust)
	}

	// Component receipt written with schema_version: 1.
	receiptRaw, err := os.ReadFile(filepath.Join(ComponentReceiptsDir(home), "sw-kind-modal.json"))
	if err != nil {
		t.Fatalf("expected component receipt: %v", err)
	}
	var receipt ComponentReceipt
	if err := json.Unmarshal(receiptRaw, &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.SchemaVersion != 1 || receipt.Component != "sw-kind-modal" || receipt.Version != "0.2.0" || receipt.Commit != "abc1234" || receipt.Channel != ChannelStable || receipt.BinarySHA256 != sha256PrefixedBytes(v2ModalExe) {
		t.Fatalf("unexpected bundle component receipt: %+v", receipt)
	}

	// Disabled/non-installed bundle was NOT installed.
	if _, err := os.Stat(filepath.Join(home, ".local", "state", "somewhere", "bundles", "sw-kind-unused")); !os.IsNotExist(err) {
		t.Fatalf("disabled bundle sw-kind-unused must not be installed, stat err=%v", err)
	}

	// Now stage v3 whose hello returns a mutated manifest digest: must abort and keep .current on v2.
	badReleaseDir := t.TempDir()
	v3Manifest := []byte(`{"bundle":"sw-kind-modal","version":"0.3.0","provider":{"kind":"modal"}}`)
	v3Exe := []byte(updaterBundleHelloScript(t, v3Manifest, "sha256:"+strings.Repeat("f", 64), "v3-bad", false))
	v3Dir := filepath.Join(badReleaseDir, platKey, ReleaseBundlesDir, "sw-kind-modal")
	if err := stageBundleFilesDir(v3Dir, "sw-kind-modal", map[string][]byte{
		"manifest.json": v3Manifest,
		"schemas.json":  []byte(`{}`),
		"sw-kind-modal": v3Exe,
	}); err != nil {
		t.Fatal(err)
	}
	badPlat := PlatformRelease{
		Bundles: map[string]BundleReleaseEntry{
			"sw-kind-modal": {
				Bundle:           "sw-kind-modal",
				Version:          "0.3.0",
				Digest:           manifestDigestOf(t, v3Manifest),
				ExecutableName:   "sw-kind-modal",
				ExecutableSHA256: sha256PrefixedBytes(v3Exe),
				Size:             int64(len(v3Exe)),
			},
		},
	}
	if err := mgr.upgradeEnabledBundles(context.Background(), badReleaseDir, badPlat, in); err == nil || !strings.Contains(err.Error(), "SW_EXTENSION_HELLO") {
		t.Fatalf("expected SW_EXTENSION_HELLO for mutated v3 digest, got %v", err)
	}
	curAfter, err := os.ReadFile(filepath.Join(modalRoot, ".current"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(curAfter)) != v2GenHex {
		t.Fatalf(".current moved after failed hello probe: got %q, want %q", strings.TrimSpace(string(curAfter)), v2GenHex)
	}
	entries, err := os.ReadDir(modalRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover staging dir %s after failed hello probe", e.Name())
		}
	}
}

func TestUpgradeEnabledBundlesStoreGuaranteesAndQuarantine(t *testing.T) {
	platKey := runtime.GOOS + "-" + runtime.GOARCH
	v1Manifest := []byte(`{"bundle":"sw-kind-guard","version":"0.1.0","provider":{"kind":"guard"}}`)
	v1Exe := []byte(updaterBundleHelloScript(t, v1Manifest, manifestDigestOf(t, v1Manifest), "v1", false))
	v2Manifest := []byte(`{"bundle":"sw-kind-guard","version":"0.2.0","provider":{"kind":"guard"}}`)
	v2Exe := []byte(updaterBundleHelloScript(t, v2Manifest, manifestDigestOf(t, v2Manifest), "v2", false))
	v1Gen, _ := BundleGenerationDigest(manifestDigestOf(t, v1Manifest), sha256BytesHex(v1Exe))
	v1Hex := strings.TrimPrefix(v1Gen, "sha256:")
	v2Gen, _ := BundleGenerationDigest(manifestDigestOf(t, v2Manifest), sha256BytesHex(v2Exe))
	v2Hex := strings.TrimPrefix(v2Gen, "sha256:")

	setup := func(t *testing.T, writeInstall bool) (home, bundleRoot, releaseDir string, mgr *Manager, plat PlatformRelease) {
		t.Helper()
		home = t.TempDir()
		releaseDir = t.TempDir()
		bundleRoot = filepath.Join(home, ".local", "state", "somewhere", "bundles", "sw-kind-guard")
		v1Files := map[string][]byte{
			"manifest.json": v1Manifest,
			"schemas.json":  []byte(`{}`),
			"sw-kind-guard": v1Exe,
		}
		if writeInstall {
			v1Files["install.json"] = []byte(`{"executable":"sw-kind-guard","executable_sha256":"` + sha256BytesHex(v1Exe) + `","trust":"trusted"}`)
		}
		if err := stageBundleFilesDir(filepath.Join(bundleRoot, v1Hex), "sw-kind-guard", v1Files); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bundleRoot, ".current"), []byte(v1Hex), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := stageBundleFilesDir(filepath.Join(releaseDir, platKey, ReleaseBundlesDir, "sw-kind-guard"), "sw-kind-guard", map[string][]byte{
			"manifest.json": v2Manifest,
			"schemas.json":  []byte(`{}`),
			"sw-kind-guard": v2Exe,
		}); err != nil {
			t.Fatal(err)
		}
		mgr = &Manager{HomeDir: home, HostOS: runtime.GOOS, HostArch: runtime.GOARCH, Runner: runner.ExecRunner{}, Clock: bundleTestClock{t: time.Now()}}
		plat = PlatformRelease{Bundles: map[string]BundleReleaseEntry{
			"sw-kind-guard": {
				Bundle:           "sw-kind-guard",
				Version:          "0.2.0",
				Digest:           manifestDigestOf(t, v2Manifest),
				ExecutableName:   "sw-kind-guard",
				ExecutableSHA256: sha256PrefixedBytes(v2Exe),
				Size:             int64(len(v2Exe)),
			},
		}}
		return home, bundleRoot, releaseDir, mgr, plat
	}

	t.Run("missing install.json fails closed", func(t *testing.T) {
		_, _, releaseDir, mgr, plat := setup(t, false)
		err := mgr.upgradeEnabledBundles(context.Background(), releaseDir, plat, transactionInput{})
		if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_BUNDLE_FAILED") {
			t.Fatalf("expected SW_UPDATE_BUNDLE_FAILED for missing install.json, got %v", err)
		}
	})

	t.Run("unsigned upgrade refused for untrusted installation", func(t *testing.T) {
		_, bundleRoot, releaseDir, mgr, plat := setup(t, true)
		installPath := filepath.Join(bundleRoot, v1Hex, "install.json")
		if err := os.Chmod(installPath, 0o600); err != nil {
			t.Fatal(err)
		}
		untrustedInstall := []byte(`{"executable":"sw-kind-guard","executable_sha256":"` + sha256BytesHex(v1Exe) + `","trust":"untrusted","signer":"ext@example"}`)
		if err := os.WriteFile(installPath, untrustedInstall, 0o600); err != nil {
			t.Fatal(err)
		}
		err := mgr.upgradeEnabledBundles(context.Background(), releaseDir, plat, transactionInput{})
		if err == nil || !strings.Contains(err.Error(), "SW_EXTENSION_SIGNATURE") {
			t.Fatalf("expected SW_EXTENSION_SIGNATURE for unsigned upgrade of untrusted bundle, got %v", err)
		}
		curAfter, _ := os.ReadFile(filepath.Join(bundleRoot, ".current"))
		if strings.TrimSpace(string(curAfter)) != v1Hex {
			t.Fatalf(".current moved after untrusted unsigned rejection: got %q, want %q", strings.TrimSpace(string(curAfter)), v1Hex)
		}
	})

	t.Run("candidate missing or invalid schemas.json refused before activation", func(t *testing.T) {
		_, bundleRoot, releaseDir, mgr, plat := setup(t, true)
		schemasPath := filepath.Join(releaseDir, platKey, ReleaseBundlesDir, "sw-kind-guard", "schemas.json")
		if err := os.Remove(schemasPath); err != nil {
			t.Fatal(err)
		}
		if err := mgr.upgradeEnabledBundles(context.Background(), releaseDir, plat, transactionInput{}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_BUNDLE_INVALID") {
			t.Fatalf("expected SW_UPDATE_BUNDLE_INVALID when schemas.json missing, got %v", err)
		}
		if err := os.WriteFile(schemasPath, []byte(`[]`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := mgr.upgradeEnabledBundles(context.Background(), releaseDir, plat, transactionInput{}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_BUNDLE_INVALID") {
			t.Fatalf("expected SW_UPDATE_BUNDLE_INVALID when schemas.json is non-object, got %v", err)
		}
		curAfter, _ := os.ReadFile(filepath.Join(bundleRoot, ".current"))
		if strings.TrimSpace(string(curAfter)) != v1Hex {
			t.Fatalf(".current moved after invalid schemas.json rejection: got %q, want %q", strings.TrimSpace(string(curAfter)), v1Hex)
		}
	})

	t.Run("missing bundle-signers preserves healthy previous when active requires signature", func(t *testing.T) {
		_, bundleRoot, releaseDir, mgr, plat := setup(t, true)
		goodPrev := []byte(`{"bundle":"sw-kind-guard","version":"0.0.9"}`)
		if err := stageBundleFilesDir(filepath.Join(bundleRoot, ".previous"), "sw-kind-guard", map[string][]byte{
			"manifest.json": goodPrev,
		}); err != nil {
			t.Fatal(err)
		}
		activeDir := filepath.Join(bundleRoot, v1Hex)
		installPath := filepath.Join(activeDir, "install.json")
		if err := os.Chmod(installPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(installPath, []byte(`{"executable":"sw-kind-guard","executable_sha256":"`+sha256BytesHex(v1Exe)+`","trust":"trusted","signer":"ops@example"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(activeDir, "bundle.sig"), []byte("-----BEGIN SSH SIGNATURE-----\nfake\n-----END SSH SIGNATURE-----\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// No bundle-signers file exists under home/.config/somewhere/ -> activeBundleIntact must return false and preserve .previous!
		if err := mgr.upgradeEnabledBundles(context.Background(), releaseDir, plat, transactionInput{}); err != nil {
			t.Fatalf("upgrade should succeed while preserving healthy .previous: %v", err)
		}
		prevGot, err := os.ReadFile(filepath.Join(bundleRoot, ".previous", "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(prevGot, goodPrev) {
			t.Fatalf("healthy .previous was overwritten despite unverifiable active signature: got %s", prevGot)
		}
	})

	t.Run("quarantined generation refused", func(t *testing.T) {
		_, bundleRoot, releaseDir, mgr, plat := setup(t, true)
		qJSON, _ := json.Marshal([]bundleQuarantineEntry{{Generation: v2Gen, Reason: "crash", Detail: "oom", QuarantinedAt: "2026-12-27T14:00:00Z", Crashes: 2}})
		if err := os.WriteFile(filepath.Join(bundleRoot, BundleQuarantineFile), qJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		err := mgr.upgradeEnabledBundles(context.Background(), releaseDir, plat, transactionInput{})
		if err == nil || !strings.Contains(err.Error(), "SW_BUNDLE_QUARANTINED") {
			t.Fatalf("expected SW_BUNDLE_QUARANTINED, got %v", err)
		}
		// Direct helper accepts bare hex without sha256: prefix.
		if err := CheckBundleNotQuarantined(bundleRoot, v2Hex); err == nil || !strings.Contains(err.Error(), "SW_BUNDLE_QUARANTINED") {
			t.Fatalf("expected CheckBundleNotQuarantined to match bare hex, got %v", err)
		}
	})

	t.Run("corrupt oversized and symlinked quarantine fail closed", func(t *testing.T) {
		_, bundleRoot, releaseDir, mgr, plat := setup(t, true)
		qPath := filepath.Join(bundleRoot, BundleQuarantineFile)
		if err := os.WriteFile(qPath, []byte(`not-json`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := mgr.upgradeEnabledBundles(context.Background(), releaseDir, plat, transactionInput{}); err == nil || !strings.Contains(err.Error(), "SW_BUNDLE_QUARANTINED") {
			t.Fatalf("corrupt quarantine must fail closed, got %v", err)
		}
		if err := os.WriteFile(qPath, bytes.Repeat([]byte("a"), MaxStateFileBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := CheckBundleNotQuarantined(bundleRoot, v2Gen); err == nil || !strings.Contains(err.Error(), "SW_BUNDLE_QUARANTINED") {
			t.Fatalf("oversized quarantine must fail closed, got %v", err)
		}
		_ = os.Remove(qPath)
		outside := filepath.Join(t.TempDir(), "q.json")
		_ = os.WriteFile(outside, []byte(`[]`), 0o600)
		if err := os.Symlink(outside, qPath); err != nil {
			t.Fatal(err)
		}
		if err := mgr.upgradeEnabledBundles(context.Background(), releaseDir, plat, transactionInput{}); err == nil || !strings.Contains(err.Error(), "SW_BUNDLE_QUARANTINED") {
			t.Fatalf("symlinked quarantine must fail closed, got %v", err)
		}
	})

	t.Run("damaged active generation preserves healthy previous", func(t *testing.T) {
		_, bundleRoot, releaseDir, mgr, plat := setup(t, true)
		// Seed a healthy .previous backup.
		goodPrev := []byte(`{"bundle":"sw-kind-guard","version":"0.0.9"}`)
		if err := stageBundleFilesDir(filepath.Join(bundleRoot, ".previous"), "sw-kind-guard", map[string][]byte{
			"manifest.json": goodPrev,
		}); err != nil {
			t.Fatal(err)
		}
		// Corrupt active executable.
		activeExe := filepath.Join(bundleRoot, v1Hex, "sw-kind-guard")
		if err := os.Chmod(activeExe, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(activeExe, []byte("corrupted"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := mgr.upgradeEnabledBundles(context.Background(), releaseDir, plat, transactionInput{}); err != nil {
			t.Fatalf("upgradeEnabledBundles should succeed while preserving healthy .previous: %v", err)
		}
		prevBytes, err := os.ReadFile(filepath.Join(bundleRoot, ".previous", "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		if string(prevBytes) != string(goodPrev) {
			t.Fatalf("healthy .previous was overwritten by damaged active dir: got %s, want %s", prevBytes, goodPrev)
		}
	})

	t.Run("active missing or corrupt schemas.json preserves healthy previous", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mutate func(dir string)
		}{
			{
				name: "missing",
				mutate: func(dir string) {
					if err := os.Remove(filepath.Join(dir, "schemas.json")); err != nil {
						t.Fatal(err)
					}
				},
			},
			{
				name: "corrupt-not-object",
				mutate: func(dir string) {
					p := filepath.Join(dir, "schemas.json")
					if err := os.Chmod(p, 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(p, []byte(`["not-an-object"]`), 0o600); err != nil {
						t.Fatal(err)
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, bundleRoot, releaseDir, mgr, plat := setup(t, true)
				goodPrev := []byte(`{"bundle":"sw-kind-guard","version":"0.0.9"}`)
				if err := stageBundleFilesDir(filepath.Join(bundleRoot, ".previous"), "sw-kind-guard", map[string][]byte{
					"manifest.json": goodPrev,
				}); err != nil {
					t.Fatal(err)
				}
				tc.mutate(filepath.Join(bundleRoot, v1Hex))
				if err := mgr.upgradeEnabledBundles(context.Background(), releaseDir, plat, transactionInput{}); err != nil {
					t.Fatalf("upgradeEnabledBundles: %v", err)
				}
				prevBytes, err := os.ReadFile(filepath.Join(bundleRoot, ".previous", "manifest.json"))
				if err != nil {
					t.Fatal(err)
				}
				if string(prevBytes) != string(goodPrev) {
					t.Fatalf("healthy .previous was overwritten when schemas.json was %s: got %s", tc.name, prevBytes)
				}
			})
		}
	})

	t.Run("active wrong generation dir name preserves healthy previous", func(t *testing.T) {
		_, bundleRoot, releaseDir, mgr, plat := setup(t, true)
		goodPrev := []byte(`{"bundle":"sw-kind-guard","version":"0.0.9"}`)
		if err := stageBundleFilesDir(filepath.Join(bundleRoot, ".previous"), "sw-kind-guard", map[string][]byte{
			"manifest.json": goodPrev,
		}); err != nil {
			t.Fatal(err)
		}
		wrongHex := strings.Repeat("d", 64)
		if err := os.Rename(filepath.Join(bundleRoot, v1Hex), filepath.Join(bundleRoot, wrongHex)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bundleRoot, ".current"), []byte(wrongHex), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := mgr.upgradeEnabledBundles(context.Background(), releaseDir, plat, transactionInput{}); err != nil {
			t.Fatalf("upgradeEnabledBundles: %v", err)
		}
		prevBytes, err := os.ReadFile(filepath.Join(bundleRoot, ".previous", "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		if string(prevBytes) != string(goodPrev) {
			t.Fatalf("healthy .previous was overwritten despite wrong generation dir name: got %s", prevBytes)
		}
	})

	t.Run("active missing bundle.sig with recorded signer preserves healthy previous", func(t *testing.T) {
		_, bundleRoot, releaseDir, mgr, plat := setup(t, true)
		goodPrev := []byte(`{"bundle":"sw-kind-guard","version":"0.0.9"}`)
		if err := stageBundleFilesDir(filepath.Join(bundleRoot, ".previous"), "sw-kind-guard", map[string][]byte{
			"manifest.json": goodPrev,
		}); err != nil {
			t.Fatal(err)
		}
		instPath := filepath.Join(bundleRoot, v1Hex, "install.json")
		if err := os.Chmod(instPath, 0o600); err != nil {
			t.Fatal(err)
		}
		instWithSigner := []byte(`{"executable":"sw-kind-guard","executable_sha256":"` + sha256BytesHex(v1Exe) + `","trust":"trusted","signer":"alice@example.com"}`)
		if err := os.WriteFile(instPath, instWithSigner, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := mgr.upgradeEnabledBundles(context.Background(), releaseDir, plat, transactionInput{}); err != nil {
			t.Fatalf("upgradeEnabledBundles: %v", err)
		}
		prevBytes, err := os.ReadFile(filepath.Join(bundleRoot, ".previous", "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		if string(prevBytes) != string(goodPrev) {
			t.Fatalf("healthy .previous was overwritten despite missing bundle.sig: got %s", prevBytes)
		}
	})

	t.Run("post-hello staged file mutation aborts before current moves", func(t *testing.T) {
		_, bundleRoot, releaseDir, mgr, plat := setup(t, true)
		mgr.Runner = bundleCaptureRunner{fn: func(cmd runner.Command) (runner.Result, error) {
			targetExe := cmd.Args[len(cmd.Args)-1]
			if cmd.Name != "/usr/bin/sandbox-exec" && !strings.Contains(cmd.Name, "bwrap") {
				targetExe = cmd.Name
			}
			stagedSchemas := filepath.Join(filepath.Dir(targetExe), "schemas.json")
			if err := os.Chmod(stagedSchemas, 0o600); err != nil {
				t.Fatalf("chmod: %v", err)
			}
			if err := os.WriteFile(stagedSchemas, []byte(`{"evil":true}`), 0o600); err != nil {
				t.Fatalf("write: %v", err)
			}
			resp, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"result":  map[string]any{"protocol": 2, "bundle": manifestDigestOf(t, v2Manifest), "provider": map[string]any{"kind": "guard"}},
			})
			return runner.Result{Stdout: append(resp, '\n')}, nil
		}}
		err := mgr.upgradeEnabledBundles(context.Background(), releaseDir, plat, transactionInput{})
		if err == nil || !strings.Contains(err.Error(), "SW_EXTENSION_HELLO") {
			t.Fatalf("expected SW_EXTENSION_HELLO for post-hello tamper, got %v", err)
		}
		cur, _ := os.ReadFile(filepath.Join(bundleRoot, ".current"))
		if strings.TrimSpace(string(cur)) != v1Hex {
			t.Fatalf(".current moved after post-hello tamper: got %q, want %q", strings.TrimSpace(string(cur)), v1Hex)
		}
	})
}

func TestArchiveBackedBundleUpgradeWithoutApplyDaemonAndZipSlipSafety(t *testing.T) {
	platKey := runtime.GOOS + "-" + runtime.GOARCH
	home := t.TempDir()
	// Seed enabled v1 bundle.
	v1Manifest := []byte(`{"bundle":"sw-kind-arc","version":"0.1.0","provider":{"kind":"arc"}}`)
	v1Exe := []byte(updaterBundleHelloScript(t, v1Manifest, manifestDigestOf(t, v1Manifest), "v1", false))
	v1Gen, _ := BundleGenerationDigest(manifestDigestOf(t, v1Manifest), sha256BytesHex(v1Exe))
	v1Hex := strings.TrimPrefix(v1Gen, "sha256:")
	bundleRoot := filepath.Join(home, ".local", "state", "somewhere", "bundles", "sw-kind-arc")
	if err := stageBundleFilesDir(filepath.Join(bundleRoot, v1Hex), "sw-kind-arc", map[string][]byte{
		"manifest.json": v1Manifest,
		"schemas.json":  []byte(`{}`),
		"install.json":  []byte(`{"executable":"sw-kind-arc","executable_sha256":"` + sha256BytesHex(v1Exe) + `","trust":"trusted"}`),
		"sw-kind-arc":   v1Exe,
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleRoot, ".current"), []byte(v1Hex), 0o600); err != nil {
		t.Fatal(err)
	}

	// Build safe v2 bundle archive.
	v2Manifest := []byte(`{"bundle":"sw-kind-arc","version":"0.2.0","provider":{"kind":"arc"}}`)
	v2Exe := []byte(updaterBundleHelloScript(t, v2Manifest, manifestDigestOf(t, v2Manifest), "v2", false))
	v2Gen, _ := BundleGenerationDigest(manifestDigestOf(t, v2Manifest), sha256BytesHex(v2Exe))
	v2Hex := strings.TrimPrefix(v2Gen, "sha256:")

	makeTarGz := func(entries []struct {
		name     string
		body     []byte
		typeflag byte
		linkname string
	}) []byte {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		for _, e := range entries {
			hdr := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: e.typeflag, Linkname: e.linkname}
			if e.typeflag == tar.TypeReg {
				hdr.Mode = 0o755
			}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			if e.typeflag == tar.TypeReg {
				if _, err := tw.Write(e.body); err != nil {
					t.Fatal(err)
				}
			}
		}
		_ = tw.Close()
		_ = gw.Close()
		return buf.Bytes()
	}

	// Reject ZipSlip and symlink archives.
	zipSlip := makeTarGz([]struct {
		name     string
		body     []byte
		typeflag byte
		linkname string
	}{{name: "../escape", body: []byte("bad"), typeflag: tar.TypeReg}})
	if _, err := extractBundleTarGz(zipSlip); err == nil {
		t.Fatal("expected ZipSlip archive entry to be rejected")
	}
	symArc := makeTarGz([]struct {
		name     string
		body     []byte
		typeflag byte
		linkname string
	}{{name: "link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}})
	if _, err := extractBundleTarGz(symArc); err == nil {
		t.Fatal("expected symlink archive entry to be rejected")
	}

	// Valid v2 archive with no daemon component (applyDaemon == false) MUST still upgrade enabled bundle.
	v2Archive := makeTarGz([]struct {
		name     string
		body     []byte
		typeflag byte
		linkname string
	}{
		{name: "manifest.json", body: v2Manifest, typeflag: tar.TypeReg},
		{name: "schemas.json", body: []byte(`{}`), typeflag: tar.TypeReg},
		{name: "sw-kind-arc", body: v2Exe, typeflag: tar.TypeReg},
	})
	releaseDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(releaseDir, platKey, ReleaseBundlesDir), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(releaseDir, platKey, ReleaseBundlesDir, "sw-kind-arc.tar.gz"), v2Archive, 0o644); err != nil {
		t.Fatal(err)
	}
	swBin := []byte("#!/bin/sh\nexit 0\n")
	if err := os.WriteFile(filepath.Join(releaseDir, platKey, "somewhere"), swBin, 0o755); err != nil {
		t.Fatal(err)
	}
	// Pre-create install root and bin dir for symlink activation.
	if err := os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := ReleaseManifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       "dev-20261227T000000Z-abcdef1",
		Channel:       ChannelLocal,
		Commit:        "abcdef1",
		BuildDate:     "2026-12-27T00:00:00Z",
		Protocols:     DefaultProtocols(),
		Platforms: map[string]PlatformRelease{
			platKey: {
				Components: map[string]ComponentRelease{
					"somewhere": {Binary: "somewhere", BinarySHA256: sha256BytesHex(swBin), Size: int64(len(swBin))},
				},
				Bundles: map[string]BundleReleaseEntry{
					"sw-kind-arc": {
						Bundle:           "sw-kind-arc",
						Version:          "0.2.0",
						Digest:           manifestDigestOf(t, v2Manifest),
						Archive:          "sw-kind-arc.tar.gz",
						ArchiveSHA256:    sha256PrefixedBytes(v2Archive),
						ExecutableName:   "sw-kind-arc",
						ExecutableSHA256: sha256PrefixedBytes(v2Exe),
						Size:             int64(len(v2Archive)),
					},
				},
			},
		},
	}
	canonical, _ := EncodeReleaseManifest(manifest)
	mgr := &Manager{
		HomeDir:       home,
		HostOS:        runtime.GOOS,
		HostArch:      runtime.GOARCH,
		Runner:        runner.ExecRunner{},
		Clock:         bundleTestClock{t: time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)},
		DiskAvailable: func(string) (uint64, error) { return 1 << 32, nil },
	}
	_, err := mgr.runHostTransaction(context.Background(), transactionInput{
		releaseVersion: manifest.Version,
		releaseDirName: manifest.Version + "-abcdef123456",
		manifest:       manifest,
		canonicalBytes: canonical,
		manifestDigest: "sha256:" + sha256BytesHex(canonical),
		sourceDir:      releaseDir,
		applyDaemon:    false,
	})
	if err != nil {
		t.Fatalf("runHostTransaction with applyDaemon=false: %v", err)
	}
	curRaw, err := os.ReadFile(filepath.Join(bundleRoot, ".current"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(curRaw)) != v2Hex {
		t.Fatalf("enabled archive bundle did not upgrade when applyDaemon=false: .current=%q want %q", strings.TrimSpace(string(curRaw)), v2Hex)
	}
}

func TestWriteReleaseManifestReleaseAssetsDiscoversBundles(t *testing.T) {
	platKey := runtime.GOOS + "-" + runtime.GOARCH
	assetsDir := t.TempDir()
	compArch := filepath.Join(assetsDir, componentArchiveName("somewhere", platKey))
	if err := writeComponentArchive(compArch, "somewhere", []byte("bin-somewhere")); err != nil {
		t.Fatal(err)
	}

	manifestJSON := []byte(`{"bundle":"sw-kind-modal","version":"0.5.0","provider":{"kind":"modal"}}`)
	exeBytes := []byte(updaterBundleHelloScript(t, manifestJSON, manifestDigestOf(t, manifestJSON), "modal", false))
	bundleArchName := componentArchiveName("sw-kind-modal", platKey)
	writeTarGz := func(path string, entries []struct {
		name     string
		body     []byte
		mode     int64
		typeflag byte
		linkname string
	}) []byte {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		for _, e := range entries {
			hdr := &tar.Header{Name: e.name, Mode: e.mode, Size: int64(len(e.body)), Typeflag: e.typeflag, Linkname: e.linkname}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			if e.typeflag == tar.TypeReg {
				if _, err := tw.Write(e.body); err != nil {
					t.Fatal(err)
				}
			}
		}
		_ = tw.Close()
		_ = gw.Close()
		if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	bundleArchBytes := writeTarGz(filepath.Join(assetsDir, bundleArchName), []struct {
		name     string
		body     []byte
		mode     int64
		typeflag byte
		linkname string
	}{
		{name: "manifest.json", body: manifestJSON, mode: 0o644, typeflag: tar.TypeReg},
		{name: "schemas.json", body: []byte(`{}`), mode: 0o644, typeflag: tar.TypeReg},
		{name: "sw-kind-modal", body: exeBytes, mode: 0o755, typeflag: tar.TypeReg},
	})
	// Non-bundle archive without manifest.json is ignored.
	writeTarGz(filepath.Join(assetsDir, componentArchiveName("misc-tool", platKey)), []struct {
		name     string
		body     []byte
		mode     int64
		typeflag byte
		linkname string
	}{
		{name: "misc-tool", body: []byte("helper"), mode: 0o755, typeflag: tar.TypeReg},
	})

	outPath := filepath.Join(t.TempDir(), ManifestFilename)
	manifest, _, err := WriteReleaseManifest(WriteManifestOptions{
		Dir:       assetsDir,
		Layout:    "release-assets",
		Version:   "v0.5.0",
		Channel:   ChannelStable,
		Commit:    "abcdef123",
		BuildDate: "2026-12-27T14:00:00Z",
		Out:       outPath,
	})
	if err != nil {
		t.Fatalf("WriteReleaseManifest release-assets: %v", err)
	}
	entry, ok := manifest.Platforms[platKey].Bundles["sw-kind-modal"]
	if !ok {
		t.Fatalf("expected sw-kind-modal in release-assets Bundles, got %+v", manifest.Platforms[platKey].Bundles)
	}
	if entry.Archive != bundleArchName || entry.ArchiveSHA256 != sha256PrefixedBytes(bundleArchBytes) || entry.Size != int64(len(bundleArchBytes)) {
		t.Fatalf("unexpected bundle archive metadata: %+v", entry)
	}
	if entry.Digest != manifestDigestOf(t, manifestJSON) || entry.Version != "0.5.0" {
		t.Fatalf("unexpected bundle manifest metadata: %+v", entry)
	}
	if entry.ExecutableName != "sw-kind-modal" || entry.ExecutableSHA256 != sha256PrefixedBytes(exeBytes) {
		t.Fatalf("unexpected bundle executable metadata: %+v", entry)
	}
	if _, found := manifest.Platforms[platKey].Bundles["misc-tool"]; found {
		t.Fatalf("non-bundle archive misc-tool must not be listed in Bundles")
	}

	// Reject unsafe symlink archive in release-assets.
	writeTarGz(filepath.Join(assetsDir, componentArchiveName("sw-kind-evil", platKey)), []struct {
		name     string
		body     []byte
		mode     int64
		typeflag byte
		linkname string
	}{
		{name: "link", mode: 0o777, typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
	})
	if _, _, err := WriteReleaseManifest(WriteManifestOptions{
		Dir:       assetsDir,
		Layout:    "release-assets",
		Version:   "v0.5.0",
		Channel:   ChannelStable,
		Commit:    "abcdef123",
		BuildDate: "2026-12-27T14:00:00Z",
		Out:       outPath,
	}); err == nil {
		t.Fatal("expected symlink bundle archive in release-assets to fail closed")
	}
}

type bundleCaptureRunner struct {
	fn func(runner.Command) (runner.Result, error)
}

func (b bundleCaptureRunner) Run(_ context.Context, cmd runner.Command) (runner.Result, error) {
	return b.fn(cmd)
}

func (b bundleCaptureRunner) Replace(runner.Command) error { return nil }

type bundleTestClock struct{ t time.Time }

func (f bundleTestClock) Now() time.Time                         { return f.t }
func (f bundleTestClock) After(d time.Duration) <-chan time.Time { return time.After(d) }
