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
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

const (
	// BundleHelloTimeout bounds the pre-flip clean-env hello handshake against a staged bundle.
	BundleHelloTimeout = 10 * time.Second

	// BundleQuarantineFile is the per-bundle durable quarantine file shared with Rust swd.
	BundleQuarantineFile = ".quarantine.json"

	// BundleLockFile is the per-bundle exclusive advisory lock file shared with Rust swd.
	BundleLockFile = ".lock"

	// ReleaseBundlesDir holds staged release bundles outside bundles/ so swd never
	// auto-discovers disabled bundles.
	ReleaseBundlesDir = "release-bundles"

	bundleHostProtocolMin    int64 = 1
	bundleHostProtocolMax    int64 = 2
	bundleProviderProto      int64 = 2
	maxBundleArchiveBytes    int64 = 256 << 20
	maxBundleHelloReplyBytes       = 1 << 20

	// darwinHelloSandboxProfile confines a candidate bundle's hello probe on macOS:
	// denies all writes and all network access while permitting read/exec (Tier-1 parity
	// with daemon/extensions/src/confine.rs).
	darwinHelloSandboxProfile = "(version 1)(deny default)(allow process-exec)(allow process-fork)(allow file-read*)(allow sysctl-read)(allow mach-lookup)"
)

type bundleHelloResponse struct {
	JSONRPC string             `json:"jsonrpc"`
	ID      *int64             `json:"id"`
	Result  *bundleHelloResult `json:"result,omitempty"`
	Error   *bundleHelloError  `json:"error,omitempty"`
}

type bundleHelloError struct {
	Code    int64  `json:"code"`
	Message string `json:"message"`
}

type bundleHelloResult struct {
	Protocol       *int64          `json:"protocol"`
	Bundle         string          `json:"bundle"`
	ManifestDigest json.RawMessage `json:"manifest_digest,omitempty"`
	Capabilities   []string        `json:"capabilities,omitempty"`
	Provider       *struct {
		Kind  string   `json:"kind"`
		Verbs []string `json:"verbs,omitempty"`
	} `json:"provider,omitempty"`
}

type bundleHelloManifest struct {
	Bundle       string `json:"bundle"`
	Version      string `json:"version"`
	HostProtocol *struct {
		Min int64 `json:"min"`
		Max int64 `json:"max"`
	} `json:"host_protocol,omitempty"`
	Provider *struct {
		Kind  string   `json:"kind"`
		Verbs []string `json:"verbs,omitempty"`
	} `json:"provider,omitempty"`
	Provides []struct {
		Capability string `json:"capability"`
	} `json:"provides,omitempty"`
}

type bundleQuarantineEntry struct {
	Generation    string `json:"generation"`
	Reason        string `json:"reason"`
	Detail        string `json:"detail"`
	QuarantinedAt string `json:"quarantined_at"`
	Crashes       uint32 `json:"crashes"`
}

// isExecRunner reports whether run executes real OS subprocesses (true for nil or ExecRunner).
func isExecRunner(run runner.Runner) bool {
	if run == nil {
		return true
	}
	switch run.(type) {
	case runner.ExecRunner, *runner.ExecRunner:
		return true
	default:
		return false
	}
}

func lookBwrapPath(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil && p != "" {
		return p, nil
	}
	if name == "bwrap" {
		for _, candidate := range []string{"/usr/bin/bwrap", "/bin/bwrap"} {
			if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
				return candidate, nil
			}
		}
	}
	return "", exec.ErrNotFound
}

func confinedHelloCommandFor(
	goos, stagedDir, executable string,
	lookPath func(string) (string, error),
	requireConfinement bool,
	stdin io.Reader,
) (runner.Command, error) {
	if stagedDir == "" {
		stagedDir = filepath.Dir(executable)
	}
	cmd := runner.Command{
		Name:     executable,
		CleanEnv: true,
		Env:      map[string]string{"PATH": "/usr/bin:/bin"},
		Stdin:    stdin,
	}
	switch goos {
	case "darwin":
		cmd.Name = "/usr/bin/sandbox-exec"
		cmd.Args = []string{"-p", darwinHelloSandboxProfile, "--", executable}
		return cmd, nil
	case "linux":
		bwrapPath, err := lookPath("bwrap")
		if err == nil && bwrapPath != "" {
			cmd.Name = bwrapPath
			args := []string{
				"--ro-bind", "/", "/",
				"--dev", "/dev",
				"--proc", "/proc",
				"--tmpfs", "/tmp",
			}
			if stagedDir != "" && stagedDir != "/" {
				args = append(args, "--ro-bind", stagedDir, stagedDir)
			}
			args = append(args,
				"--unshare-pid",
				"--unshare-net",
				"--die-with-parent",
				"--new-session",
				"--", executable,
			)
			cmd.Args = args
			return cmd, nil
		}
		if requireConfinement {
			return runner.Command{}, clierror.New(
				"SW_EXTENSION_HELLO",
				"bubblewrap (bwrap) is required to confine bundle hello probes on Linux, but bwrap was not found on PATH",
			)
		}
		return cmd, nil
	default:
		return cmd, nil
	}
}

// VerifyBundleHello spawns executable through run inside an OS sandbox with a clean
// minimal environment (CleanEnv=true, PATH=/usr/bin:/bin, never forwarding host secrets or
// MODAL_BRIDGE_BASE), sends a JSON-RPC 2.0 `hello` handshake, and verifies exact RFC 8785
// manifest SHA-256 parity, host protocol compatibility, and provider/capability declarations.
func VerifyBundleHello(ctx context.Context, run runner.Runner, executable string, manifestText []byte, expectedManifestDigest string) error {
	return VerifyBundleHelloWithOptions(ctx, run, executable, manifestText, expectedManifestDigest, isExecRunner(run))
}

// VerifyBundleHelloWithOptions is like VerifyBundleHello with explicit requireConfinement
// control (used when probing untrusted bundles on Linux where absent bwrap must fail closed).
func VerifyBundleHelloWithOptions(ctx context.Context, run runner.Runner, executable string, manifestText []byte, expectedManifestDigest string, requireConfinement bool) error {
	if run == nil {
		run = runner.ExecRunner{}
	}
	if !isValidPrefixedSHA256(expectedManifestDigest) {
		return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("invalid expected manifest digest %q", expectedManifestDigest))
	}
	var manifest bundleHelloManifest
	if err := json.Unmarshal(manifestText, &manifest); err != nil {
		return clierror.New("SW_EXTENSION_HELLO", "cannot parse bundle manifest.json").WithCause(err)
	}
	reqBytes, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "hello",
		"params": map[string]any{
			"protocol": map[string]int64{
				"min": bundleHostProtocolMin,
				"max": bundleHostProtocolMax,
			},
		},
	})
	if err != nil {
		return clierror.New("SW_EXTENSION_HELLO", "cannot encode bundle hello request").WithCause(err)
	}
	reqBytes = append(reqBytes, '\n')

	realExec := isExecRunner(run)
	var stdin io.Reader
	if !realExec {
		stdin = bytes.NewReader(reqBytes)
	}
	cmd, err := confinedHelloCommandFor(runtime.GOOS, filepath.Dir(executable), executable, lookBwrapPath, requireConfinement, stdin)
	if err != nil {
		return err
	}

	probeCtx, cancel := context.WithTimeout(ctx, BundleHelloTimeout)
	defer cancel()

	var res runner.Result
	var runErr error
	if realExec {
		res, runErr = runner.RunRequestReply(probeCtx, cmd, reqBytes, maxBundleHelloReplyBytes)
	} else {
		res, runErr = run.Run(probeCtx, cmd)
	}
	if runErr != nil {
		stderr := strings.TrimSpace(string(res.Stderr))
		if stderr != "" {
			return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle hello failed for %s: %s", manifest.Bundle, stderr)).WithCause(runErr)
		}
		return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle hello failed for %s: %v", manifest.Bundle, runErr)).WithCause(runErr)
	}

	line := firstNonEmptyLine(res.Stdout)
	if len(line) == 0 {
		return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle hello for %s produced no response", manifest.Bundle))
	}
	var resp bundleHelloResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle hello for %s returned invalid JSON-RPC", manifest.Bundle)).WithCause(err)
	}
	if resp.JSONRPC != "2.0" || resp.ID == nil || *resp.ID != 1 {
		return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle hello for %s returned mismatched JSON-RPC envelope", manifest.Bundle))
	}
	if resp.Error != nil {
		return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle hello for %s returned error (%d): %s", manifest.Bundle, resp.Error.Code, resp.Error.Message))
	}
	if resp.Result == nil || resp.Result.Protocol == nil {
		return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle hello for %s omitted result.protocol", manifest.Bundle))
	}

	spoken := *resp.Result.Protocol
	if spoken < bundleHostProtocolMin || spoken > bundleHostProtocolMax {
		return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle %s speaks incompatible host protocol %d (supported %d..%d)", manifest.Bundle, spoken, bundleHostProtocolMin, bundleHostProtocolMax))
	}
	if manifest.HostProtocol != nil && (spoken < manifest.HostProtocol.Min || spoken > manifest.HostProtocol.Max) {
		return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle %s speaks host protocol %d outside manifest range %d..%d", manifest.Bundle, spoken, manifest.HostProtocol.Min, manifest.HostProtocol.Max))
	}
	if manifest.Provider != nil && spoken != bundleProviderProto {
		return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("provider bundle %s must speak host protocol %d, got %d", manifest.Bundle, bundleProviderProto, spoken))
	}
	if resp.Result.Bundle != expectedManifestDigest {
		return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle %s hello returned manifest digest %q, expected %q", manifest.Bundle, resp.Result.Bundle, expectedManifestDigest))
	}
	if len(resp.Result.ManifestDigest) > 0 {
		trimmedDigest := bytes.TrimSpace(resp.Result.ManifestDigest)
		var md string
		if bytes.Equal(trimmedDigest, []byte("null")) || json.Unmarshal(trimmedDigest, &md) != nil || md == "" {
			return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle %s hello returned empty or null manifest_digest", manifest.Bundle))
		}
		if md != expectedManifestDigest {
			return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle %s hello returned manifest_digest %q, expected %q", manifest.Bundle, md, expectedManifestDigest))
		}
	}
	if manifest.Provider != nil {
		if resp.Result.Provider == nil || resp.Result.Provider.Kind != manifest.Provider.Kind {
			return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle %s hello provider kind does not match manifest %q", manifest.Bundle, manifest.Provider.Kind))
		}
		if len(manifest.Provider.Verbs) > 0 && !slices.Equal(resp.Result.Provider.Verbs, manifest.Provider.Verbs) {
			return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle %s hello provider verbs %v do not match manifest %v", manifest.Bundle, resp.Result.Provider.Verbs, manifest.Provider.Verbs))
		}
	}
	if len(manifest.Provides) > 0 {
		if resp.Result.Capabilities == nil {
			return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle %s hello omitted capabilities required by manifest", manifest.Bundle))
		}
		expectedCaps := make([]string, 0, len(manifest.Provides))
		for _, p := range manifest.Provides {
			expectedCaps = append(expectedCaps, p.Capability)
		}
		sort.Strings(expectedCaps)
		servedCaps := slices.Clone(resp.Result.Capabilities)
		sort.Strings(servedCaps)
		if !slices.Equal(servedCaps, expectedCaps) {
			return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle %s hello capabilities %v do not match manifest %v", manifest.Bundle, servedCaps, expectedCaps))
		}
	} else if len(resp.Result.Capabilities) > 0 {
		return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("bundle %s hello advertised unexpected capabilities %v (manifest provides none)", manifest.Bundle, resp.Result.Capabilities))
	}
	return nil
}

func firstNonEmptyLine(data []byte) []byte {
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			return trimmed
		}
	}
	return nil
}

// BundleGenerationDigest computes the canonical generation digest matching Rust
// daemon/extensions/src/installed.rs::generation:
// RFC 8785 SHA-256 of {"executable":"<execHex>","manifest":"<manifestDigest>"}.
func BundleGenerationDigest(manifestDigest, execSHA256 string) (string, error) {
	if !isValidPrefixedSHA256(manifestDigest) {
		return "", fmt.Errorf("invalid manifest digest %q", manifestDigest)
	}
	exeHex := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(execSHA256), "sha256:"))
	if !isValidSHA256Hex(exeHex) {
		return "", fmt.Errorf("invalid executable sha256 %q", execSHA256)
	}
	payload, err := json.Marshal(map[string]string{
		"manifest":   manifestDigest,
		"executable": exeHex,
	})
	if err != nil {
		return "", err
	}
	digest, err := kernel.DigestOf(payload)
	if err != nil {
		return "", err
	}
	return string(digest), nil
}

// CheckBundleNotQuarantined inspects <bundleRoot>/.quarantine.json (matching Rust
// daemon/extensions/src/quarantine.rs) and fails closed with SW_BUNDLE_QUARANTINED if
// generation is quarantined or if the file/directory is symlinked, non-regular, oversized
// (> MaxStateFileBytes), or malformed. Missing .quarantine.json returns nil.
func CheckBundleNotQuarantined(bundleRoot, generation string) error {
	exeHex := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(generation), "sha256:"))
	if !isValidSHA256Hex(exeHex) {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("invalid generation digest %q for quarantine check", generation))
	}
	wantGen := "sha256:" + exeHex

	rootInfo, err := os.Lstat(bundleRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("stat bundle root %s for quarantine check", bundleRoot)).WithCause(err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("refusing symlink or non-directory bundle root %s", bundleRoot))
	}

	qPath := filepath.Join(bundleRoot, BundleQuarantineFile)
	pre, err := os.Lstat(qPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("stat %s", qPath)).WithCause(err)
	}
	if pre.Mode()&os.ModeSymlink != 0 {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("refusing symlink %s", qPath))
	}
	if !pre.Mode().IsRegular() {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("refusing non-regular %s", qPath))
	}
	if pre.Size() > MaxStateFileBytes {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("%s exceeds %d bytes", qPath, MaxStateFileBytes))
	}

	f, err := openRegularNoFollow(qPath)
	if err != nil {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("open %s", qPath)).WithCause(err)
	}
	defer func() { _ = f.Close() }()

	post, err := f.Stat()
	if err != nil {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("fstat %s", qPath)).WithCause(err)
	}
	if !post.Mode().IsRegular() || !os.SameFile(pre, post) {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("refusing changed or non-regular %s", qPath))
	}
	if post.Size() > MaxStateFileBytes {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("%s exceeds %d bytes", qPath, MaxStateFileBytes))
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxStateFileBytes+1))
	if err != nil {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("read %s", qPath)).WithCause(err)
	}
	if int64(len(data)) > MaxStateFileBytes {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("%s exceeds %d bytes", qPath, MaxStateFileBytes))
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var entries []bundleQuarantineEntry
	if err := dec.Decode(&entries); err != nil {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("malformed %s", qPath)).WithCause(err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("malformed trailing data in %s", qPath))
	}
	if entries == nil {
		return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("malformed %s: expected JSON array", qPath))
	}

	for _, entry := range entries {
		if !isValidPrefixedSHA256(entry.Generation) {
			return clierror.New("SW_BUNDLE_QUARANTINED", fmt.Sprintf("invalid quarantined generation %q in %s", entry.Generation, qPath))
		}
		if entry.Generation == wantGen {
			return clierror.New(
				"SW_BUNDLE_QUARANTINED",
				fmt.Sprintf("bundle generation %s is quarantined (reason=%s, crashes=%d): %s", wantGen, entry.Reason, entry.Crashes, entry.Detail),
			)
		}
	}
	return nil
}

// LockBundleDir acquires an exclusive cross-process advisory flock on <bundleDir>/.lock
// matching daemon/extensions/src/bundle_lock.rs. Refuses symlink bundleDir or lock file.
func LockBundleDir(bundleDir string) (func(), error) {
	if info, err := os.Lstat(bundleDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("refusing symlink or non-directory bundle path %s", bundleDir))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("stat %s", bundleDir)).WithCause(err)
	}
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		return nil, clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("create %s", bundleDir)).WithCause(err)
	}
	lockPath := filepath.Join(bundleDir, BundleLockFile)
	if info, err := os.Lstat(lockPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("refusing symlink lock file %s", lockPath))
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- advisory flock file inside validated bundleDir.
	if err != nil {
		return nil, clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("open %s", lockPath)).WithCause(err)
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("lock %s", lockPath)).WithCause(err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// SnapshotBundleDir records regular-file status and SHA-256 hex digests for every file
// inside staged dir (refusing symlinks, subdirectories, or non-regular entries).
func SnapshotBundleDir(dir string) (map[string]string, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("stat staged bundle directory %s", dir)).WithCause(err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("staged bundle directory %s must not be a symlink", dir))
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("read staged bundle directory %s", dir)).WithCause(err)
	}
	hashes := make(map[string]string, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !isSafeBundleFilename(name) {
			return nil, clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("unsafe entry %q in staged bundle directory %s", name, dir))
		}
		p := filepath.Join(dir, name)
		fi, statErr := os.Lstat(p)
		if statErr != nil {
			return nil, clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("stat staged file %s", p)).WithCause(statErr)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("staged file %s must be a regular non-symlink file", p))
		}
		data, readErr := readRegularNoFollowBounded(p, maxBundleArchiveBytes)
		if readErr != nil {
			return nil, clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("hash staged file %s", p)).WithCause(readErr)
		}
		hashes[name] = sha256BytesHex(data)
	}
	return hashes, nil
}

// VerifyBundleDirSnapshot re-verifies after a candidate hello probe that dir still holds
// the exact regular non-symlink files with unchanged SHA-256 digests.
func VerifyBundleDirSnapshot(dir string, expected map[string]string) error {
	actual, err := SnapshotBundleDir(dir)
	if err != nil {
		return err
	}
	if len(actual) != len(expected) {
		return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("staged bundle %s file set changed during hello probe (before=%d after=%d)", dir, len(expected), len(actual)))
	}
	for name, wantHash := range expected {
		gotHash, ok := actual[name]
		if !ok {
			return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("staged file %s disappeared during hello probe", name))
		}
		if gotHash != wantHash {
			return clierror.New("SW_EXTENSION_HELLO", fmt.Sprintf("staged file %s was modified during hello probe (expected %s, got %s)", name, wantHash, gotHash))
		}
	}
	return nil
}

// upgradeEnabledBundles upgrades ONLY bundles that are already installed/enabled under
// ~/.local/state/somewhere/bundles/<id>/, acquiring the per-bundle exclusive flock,
// checking quarantine, verifying staged digests, running the OS-confined clean-env
// pre-flip hello digest parity gate, and re-verifying staged payload hashes before
// rotating .previous/.current and updating each bundle's schema v1 component receipt.
func (m *Manager) upgradeEnabledBundles(ctx context.Context, releaseDir string, platRelease PlatformRelease, in transactionInput) error {
	if len(platRelease.Bundles) == 0 {
		return nil
	}
	bundleIDs := make([]string, 0, len(platRelease.Bundles))
	for id := range platRelease.Bundles {
		bundleIDs = append(bundleIDs, id)
	}
	sort.Strings(bundleIDs)

	for _, bundleID := range bundleIDs {
		if err := m.upgradeOneEnabledBundle(ctx, releaseDir, bundleID, platRelease.Bundles[bundleID], in); err != nil {
			return err
		}
	}
	return nil
}

type activeInstallRecord struct {
	Executable       string `json:"executable"`
	ExecutableSHA256 string `json:"executable_sha256"`
	Trust            string `json:"trust"`
	Signer           string `json:"signer"`
}

func (m *Manager) readStrictActiveInstall(activeDir, bundleID string) (activeInstallRecord, error) {
	installPath := filepath.Join(activeDir, "install.json")
	rawInstall, err := readBoundedRegularFile(m.HomeDir, installPath, MaxStateFileBytes)
	if err != nil {
		return activeInstallRecord{}, clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("cannot read active install.json for %s", bundleID)).WithCause(err)
	}
	var rec activeInstallRecord
	if err := json.Unmarshal(rawInstall, &rec); err != nil {
		return activeInstallRecord{}, clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("invalid active install.json for %s", bundleID)).WithCause(err)
	}
	if rec.Trust != "trusted" && rec.Trust != "untrusted" {
		return activeInstallRecord{}, clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("active install.json for %s has invalid trust %q", bundleID, rec.Trust))
	}
	if !isSafeBundleFilename(rec.Executable) {
		return activeInstallRecord{}, clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("active install.json for %s has invalid executable %q", bundleID, rec.Executable))
	}
	exeHex := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rec.ExecutableSHA256), "sha256:"))
	if !isValidSHA256Hex(exeHex) {
		return activeInstallRecord{}, clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("active install.json for %s has invalid executable_sha256 %q", bundleID, rec.ExecutableSHA256))
	}
	rec.ExecutableSHA256 = exeHex
	return rec, nil
}

func validateStrictJSONObject(raw []byte) error {
	var obj map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&obj); err != nil {
		return err
	}
	if obj == nil {
		return errors.New("expected a JSON object")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

func (m *Manager) activeBundleIntact(ctx context.Context, bundleID, activeDir string, rec activeInstallRecord) bool {
	if activeDir == "" {
		return false
	}
	manifestBytes, err := readBoundedRegularFile(m.HomeDir, filepath.Join(activeDir, "manifest.json"), maxBundleArchiveBytes)
	if err != nil {
		return false
	}
	manifestDigest, err := kernel.DigestOf(json.RawMessage(manifestBytes))
	if err != nil {
		return false
	}
	schemasBytes, err := readBoundedRegularFile(m.HomeDir, filepath.Join(activeDir, "schemas.json"), maxBundleArchiveBytes)
	if err != nil {
		return false
	}
	if err := validateStrictJSONObject(schemasBytes); err != nil {
		return false
	}
	exePath := filepath.Join(activeDir, rec.Executable)
	info, err := os.Lstat(exePath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return false
	}
	exeBytes, err := readBoundedRegularFile(m.HomeDir, exePath, maxBundleArchiveBytes)
	if err != nil {
		return false
	}
	if sha256BytesHex(exeBytes) != rec.ExecutableSHA256 {
		return false
	}
	genDigest, err := BundleGenerationDigest(string(manifestDigest), rec.ExecutableSHA256)
	if err != nil {
		return false
	}
	genHex := strings.TrimPrefix(genDigest, "sha256:")
	base := filepath.Base(activeDir)
	if base != genHex && base != "sha256-"+genHex {
		return false
	}
	if rec.Signer != "" || rec.Trust == "untrusted" {
		sigPath := filepath.Join(activeDir, "bundle.sig")
		sigInfo, sigErr := os.Lstat(sigPath)
		if sigErr != nil || sigInfo.Mode()&os.ModeSymlink != 0 || !sigInfo.Mode().IsRegular() || sigInfo.Size() == 0 {
			return false
		}
		sigBytes, readErr := readBoundedRegularFile(m.HomeDir, sigPath, maxBundleArchiveBytes)
		if readErr != nil || len(bytes.TrimSpace(sigBytes)) == 0 {
			return false
		}
		signersPath := m.resolveBundleSignersPath()
		if signersPath == "" {
			return false
		}
		if _, statErr := os.Stat(signersPath); statErr != nil {
			return false
		}
		principal, vErr := verifyUpdaterBundleSignature(ctx, runner.ExecRunner{}, bundleID, map[string][]byte{
			"manifest.json": manifestBytes,
			"schemas.json":  schemasBytes,
			"bundle.sig":    sigBytes,
		}, rec.ExecutableSHA256, signersPath)
		if vErr != nil {
			return false
		}
		if rec.Signer != "" && principal != rec.Signer {
			return false
		}
	}
	return true
}

func (m *Manager) resolveBundleSignersPath() string {
	if m.HomeDir != "" {
		return filepath.Join(m.HomeDir, ".config", "somewhere", "bundle-signers")
	}
	return ""
}

func verifyUpdaterBundleSignature(ctx context.Context, run runner.Runner, bundleID string, files map[string][]byte, exeSHA256Hex, signersPath string) (string, error) {
	sigBytes := files["bundle.sig"]
	if len(sigBytes) == 0 {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("bundle %s has an empty bundle.sig", bundleID))
	}
	schemasBytes, ok := files["schemas.json"]
	if !ok {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("bundle %s has bundle.sig but is missing schemas.json", bundleID))
	}
	manifestBytes := files["manifest.json"]
	var manifest struct {
		Bundle  string `json:"bundle"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("bundle %s manifest.json is invalid", bundleID)).WithCause(err)
	}
	manifestDigest, err := kernel.DigestOf(json.RawMessage(manifestBytes))
	if err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("cannot digest manifest.json for %s", bundleID)).WithCause(err)
	}
	schemasDigest, err := kernel.DigestOf(json.RawMessage(schemasBytes))
	if err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("cannot digest schemas.json for %s", bundleID)).WithCause(err)
	}
	rawStmt, err := json.Marshal(map[string]string{
		"bundle":            manifest.Bundle,
		"version":           manifest.Version,
		"platform":          runtime.GOOS + "/" + runtime.GOARCH,
		"manifest":          string(manifestDigest),
		"schemas":           string(schemasDigest),
		"executable_sha256": exeSHA256Hex,
	})
	if err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("cannot encode signature statement for %s", bundleID)).WithCause(err)
	}
	statement, err := kernel.Canonicalize(rawStmt)
	if err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("cannot canonicalize signature statement for %s", bundleID)).WithCause(err)
	}
	if signersPath == "" {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("no bundle-signers path available to verify %s", bundleID))
	}
	if _, err := os.Stat(signersPath); err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("missing bundle-signers file %s to verify %s", signersPath, bundleID)).WithCause(err)
	}
	work, err := os.MkdirTemp("", "sw-bundle-sig-")
	if err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", "cannot create temp dir for bundle signature verification").WithCause(err)
	}
	defer func() { _ = os.RemoveAll(work) }()
	sigPath := filepath.Join(work, "bundle.sig")
	if err := atomicfile.Write(sigPath, sigBytes, 0o600, 0o700); err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", "cannot stage bundle.sig for verification").WithCause(err)
	}
	found, err := run.Run(ctx, runner.Command{
		Name: "ssh-keygen",
		Args: []string{"-Y", "find-principals", "-s", sigPath, "-f", signersPath},
	})
	if err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("no signer in %s holds the key %s was signed with", signersPath, bundleID)).WithCause(err)
	}
	principal := strings.TrimSpace(strings.SplitN(string(found.Stdout), "\n", 2)[0])
	if principal == "" {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("empty signer principal for %s", bundleID))
	}
	res, err := run.Run(ctx, runner.Command{
		Name:  "ssh-keygen",
		Args:  []string{"-Y", "verify", "-f", signersPath, "-I", principal, "-n", "sw-bundle", "-s", sigPath},
		Stdin: bytes.NewReader(statement),
	})
	if err != nil {
		detail := strings.TrimSpace(string(res.Stderr))
		if detail == "" {
			detail = err.Error()
		}
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("bundle %s signature verification failed: %s", bundleID, detail)).WithCause(err)
	}
	return principal, nil
}

func (m *Manager) upgradeOneEnabledBundle(ctx context.Context, releaseDir, bundleID string, entry BundleReleaseEntry, in transactionInput) error {
	if !releaseBundleIDPattern.MatchString(bundleID) {
		return clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("invalid bundle ID %q in release manifest", bundleID))
	}
	bundlesRoot := filepath.Join(m.HomeDir, ".local", "state", "somewhere", "bundles")
	bundleDir := filepath.Join(bundlesRoot, bundleID)

	// Check installation status without creating a directory for disabled bundles.
	_, installed, err := resolveBundleVersionDir(m.HomeDir, bundleDir)
	if err != nil {
		return clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("inspect installed bundle %s", bundleID)).WithCause(err)
	}
	if !installed {
		return nil
	}

	// Acquire the per-bundle exclusive cross-process lock before reading/mutating bundleDir.
	unlock, err := LockBundleDir(bundleDir)
	if err != nil {
		return err
	}
	defer unlock()

	// Re-resolve under lock so we observe the current active generation.
	activeDir, installed, err := resolveBundleVersionDir(m.HomeDir, bundleDir)
	if err != nil {
		return clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("inspect installed bundle %s", bundleID)).WithCause(err)
	}
	if !installed {
		return nil
	}

	// Read existing install.json strictly; never default unreadable/missing metadata to trusted.
	prevInstall, err := m.readStrictActiveInstall(activeDir, bundleID)
	if err != nil {
		return err
	}

	platform := m.platform()
	run := m.Runner
	if run == nil {
		run = runner.ExecRunner{}
	}

	files, exeName, exeSHA256Hex, manifestDigest, err := loadVerifiedStagedBundle(releaseDir, platform, entry)
	if err != nil {
		return err
	}
	genDigest, err := BundleGenerationDigest(manifestDigest, exeSHA256Hex)
	if err != nil {
		return clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("compute generation for %s", bundleID)).WithCause(err)
	}
	genHex := strings.TrimPrefix(genDigest, "sha256:")

	// Refuse quarantined generations before staging or mutating the store.
	if err := CheckBundleNotQuarantined(bundleDir, genDigest); err != nil {
		return err
	}

	// Never record a signer without bundle.sig on disk (daemon/extensions requires bundle.sig
	// whenever install.json has a non-empty signer), and refuse unsigned upgrades for untrusted
	// installations since daemon/extensions/src/installed.rs rejects untrusted generations
	// without a verified signature.
	var signer string
	if _, hasSig := files["bundle.sig"]; hasSig {
		verifiedPrincipal, sigErr := verifyUpdaterBundleSignature(ctx, runner.ExecRunner{}, bundleID, files, exeSHA256Hex, m.resolveBundleSignersPath())
		if sigErr != nil {
			return sigErr
		}
		signer = verifiedPrincipal
	} else if prevInstall.Trust == "untrusted" {
		return clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("untrusted bundle %s requires a verified bundle.sig for upgrade", bundleID))
	}

	installRecord := map[string]any{
		"executable":        exeName,
		"executable_sha256": exeSHA256Hex,
		"trust":             prevInstall.Trust,
	}
	if signer != "" {
		installRecord["signer"] = signer
	}
	installBytes, err := json.MarshalIndent(installRecord, "", "  ")
	if err != nil {
		return clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("encode install.json for %s", bundleID)).WithCause(err)
	}
	files["install.json"] = append(installBytes, '\n')

	tmpDir := filepath.Join(bundleDir, "."+genHex+".tmp")
	_ = os.RemoveAll(tmpDir)
	if err := stageBundleFilesDir(tmpDir, exeName, files); err != nil {
		_ = os.RemoveAll(tmpDir)
		return clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("stage bundle %s", bundleID)).WithCause(err)
	}

	// Snapshot staged payload hashes before invoking the candidate hello probe.
	preHelloHashes, err := SnapshotBundleDir(tmpDir)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return err
	}

	// Pre-flip OS-confined clean-env hello digest parity gate on the staged executable.
	stagedExe := filepath.Join(tmpDir, exeName)
	if err := VerifyBundleHello(ctx, run, stagedExe, files["manifest.json"], manifestDigest); err != nil {
		_ = os.RemoveAll(tmpDir)
		return err
	}

	// Post-hello payload revalidation (mandatory on ALL platforms) before any rotation/flip.
	if err := VerifyBundleDirSnapshot(tmpDir, preHelloHashes); err != nil {
		_ = os.RemoveAll(tmpDir)
		return err
	}

	// Validate component receipt path BEFORE flipping .current.
	if err := validateComponentReceiptPath(m.HomeDir, bundleID); err != nil {
		_ = os.RemoveAll(tmpDir)
		return err
	}

	// Atomically rotate .previous and .current. Only snapshot activeDir into .previous if
	// activeDir is intact so a damaged active generation never clobbers a healthy backup.
	prevDir := filepath.Join(bundleDir, ".previous")
	prevNext := filepath.Join(bundleDir, ".previous.next")
	prevOld := filepath.Join(bundleDir, ".previous.old")
	stagedPrev := false
	if activeDir != "" && filepath.Base(activeDir) != genHex && m.activeBundleIntact(ctx, bundleID, activeDir, prevInstall) {
		_ = os.RemoveAll(prevNext)
		if err := copyBundleDirRegular(activeDir, prevNext, bundleDir); err != nil {
			_ = os.RemoveAll(tmpDir)
			_ = os.RemoveAll(prevNext)
			return clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("snapshot previous generation for %s", bundleID)).WithCause(err)
		}
		stagedPrev = true
	}
	hadPrevOld := false
	if stagedPrev {
		_ = os.RemoveAll(prevOld)
		if _, statErr := os.Lstat(prevDir); statErr == nil {
			if err := os.Rename(prevDir, prevOld); err != nil { //nolint:forbidigo // ok(files): atomic bundle rollback directory rotation
				_ = os.RemoveAll(tmpDir)
				_ = os.RemoveAll(prevNext)
				return clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("rotate previous generation for %s", bundleID)).WithCause(err)
			}
			hadPrevOld = true
		}
		if err := os.Rename(prevNext, prevDir); err != nil { //nolint:forbidigo // ok(files): atomic bundle rollback directory rotation
			if hadPrevOld {
				_ = os.Rename(prevOld, prevDir) //nolint:forbidigo // ok(files): restore previous generation on rotation failure
			}
			_ = os.RemoveAll(tmpDir)
			_ = os.RemoveAll(prevNext)
			return clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("install previous generation for %s", bundleID)).WithCause(err)
		}
	}

	targetDir := filepath.Join(bundleDir, genHex)
	targetOld := filepath.Join(bundleDir, "."+genHex+".old")
	replacedTarget := false
	if _, statErr := os.Lstat(targetDir); statErr == nil {
		_ = os.RemoveAll(targetOld)
		if err := os.Rename(targetDir, targetOld); err != nil { //nolint:forbidigo // ok(files): atomic bundle generation swap
			_ = os.RemoveAll(tmpDir)
			rollbackPreviousDir(prevDir, prevOld, stagedPrev, hadPrevOld)
			return clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("backup existing target generation for %s", bundleID)).WithCause(err)
		}
		replacedTarget = true
	}
	if err := os.Rename(tmpDir, targetDir); err != nil { //nolint:forbidigo // ok(files): atomic bundle generation swap
		if replacedTarget {
			_ = os.Rename(targetOld, targetDir) //nolint:forbidigo // ok(files): restore target generation on swap failure
		}
		_ = os.RemoveAll(tmpDir)
		rollbackPreviousDir(prevDir, prevOld, stagedPrev, hadPrevOld)
		return clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("commit generation for %s", bundleID)).WithCause(err)
	}
	if err := atomicfile.Write(filepath.Join(bundleDir, ".current"), []byte(genHex), 0o600, 0o750); err != nil {
		if replacedTarget {
			_ = os.RemoveAll(targetDir)
			_ = os.Rename(targetOld, targetDir) //nolint:forbidigo // ok(files): restore target generation on pointer write failure
		} else {
			_ = os.RemoveAll(targetDir)
		}
		rollbackPreviousDir(prevDir, prevOld, stagedPrev, hadPrevOld)
		return clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("flip .current for %s", bundleID)).WithCause(err)
	}
	if replacedTarget {
		_ = os.RemoveAll(targetOld)
	}
	if hadPrevOld {
		_ = os.RemoveAll(prevOld)
	}

	// Post-flip receipt write failure is warn-only (matching Phase 1C): never fail an
	// already-activated bundle upgrade or leave callers thinking .current didn't move.
	if err := WriteComponentReceipt(m.HomeDir, ComponentReceipt{
		SchemaVersion: ComponentReceiptSchemaVersion,
		Component:     bundleID,
		Version:       entry.Version,
		Commit:        in.manifest.Commit,
		Channel:       in.manifest.Channel,
		DevOverride:   in.manifest.Channel == ChannelLocal,
		InstalledPath: filepath.Join(targetDir, exeName),
		BinarySHA256:  "sha256:" + exeSHA256Hex,
		InstalledAt:   m.clock().Now().UTC().Format(time.RFC3339),
	}); err != nil {
		log.Printf("warning: failed to write component receipt for activated bundle %s: %v", bundleID, err)
	}
	return nil
}

func rollbackPreviousDir(prevDir, prevOld string, stagedPrev, hadPrevOld bool) {
	if !stagedPrev {
		return
	}
	_ = os.RemoveAll(prevDir)
	if hadPrevOld {
		_ = os.Rename(prevOld, prevDir) //nolint:forbidigo // ok(files): restore previous generation after failed flip
	}
}

func loadVerifiedStagedBundle(releaseDir, platform string, entry BundleReleaseEntry) (files map[string][]byte, exeName, exeSHA256Hex, manifestDigest string, err error) {
	bundleSrcDir := filepath.Join(releaseDir, platform, ReleaseBundlesDir, entry.Bundle)
	files = make(map[string][]byte)
	if info, statErr := os.Lstat(bundleSrcDir); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("staged bundle %s must be a non-symlink directory", bundleSrcDir))
		}
		entries, readErr := os.ReadDir(bundleSrcDir)
		if readErr != nil {
			return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("read staged bundle %s", entry.Bundle)).WithCause(readErr)
		}
		for _, de := range entries {
			if strings.HasPrefix(de.Name(), ".") || de.Name() == "install.json" {
				continue
			}
			if !isSafeBundleFilename(de.Name()) {
				return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("unsafe filename %q in staged bundle %s", de.Name(), entry.Bundle))
			}
			fi, fiErr := os.Lstat(filepath.Join(bundleSrcDir, de.Name()))
			if fiErr != nil {
				return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("stat %s in staged bundle %s", de.Name(), entry.Bundle)).WithCause(fiErr)
			}
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("staged bundle %s entry %q must be a regular non-symlink file", entry.Bundle, de.Name()))
			}
			data, fileErr := readRegularNoFollowBounded(filepath.Join(bundleSrcDir, de.Name()), maxBundleArchiveBytes)
			if fileErr != nil {
				return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("read %s in staged bundle %s", de.Name(), entry.Bundle)).WithCause(fileErr)
			}
			files[de.Name()] = data
		}
	} else if entry.Archive != "" {
		if !isSafeBundleFilename(entry.Archive) {
			return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("unsafe bundle archive name %q", entry.Archive))
		}
		archivePath := filepath.Join(releaseDir, platform, ReleaseBundlesDir, entry.Archive)
		archiveBytes, readErr := readRegularNoFollowBounded(archivePath, maxBundleArchiveBytes)
		if readErr != nil {
			return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("read bundle archive %s", archivePath)).WithCause(readErr)
		}
		if gotArchive := "sha256:" + sha256BytesHex(archiveBytes); gotArchive != entry.ArchiveSHA256 {
			return nil, "", "", "", clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("bundle archive %s digest %s does not match manifest %s", entry.Archive, gotArchive, entry.ArchiveSHA256))
		}
		extracted, exErr := extractBundleTarGz(archiveBytes)
		if exErr != nil {
			return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("extract bundle archive %s", entry.Archive)).WithCause(exErr)
		}
		files = extracted
	} else {
		return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("staged bundle %s is missing from %s", entry.Bundle, bundleSrcDir))
	}

	manifestBytes, ok := files["manifest.json"]
	if !ok {
		return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("staged bundle %s is missing manifest.json", entry.Bundle))
	}
	schemasBytes, ok := files["schemas.json"]
	if !ok {
		return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("staged bundle %s is missing schemas.json", entry.Bundle))
	}
	if err := validateStrictJSONObject(schemasBytes); err != nil {
		return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("staged bundle %s has invalid schemas.json", entry.Bundle)).WithCause(err)
	}
	dig, err := kernel.DigestOf(json.RawMessage(manifestBytes))
	if err != nil {
		return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("cannot digest manifest.json for %s", entry.Bundle)).WithCause(err)
	}
	manifestDigest = string(dig)
	if manifestDigest != entry.Digest {
		return nil, "", "", "", clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("bundle %s manifest digest %s does not match release manifest %s", entry.Bundle, manifestDigest, entry.Digest))
	}

	exeName = entry.ExecutableName
	if exeName == "" {
		return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("bundle %s is missing executable_name", entry.Bundle))
	}
	exeBytes, ok := files[exeName]
	if !ok {
		return nil, "", "", "", clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("staged bundle %s is missing executable %s", entry.Bundle, exeName))
	}
	if entry.Archive == "" && entry.Size > 0 && int64(len(exeBytes)) != entry.Size {
		return nil, "", "", "", clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("bundle %s executable size %d does not match manifest %d", entry.Bundle, len(exeBytes), entry.Size))
	}
	sum := sha256.Sum256(exeBytes)
	exeSHA256Hex = hex.EncodeToString(sum[:])
	if want := "sha256:" + exeSHA256Hex; want != entry.ExecutableSHA256 {
		return nil, "", "", "", clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("bundle %s executable digest %s does not match release manifest %s", entry.Bundle, want, entry.ExecutableSHA256))
	}
	return files, exeName, exeSHA256Hex, manifestDigest, nil
}

func extractBundleTarGz(data []byte) (map[string][]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	files := make(map[string][]byte)
	var total int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return nil, fmt.Errorf("refusing symlink or hardlink entry %q in bundle archive", hdr.Name)
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("refusing non-regular entry %q (type %d) in bundle archive", hdr.Name, hdr.Typeflag)
		}
		if strings.Contains(hdr.Name, "\\") || strings.Contains(hdr.Name, "..") || filepath.IsAbs(hdr.Name) {
			return nil, fmt.Errorf("unsafe archive entry %q", hdr.Name)
		}
		name := filepath.Base(hdr.Name)
		if !isSafeBundleFilename(name) || hdr.Name != name {
			return nil, fmt.Errorf("unsafe archive entry %q", hdr.Name)
		}
		if name == "install.json" {
			continue
		}
		if _, dup := files[name]; dup {
			return nil, fmt.Errorf("duplicate archive entry %q", name)
		}
		if hdr.Size < 0 || total+hdr.Size > maxBundleArchiveBytes {
			return nil, fmt.Errorf("archive exceeds size limit")
		}
		b, err := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
		if err != nil || int64(len(b)) != hdr.Size {
			return nil, fmt.Errorf("invalid archive entry %q", name)
		}
		total += hdr.Size
		files[name] = b
	}
	return files, nil
}

func stageBundleFilesDir(dir, exeName string, files map[string][]byte) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	for name := range files {
		if !isSafeBundleFilename(name) {
			return fmt.Errorf("unsafe bundle filename %q", name)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		dst := filepath.Join(dir, name)
		if err := atomicfile.Write(dst, files[name], 0o600, 0o750); err != nil {
			return err
		}
		mode := os.FileMode(0o444)
		if name == exeName {
			mode = 0o555
		}
		if err := os.Chmod(dst, mode); err != nil {
			return err
		}
	}
	return nil
}

func copyBundleDirRegular(src, dst, rootLimit string) error {
	if err := os.MkdirAll(dst, 0o750); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || !isSafeBundleFilename(name) {
			continue
		}
		srcPath := filepath.Join(src, name)
		info, err := os.Lstat(srcPath)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		data, err := readBoundedRegularFile(rootLimit, srcPath, maxBundleArchiveBytes)
		if err != nil {
			return err
		}
		dstPath := filepath.Join(dst, name)
		if err := atomicfile.Write(dstPath, data, 0o600, 0o750); err != nil {
			return err
		}
		mode := os.FileMode(0o444)
		if info.Mode().Perm()&0o111 != 0 {
			mode = 0o555
		}
		if err := os.Chmod(dstPath, mode); err != nil {
			return err
		}
	}
	return nil
}
