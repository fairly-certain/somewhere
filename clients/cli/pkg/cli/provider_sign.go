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
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// Signed bundles (docs/proposals/forge/core-platform/provider-kinds-k4.md, "Signed bundles"):
// a third party's bundle arrives prebuilt with bundle.sig, an OpenSSH signature in the
// namespace forge-bundle over a statement of its Generation. sign writes it with ssh-keygen
// -Y sign, so a key in an SSH agent works. The trust roots are bundle-signers beside
// forge.yaml, in OpenSSH's allowed_signers format; signer add, list and remove keep it.
// install --untrusted copies a prebuilt bundle only after its signature holds, and records
// the signer. forged checks the signature again at every start.

const (
	bundleSignature = "bundle.sig"
	bundleNamespace = "sw-bundle"
	bundleSigners   = "bundle-signers"
	conformanceFile = "conformance.json"
)

// configDir is the directory forge.yaml is in: the global options' --config, else the
// user's.
func configDir(options *globalOptions) (string, error) {
	if options.configPath != "" {
		return filepath.Dir(options.configPath), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "somewhere"), nil
}

// bundleExecutable is the one executable file in a prebuilt bundle's directory.
func bundleExecutable(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var found []string
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		found = append(found, filepath.Join(dir, entry.Name()))
	}
	if len(found) != 1 {
		return "", clierror.New("SW_BUNDLE_EXECUTABLE", fmt.Sprintf("%s holds %d executable files; a prebuilt bundle holds exactly one beside manifest.json and schemas.json", dir, len(found)))
	}
	return found[0], nil
}

// bundleStatement is the statement a bundle's signature is over, in its RFC 8785 form: its
// ID, version, this host's platform, the digests of its manifest and schemas, and its
// executable's SHA-256. forged rebuilds the same bytes from the installed files.
func bundleStatement(manifestText, schemasText []byte, executableSHA256 string) ([]byte, error) {
	var manifest struct {
		Bundle  string `json:"bundle"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(manifestText, &manifest); err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	manifestDigest, err := kernel.DigestOf(json.RawMessage(manifestText))
	if err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	schemasDigest, err := kernel.DigestOf(json.RawMessage(schemasText))
	if err != nil {
		return nil, fmt.Errorf("schemas.json: %w", err)
	}
	statement, err := json.Marshal(map[string]string{
		"bundle":            manifest.Bundle,
		"version":           manifest.Version,
		"platform":          runtime.GOOS + "/" + runtime.GOARCH,
		"manifest":          string(manifestDigest),
		"schemas":           string(schemasDigest),
		"executable_sha256": executableSHA256,
	})
	if err != nil {
		return nil, err
	}
	return kernel.Canonicalize(statement)
}

// statementOf rebuilds the statement of the prebuilt bundle in dir, and answers it with the
// executable and its SHA-256.
func statementOf(dir string) ([]byte, string, string, error) {
	executable, err := bundleExecutable(dir)
	if err != nil {
		return nil, "", "", err
	}
	sum, err := sha256File(executable)
	if err != nil {
		return nil, "", "", err
	}
	manifestText, err := os.ReadFile(filepath.Join(dir, "manifest.json")) // #nosec G304 -- the bundle being signed or installed.
	if err != nil {
		return nil, "", "", err
	}
	schemasText, err := os.ReadFile(filepath.Join(dir, "schemas.json")) // #nosec G304 -- the bundle being signed or installed.
	if err != nil {
		return nil, "", "", err
	}
	statement, err := bundleStatement(manifestText, schemasText, sum)
	return statement, executable, sum, err
}

// providerSign writes bundle.sig in the prebuilt bundle dir with ssh-keygen -Y sign and the
// key file key, whose private half may be in an SSH agent.
func providerSign(ctx context.Context, out io.Writer, dir, key string) error {
	statement, _, sum, err := statementOf(dir)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "forge-sign-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	file := filepath.Join(work, "statement.json")
	if err := atomicfile.Write(file, statement, 0o600, 0o750); err != nil {
		return err
	}
	var signOut bytes.Buffer
	if _, err := (runner.ExecRunner{}).Run(ctx, runner.Command{
		Name:   "ssh-keygen",
		Args:   []string{"-q", "-Y", "sign", "-f", key, "-n", bundleNamespace, file},
		Stdout: &signOut,
		Stderr: &signOut,
	}); err != nil {
		return clierror.New("SW_BUNDLE_SIGN", fmt.Sprintf("ssh-keygen -Y sign: %v: %s", err, strings.TrimSpace(signOut.String())))
	}
	signature, err := os.ReadFile(file + ".sig") // #nosec G304 -- written by ssh-keygen just now.
	if err != nil {
		return err
	}
	if err := atomicfile.Write(filepath.Join(dir, bundleSignature), signature, 0o600, 0o750); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "Signed %s: executable sha256:%s, %s written.\n", dir, sum, bundleSignature)
	return nil
}

// verifyBundle checks the signature of the prebuilt bundle in dir against the trust roots
// in signers, and answers the principal that signed it.
func verifyBundle(ctx context.Context, dir, signers string, statement []byte) (string, error) {
	signature := filepath.Join(dir, bundleSignature)
	if _, err := os.Stat(signature); err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("%s has no %s: a third party's bundle arrives signed", dir, bundleSignature))
	}
	if _, err := os.Stat(signers); err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("there is no %s; add its publisher with sw provider signer add", signers))
	}
	r := runner.ExecRunner{}
	found, err := r.Run(ctx, runner.Command{
		Name: "ssh-keygen",
		Args: []string{"-Y", "find-principals", "-s", signature, "-f", signers},
	})
	if err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("no signer in %s holds the key %s was signed with", signers, signature))
	}
	principal := strings.TrimSpace(strings.SplitN(string(found.Stdout), "\n", 2)[0])
	var verifyOut bytes.Buffer
	if _, err := r.Run(ctx, runner.Command{
		Name:   "ssh-keygen",
		Args:   []string{"-Y", "verify", "-f", signers, "-I", principal, "-n", bundleNamespace, "-s", signature},
		Stdin:  bytes.NewReader(statement),
		Stdout: &verifyOut,
		Stderr: &verifyOut,
	}); err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("the signature of %s does not hold for its files: %s", dir, strings.TrimSpace(verifyOut.String())))
	}
	return principal, nil
}

type prebuiltBundleSnapshot struct {
	bundleID         string
	executableName   string
	executableSHA256 string
	manifestDigest   string
	genDigest        string
	statement        []byte
	manifestBytes    []byte
	schemasBytes     []byte
	executableBytes  []byte
	signatureBytes   []byte
	conformanceBytes []byte
	conformanceDig   string
}

func readRegularBundleFile(path string) ([]byte, error) {
	info, err := os.Lstat(path) // #nosec G703 -- validated regular file inside the bundle being installed.
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("refusing non-regular or symlink bundle source file %s", path))
	}
	return os.ReadFile(path) // #nosec G304 -- validated regular file inside the bundle being installed.
}

// readPrebuiltBundleSnapshot reads every file of a prebuilt bundle ONCE into memory (rejecting
// symlinks and non-regular files) so signature verification and CAS publication operate on the
// exact same immutable byte snapshot without TOCTOU reopens.
func readPrebuiltBundleSnapshot(dir string) (prebuiltBundleSnapshot, error) {
	executable, err := bundleExecutable(dir)
	if err != nil {
		return prebuiltBundleSnapshot{}, err
	}
	name := filepath.Base(executable)
	if err := validateExecutableName(name); err != nil {
		return prebuiltBundleSnapshot{}, err
	}
	exeBytes, err := readRegularBundleFile(executable)
	if err != nil {
		return prebuiltBundleSnapshot{}, err
	}
	sumArr := sha256.Sum256(exeBytes)
	sum := hex.EncodeToString(sumArr[:])

	manifestBytes, err := readRegularBundleFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return prebuiltBundleSnapshot{}, err
	}
	var manifest struct {
		Bundle string `json:"bundle"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return prebuiltBundleSnapshot{}, err
	}
	if err := validateBundleID(manifest.Bundle); err != nil {
		return prebuiltBundleSnapshot{}, err
	}
	schemasBytes, err := readRegularBundleFile(filepath.Join(dir, "schemas.json"))
	if err != nil {
		return prebuiltBundleSnapshot{}, err
	}
	sigBytes, sigErr := readRegularBundleFile(filepath.Join(dir, bundleSignature))
	if sigErr != nil {
		if errors.Is(sigErr, os.ErrNotExist) {
			return prebuiltBundleSnapshot{}, clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("%s has no %s: a third party's bundle arrives signed", dir, bundleSignature))
		}
		return prebuiltBundleSnapshot{}, sigErr
	}
	statement, err := bundleStatement(manifestBytes, schemasBytes, sum)
	if err != nil {
		return prebuiltBundleSnapshot{}, err
	}
	manifestDigest, err := kernel.DigestOf(json.RawMessage(manifestBytes))
	if err != nil {
		return prebuiltBundleSnapshot{}, err
	}
	genDigest, err := computeBundleGeneration(string(manifestDigest), sum)
	if err != nil {
		return prebuiltBundleSnapshot{}, err
	}
	snap := prebuiltBundleSnapshot{
		bundleID:         manifest.Bundle,
		executableName:   name,
		executableSHA256: sum,
		manifestDigest:   string(manifestDigest),
		genDigest:        genDigest,
		statement:        statement,
		manifestBytes:    manifestBytes,
		schemasBytes:     schemasBytes,
		executableBytes:  exeBytes,
		signatureBytes:   sigBytes,
	}
	confPath := filepath.Join(dir, "sw-conform", "report.json")
	if text, confErr := readRegularBundleFile(confPath); confErr == nil {
		var report struct {
			ExecutableSHA256 string `json:"executable_sha256"`
		}
		if json.Unmarshal(text, &report) == nil && report.ExecutableSHA256 == sum {
			digest := sha256.Sum256(text)
			snap.conformanceBytes = text
			snap.conformanceDig = "sha256:" + hex.EncodeToString(digest[:])
		}
	}
	return snap, nil
}

// verifyBundleBytes checks an in-memory bundle.sig against signers and statement using a private
// temporary signature file so source directories are never re-read during verification.
func verifyBundleBytes(ctx context.Context, label string, sigBytes []byte, signers string, statement []byte) (string, error) {
	if len(sigBytes) == 0 {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("%s has no %s: a third party's bundle arrives signed", label, bundleSignature))
	}
	if _, err := os.Stat(signers); err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("there is no %s; add its publisher with sw provider signer add", signers))
	}
	work, err := os.MkdirTemp("", "sw-verify-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(work) }()
	sigPath := filepath.Join(work, bundleSignature)
	if err := atomicfile.Write(sigPath, sigBytes, 0o600, 0o700); err != nil {
		return "", err
	}
	r := runner.ExecRunner{}
	found, err := r.Run(ctx, runner.Command{
		Name: "ssh-keygen",
		Args: []string{"-Y", "find-principals", "-s", sigPath, "-f", signers},
	})
	if err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("no signer in %s holds the key %s was signed with", signers, label))
	}
	principal := strings.TrimSpace(strings.SplitN(string(found.Stdout), "\n", 2)[0])
	var verifyOut bytes.Buffer
	if _, err := r.Run(ctx, runner.Command{
		Name:   "ssh-keygen",
		Args:   []string{"-Y", "verify", "-f", signers, "-I", principal, "-n", bundleNamespace, "-s", sigPath},
		Stdin:  bytes.NewReader(statement),
		Stdout: &verifyOut,
		Stderr: &verifyOut,
	}); err != nil {
		return "", clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("the signature of %s does not hold for its files: %s", label, strings.TrimSpace(verifyOut.String())))
	}
	return principal, nil
}

// providerInstallUntrusted copies the prebuilt, signed bundle in dir into the canonical bundles
// store with trust untrusted.
func providerInstallUntrusted(ctx context.Context, out io.Writer, options *globalOptions, dir string) error {
	return providerInstallUntrustedWithDaemon(ctx, out, options, daemonPaths{}, dir)
}

func providerInstallUntrustedWithDaemon(ctx context.Context, out io.Writer, options *globalOptions, daemon daemonPaths, dir string) error {
	if _, err := os.Stat(filepath.Join(dir, "Cargo.toml")); err == nil {
		return clierror.New("SW_BUNDLE_PREBUILT", fmt.Sprintf("%s is a package's source; an untrusted bundle is installed prebuilt and signed, never built here", dir))
	}
	snap, err := readPrebuiltBundleSnapshot(dir)
	if err != nil {
		return err
	}
	config, err := configDir(options)
	if err != nil {
		return err
	}
	signer, err := verifyBundleBytes(ctx, dir, snap.signatureBytes, filepath.Join(config, bundleSigners), snap.statement)
	if err != nil {
		return err
	}
	bundlesRoot, err := canonicalBundlesRoot(options, daemon)
	if err != nil {
		return err
	}
	into, err := safeBundleDir(bundlesRoot, snap.bundleID)
	if err != nil {
		return err
	}
	record := map[string]any{
		"executable":        snap.executableName,
		"executable_sha256": snap.executableSHA256,
		"trust":             "untrusted",
		"signer":            signer,
	}
	stagedFiles := map[string]bundleFileSpec{
		"manifest.json":     {data: snap.manifestBytes, mode: 0o444},
		"schemas.json":      {data: snap.schemasBytes, mode: 0o444},
		bundleSignature:     {data: snap.signatureBytes, mode: 0o444},
		snap.executableName: {data: snap.executableBytes, mode: 0o555},
	}
	if snap.conformanceDig != "" {
		record["conformance"] = snap.conformanceDig
		stagedFiles[conformanceFile] = bundleFileSpec{data: snap.conformanceBytes, mode: 0o444}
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
	_, commitErr := commitContentAddressedBundleWithSigners(ctx, filepath.Join(config, bundleSigners), into, snap.bundleID, snap.genDigest, snap.executableName, stagedFiles, true)
	unlockBundle()
	bundlesLockMu.Unlock()
	if commitErr != nil {
		return commitErr
	}
	_, _ = fmt.Fprintf(out, "Installed %s untrusted, signed by %s, into %s. swd runs it in the second tier's box.\n", snap.bundleID, signer, into)
	reportInstalledGeneration(ctx, out, daemon, bundlesRoot, snap.bundleID, snap.genDigest)
	if _, ok := record["conformance"]; !ok {
		_, _ = fmt.Fprintln(out, "No conformance report of this build was found: its class stays evidence-only until a passing report is recorded and a person raises it with module.class.v1.")
	}
	return nil
}

// signerLine is one allowed_signers line limited to the bundle namespace.
func signerLine(principal string, key []byte) (string, error) {
	if principal == "" || strings.ContainsAny(principal, " \t,\"#") {
		return "", clierror.New("SW_BUNDLE_SIGNER", fmt.Sprintf("%q is not a principal: one word without spaces, commas or quotes", principal))
	}
	fields := strings.Fields(strings.TrimSpace(string(key)))
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "ssh-") && !strings.HasPrefix(fields[0], "ecdsa-") && !strings.HasPrefix(fields[0], "sk-") {
		return "", clierror.New("SW_BUNDLE_SIGNER", "the key file is not one OpenSSH public key: <type> <base64> [comment]")
	}
	return fmt.Sprintf("%s namespaces=%q %s %s", principal, bundleNamespace, fields[0], fields[1]), nil
}

// signerPrincipals is the principals an allowed_signers line names.
func signerPrincipals(line string) []string {
	fields := strings.Fields(line)
	if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
		return nil
	}
	return strings.Split(fields[0], ",")
}

func readSigners(path string) ([]string, error) {
	text, err := os.ReadFile(path) // #nosec G304 -- the operator's bundle-signers beside forge.yaml.
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var lines []string
	for line := range strings.SplitSeq(string(text), "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

func writeSigners(path string, lines []string) error {
	text := strings.Join(lines, "\n")
	if text != "" {
		text += "\n"
	}
	return atomicfile.Write(path, []byte(text), 0o600, 0o750)
}

func signerAdd(out io.Writer, options *globalOptions, principal, keyFile string) error {
	key, err := os.ReadFile(keyFile) // #nosec G304 -- the publisher's public key the operator names.
	if err != nil {
		return err
	}
	line, err := signerLine(principal, key)
	if err != nil {
		return err
	}
	config, err := configDir(options)
	if err != nil {
		return err
	}
	path := filepath.Join(config, bundleSigners)
	lines, err := readSigners(path)
	if err != nil {
		return err
	}
	for _, existing := range lines {
		if slices.Contains(signerPrincipals(existing), principal) {
			return clierror.New("SW_BUNDLE_SIGNER", fmt.Sprintf("%s already names %s; remove it first with sw provider signer remove", path, principal))
		}
	}
	if err := os.MkdirAll(config, 0o750); err != nil {
		return err
	}
	if err := writeSigners(path, append(lines, line)); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "%s may sign bundles; a bundle it signs installs with sw provider install --untrusted.\n", principal)
	return nil
}

func signerList(out io.Writer, options *globalOptions) error {
	config, err := configDir(options)
	if err != nil {
		return err
	}
	lines, err := readSigners(filepath.Join(config, bundleSigners))
	if err != nil {
		return err
	}
	if len(lines) == 0 {
		_, _ = fmt.Fprintln(out, "No bundle signer is trusted.")
		return nil
	}
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 3 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		_, _ = fmt.Fprintf(out, "%s\t%s\n", fields[0], fields[len(fields)-2])
	}
	return nil
}

func signerRemove(out io.Writer, options *globalOptions, principal string) error {
	config, err := configDir(options)
	if err != nil {
		return err
	}
	path := filepath.Join(config, bundleSigners)
	lines, err := readSigners(path)
	if err != nil {
		return err
	}
	kept := slices.DeleteFunc(slices.Clone(lines), func(line string) bool {
		return slices.Contains(signerPrincipals(line), principal)
	})
	if len(kept) == len(lines) {
		return clierror.New("SW_BUNDLE_SIGNER", fmt.Sprintf("%s names no signer %s", path, principal))
	}
	if err := writeSigners(path, kept); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "%s signs no bundle now; a bundle it signed stops at its next start with SW_EXTENSION_SIGNATURE.\n", principal)
	return nil
}

// newProviderSignerCommand is forge provider signer: add, list and remove.
func newProviderSignerCommand(options *globalOptions) *cobra.Command {
	command := &cobra.Command{
		Use:   "signer",
		Short: "Keep the publishers whose signed bundles install untrusted: bundle-signers beside ~/.config/somewhere/config.toml",
		Args:  cobra.NoArgs,
	}
	add := &cobra.Command{
		Use:   "add <principal> <public key file>",
		Short: "Trust a publisher's OpenSSH public key to sign bundles, in the sw-bundle namespace only",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return signerAdd(cmd.OutOrStdout(), options, args[0], args[1])
		},
	}
	list := &cobra.Command{
		Use:   "list",
		Short: "List the publishers that may sign bundles",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return signerList(cmd.OutOrStdout(), options)
		},
	}
	remove := &cobra.Command{
		Use:   "remove <principal>",
		Short: "Stop trusting a publisher; each bundle it signed is refused at its next start",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return signerRemove(cmd.OutOrStdout(), options, args[0])
		},
	}
	command.AddCommand(add, list, remove)
	return command
}

// newProviderSignCommand is forge provider sign.
func newProviderSignCommand() *cobra.Command {
	var key string
	command := &cobra.Command{
		Use:   "sign <directory>",
		Short: "Sign a prebuilt bundle with an OpenSSH key: bundle.sig over a statement of its Generation",
		Args:  cobra.ExactArgs(1),
		Long:  "Signs the prebuilt bundle in the directory, its manifest.json, schemas.json and one executable, with\nssh-keygen -Y sign in the sw-bundle namespace. The key's private half may be in an SSH agent.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return providerSign(cmd.Context(), cmd.OutOrStdout(), args[0], key)
		},
	}
	command.Flags().StringVar(&key, "key", "", "The OpenSSH key file to sign with")
	_ = command.MarkFlagRequired("key")
	return command
}
