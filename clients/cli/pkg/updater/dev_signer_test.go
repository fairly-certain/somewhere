package updater

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"golang.org/x/crypto/ssh"
)

type devSignedFixtureRunner struct{}

func (devSignedFixtureRunner) Run(_ context.Context, cmd runner.Command) (runner.Result, error) {
	joined := strings.Join(cmd.Args, " ")
	if strings.Contains(joined, "--check-store") {
		return runner.Result{}, nil
	}
	if strings.Contains(joined, "--version") {
		return runner.Result{Stdout: []byte(`{"product":"somewhere","command":"swd","version":"dev-20261227T120000Z-abc1234","commit":"abc1234"}`)}, nil
	}
	return runner.Result{}, nil
}

func (devSignedFixtureRunner) Replace(runner.Command) error { return nil }

func newTestDevSigner(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer, ssh.FingerprintSHA256(signer.PublicKey())
}

func makeLocalSignedManifest(t *testing.T, channel, ver, commit string, dirty bool) (ReleaseManifest, []byte, string) {
	t.Helper()
	binDigest := strings.Repeat("a", 64)
	m := ReleaseManifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       ver,
		Channel:       channel,
		Commit:        commit,
		Dirty:         dirty,
		BuildDate:     "2026-12-27T12:00:00Z",
		Protocols:     DefaultProtocols(),
		Platforms: map[string]PlatformRelease{
			"darwin-arm64": {
				Components: map[string]ComponentRelease{
					"somewhere": {
						Archive:       "somewhere_darwin_arm64.tar.gz",
						ArchiveSHA256: strings.Repeat("b", 64),
						Binary:        "somewhere",
						BinarySHA256:  binDigest,
						Size:          42,
					},
				},
			},
		},
	}
	if channel == ChannelLocal {
		c := m.Platforms["darwin-arm64"].Components["somewhere"]
		c.Archive = ""
		c.ArchiveSHA256 = ""
		m.Platforms["darwin-arm64"].Components["somewhere"] = c
	}
	canonical, err := EncodeReleaseManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	_, digest, _, err := CanonicalizeManifest(canonical)
	if err != nil {
		t.Fatal(err)
	}
	return m, canonical, digest
}

func assertErrorCode(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s, got nil", wantCode)
	}
	var coded *clierror.Error
	if errors.As(err, &coded) && coded.Code == wantCode {
		return
	}
	if strings.Contains(err.Error(), wantCode) {
		return
	}
	t.Fatalf("expected error code %s, got %v", wantCode, err)
}

func TestVerifySignedManifestDevSignerPolicies(t *testing.T) {
	t.Parallel()
	signer, fp := newTestDevSigner(t)
	_, otherFP := newTestDevSigner(t)
	_, localCanonical, _ := makeLocalSignedManifest(t, ChannelLocal, "dev-20261227T120000Z-abc1234", "abc1234", true)
	devSig, err := SignSSHSig(signer, localCanonical, DevReleaseNamespace)
	if err != nil {
		t.Fatal(err)
	}
	releaseSigWithDevKey, err := SignSSHSig(signer, localCanonical, ReleaseNamespace)
	if err != nil {
		t.Fatal(err)
	}
	emptyRoots := &TrustRootsConfig{
		SchemaVersion:       1,
		Namespace:           ReleaseNamespace,
		SupportedAlgorithms: []string{"ssh-ed25519"},
	}

	t.Run("rejects empty AllowDevSigners", func(t *testing.T) {
		t.Parallel()
		_, err := VerifySignedManifest(localCanonical, devSig, VerifyManifestOptions{
			TrustRoots: emptyRoots,
		})
		assertErrorCode(t, err, "SW_UPDATE_DEV_SIGNER_NOT_ALLOWED")
	})

	t.Run("rejects unknown dev signer fingerprint", func(t *testing.T) {
		t.Parallel()
		_, err := VerifySignedManifest(localCanonical, devSig, VerifyManifestOptions{
			TrustRoots:      emptyRoots,
			AllowDevSigners: []string{otherFP},
		})
		assertErrorCode(t, err, "SW_UPDATE_SIGNER_UNKNOWN")
	})

	t.Run("rejects malformed AllowDevSigners entry", func(t *testing.T) {
		t.Parallel()
		_, err := VerifySignedManifest(localCanonical, devSig, VerifyManifestOptions{
			TrustRoots:      emptyRoots,
			AllowDevSigners: []string{"SHA256:not-a-valid-fingerprint"},
		})
		assertErrorCode(t, err, "SW_UPDATE_TRUST_ROOTS_INVALID")
	})

	for _, tc := range []struct {
		channel string
		version string
	}{
		{ChannelStable, "v1.2.3"},
		{ChannelBeta, "v1.2.3-beta.1"},
		{ChannelCanary, "v1.2.3-canary.1.abc1234"},
	} {
		t.Run("rejects dev signature claiming "+tc.channel, func(t *testing.T) {
			t.Parallel()
			_, canonical, _ := makeLocalSignedManifest(t, tc.channel, tc.version, "abc1234", false)
			sig, signErr := SignSSHSig(signer, canonical, DevReleaseNamespace)
			if signErr != nil {
				t.Fatal(signErr)
			}
			_, err := VerifySignedManifest(canonical, sig, VerifyManifestOptions{
				TrustRoots:      emptyRoots,
				AllowDevSigners: []string{fp},
			})
			assertErrorCode(t, err, "SW_UPDATE_DEV_SIGNER_CHANNEL_INVALID")
		})
	}

	t.Run("dev signer CANNOT verify sw-release signature even when allowlisted", func(t *testing.T) {
		t.Parallel()
		_, err := VerifySignedManifest(localCanonical, releaseSigWithDevKey, VerifyManifestOptions{
			TrustRoots:      emptyRoots,
			AllowDevSigners: []string{fp},
		})
		assertErrorCode(t, err, "SW_UPDATE_TRUST_ROOTS_UNCONFIGURED")

		// Even with an unrelated official trust root configured, it fails with SW_UPDATE_SIGNER_UNKNOWN.
		otherOfficial := newTestSigner(t, "official@somewhere.test")
		_, err = VerifySignedManifest(localCanonical, releaseSigWithDevKey, VerifyManifestOptions{
			TrustRoots: &TrustRootsConfig{
				SchemaVersion:       1,
				Namespace:           ReleaseNamespace,
				SupportedAlgorithms: []string{"ssh-ed25519"},
				Signers: []TrustRootSigner{{
					KeyID:         "official-1",
					Principal:     "official@somewhere.test",
					Algorithm:     "ssh-ed25519",
					Status:        "active",
					ValidFrom:     "2020-01-01T00:00:00Z",
					ValidUntil:    "2030-01-01T00:00:00Z",
					AllowedSigner: otherOfficial.allowedSigner,
				}},
			},
			AllowDevSigners: []string{fp},
		})
		assertErrorCode(t, err, "SW_UPDATE_SIGNER_UNKNOWN")
	})

	t.Run("rejects unknown namespace", func(t *testing.T) {
		t.Parallel()
		badSig, signErr := SignSSHSig(signer, localCanonical, "sw-other-namespace")
		if signErr != nil {
			t.Fatal(signErr)
		}
		_, err := VerifySignedManifest(localCanonical, badSig, VerifyManifestOptions{
			TrustRoots:      emptyRoots,
			AllowDevSigners: []string{fp},
		})
		assertErrorCode(t, err, "SW_UPDATE_SIGNATURE_NAMESPACE")
	})

	t.Run("accepts allowlisted dev signer on local channel", func(t *testing.T) {
		t.Parallel()
		verified, err := VerifySignedManifest(localCanonical, devSig, VerifyManifestOptions{
			TrustRoots:      emptyRoots,
			AllowDevSigners: []string{otherFP, fp},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !verified.DevSigned {
			t.Fatal("expected DevSigned=true")
		}
		if verified.SignerPrincipal != "dev:"+fp {
			t.Fatalf("SignerPrincipal = %q, want %q", verified.SignerPrincipal, "dev:"+fp)
		}
	})
}

func TestSignSSHSigRoundTripsWithOpenSSH(t *testing.T) {
	t.Parallel()
	signer, _ := newTestDevSigner(t)
	msg := []byte(`{"hello":"world"}`)
	sigPEM, err := SignSSHSig(signer, msg, DevReleaseNamespace)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSSHSig(sigPEM, DevReleaseNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.Verify(msg, signer.PublicKey()); err != nil {
		t.Fatalf("ParseSSHSig.Verify failed: %v", err)
	}
	if _, err := ParseSSHSig(sigPEM, ReleaseNamespace); err == nil {
		t.Fatal("expected namespace mismatch error")
	}

	sshKeygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	allowed := filepath.Join(dir, "allowed_signers")
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if err := os.WriteFile(allowed, []byte("dev@local namespaces=\""+DevReleaseNamespace+"\" "+pubLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sigPath := filepath.Join(dir, "msg.sig")
	if err := os.WriteFile(sigPath, sigPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sshKeygen, "-Y", "verify", "-f", allowed, "-I", "dev@local", "-n", DevReleaseNamespace, "-s", sigPath)
	cmd.Stdin = strings.NewReader(string(msg))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y verify failed: %v\n%s", err, string(out))
	}
}

func TestLoadOrCreateDevSigningKeyAndSymlinkRefusal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "keys", "dev-signing-key")
	signer1, fp1, err := LoadOrCreateDevSigningKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDevSignerFingerprint(fp1); err != nil {
		t.Fatalf("generated fingerprint invalid: %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode = %o, want 0600", info.Mode().Perm())
	}
	pubInfo, err := os.Stat(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if pubInfo.Mode().Perm() != 0o644 {
		t.Fatalf("public key mode = %o, want 0644", pubInfo.Mode().Perm())
	}
	parentInfo, err := os.Stat(filepath.Dir(keyPath))
	if err != nil {
		t.Fatal(err)
	}
	if parentInfo.Mode().Perm() != 0o700 {
		t.Fatalf("parent dir mode = %o, want 0700", parentInfo.Mode().Perm())
	}

	signer2, fp2, err := LoadOrCreateDevSigningKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if fp1 != fp2 || string(signer1.PublicKey().Marshal()) != string(signer2.PublicKey().Marshal()) {
		t.Fatalf("reloaded key mismatch: %s vs %s", fp1, fp2)
	}

	// Symlinked key file must be refused.
	symKey := filepath.Join(dir, "sym-key")
	if err := os.Symlink(keyPath, symKey); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateDevSigningKey(symKey); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_DEV_KEY_INVALID") {
		t.Fatalf("expected symlink key refusal, got %v", err)
	}

	// Symlinked parent directory must be refused.
	symDir := filepath.Join(dir, "sym-dir")
	if err := os.Symlink(filepath.Dir(keyPath), symDir); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateDevSigningKey(filepath.Join(symDir, "dev-signing-key")); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_DEV_KEY_INVALID") {
		t.Fatalf("expected symlink parent refusal, got %v", err)
	}
}

func TestLoadOrCreateDevSigningKeyRejectsBadPermsAndKeyType(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	keyPath := filepath.Join(keyDir, "dev-signing-key")
	_, fp, err := LoadOrCreateDevSigningKey(keyPath)
	if err != nil {
		t.Fatalf("initial key creation failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(keyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadOrCreateDevSigningKey(keyPath); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_DEV_KEY_INVALID") || !strings.Contains(err.Error(), "0644") {
			t.Fatalf("expected 0644 key rejection, got %v", err)
		}
		if err := os.Chmod(keyPath, 0o600); err != nil {
			t.Fatal(err)
		}

		if err := os.Chmod(keyDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadOrCreateDevSigningKey(keyPath); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_DEV_KEY_INVALID") || !strings.Contains(err.Error(), "0755") {
			t.Fatalf("expected 0755 parent dir rejection, got %v", err)
		}
		if err := os.Chmod(keyDir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Valid 0600 Ed25519 key in 0700 dir must load cleanly.
	if _, gotFP, err := LoadOrCreateDevSigningKey(keyPath); err != nil || gotFP != fp {
		t.Fatalf("expected valid Ed25519 key to load, fp=%q err=%v", gotFP, err)
	}

	// Non-Ed25519 (ECDSA) existing key must be rejected fail-closed.
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaBlock, err := ssh.MarshalPrivateKey(ecdsaKey, "not-ed25519")
	if err != nil {
		t.Fatal(err)
	}
	ecdsaDir := filepath.Join(dir, "ecdsa-keys")
	if err := os.MkdirAll(ecdsaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ecdsaPath := filepath.Join(ecdsaDir, "dev-signing-key")
	if err := os.WriteFile(ecdsaPath, pem.EncodeToMemory(ecdsaBlock), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateDevSigningKey(ecdsaPath); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_DEV_KEY_INVALID") || !strings.Contains(err.Error(), "Ed25519") {
		t.Fatalf("expected ECDSA key rejection, got %v", err)
	}
}

func TestStagedDevSignedReleasePreservesAllowDevSignersAndReturnChannel(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	stageDir := t.TempDir()
	platDir := filepath.Join(stageDir, "darwin-arm64")
	if err := os.MkdirAll(platDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(platDir, "somewhere"), []byte("#!/bin/sh\necho somewhere\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest, digest, err := WriteReleaseManifest(WriteManifestOptions{
		Dir:       stageDir,
		Layout:    "dist",
		Version:   "dev-20261227T120000Z-abc1234",
		Channel:   ChannelLocal,
		Commit:    "abc1234",
		Dirty:     true,
		BuildDate: "2026-12-27T12:00:00Z",
		Out:       filepath.Join(stageDir, ManifestFilename),
	})
	if err != nil {
		t.Fatal(err)
	}
	manifestRaw, err := os.ReadFile(filepath.Join(stageDir, ManifestFilename))
	if err != nil {
		t.Fatal(err)
	}
	signer, fp := newTestDevSigner(t)
	sigPEM, err := SignSSHSig(signer, manifestRaw, DevReleaseNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, ManifestSignatureFilename), sigPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	makeMgr := func(allow []string) *Manager {
		mgr := fixtureManager(home, "v1.0.0")
		mgr.HostOS = "darwin"
		mgr.HostArch = "arm64"
		mgr.AllowDevSigners = allow
		mgr.Runner = devSignedFixtureRunner{}
		mgr.Clock = realClock{}
		return mgr
	}

	stageMgr := makeMgr([]string{fp})
	staged, err := stageMgr.InstallLocalWithOptions(context.Background(), stageDir, InstallOptions{
		ExpectManifestDigest: digest,
		ReturnChannel:        ChannelBeta,
		StageOnly:            true,
	})
	if err != nil || !staged.Staged {
		t.Fatalf("stage-only dev release failed: %+v err=%v", staged, err)
	}

	// Empty AllowDevSigners must still fail closed on staged activation.
	noAllowMgr := makeMgr(nil)
	_, err = noAllowMgr.InstallStaged(context.Background(), InstallOptions{
		Staged:               staged.ReleaseDir,
		ExpectManifestDigest: digest,
	})
	assertErrorCode(t, err, "SW_UPDATE_DEV_SIGNER_NOT_ALLOWED")

	// Per-call AllowDevSigners succeeds even when Manager.AllowDevSigners is empty,
	// and prefers the digest-matched return_channel recorded in staged.json even when
	// the caller passes a different configured channel (e.g. config changed beta -> stable).
	res, err := noAllowMgr.InstallStaged(context.Background(), InstallOptions{
		Staged:               staged.ReleaseDir,
		ExpectManifestDigest: digest,
		AllowDevSigners:      []string{fp},
		ReturnChannel:        ChannelStable,
	})
	if err != nil {
		t.Fatalf("staged dev activation failed: %v", err)
	}
	if res.Version != manifest.Version || res.ManifestDigest != digest || res.SignerPrincipal != "dev:"+fp {
		t.Fatalf("unexpected staged activation result: %+v", res)
	}
	lease, ok, err := ReadDevOverride(home)
	if err != nil || !ok || !lease.Active || lease.ReturnChannel != ChannelBeta {
		t.Fatalf("expected dev-override.json with return_channel=beta, got lease=%+v ok=%v err=%v", lease, ok, err)
	}
}

func TestInstallSignedLocalSizeMismatchFailsClosed(t *testing.T) {
	t.Parallel()
	signer, fp := newTestDevSigner(t)
	for _, tc := range []struct {
		name     string
		size     int64
		wantCode string
	}{
		{"size too small", 3, "SW_UPDATE_CHECKSUM_MISMATCH"},
		{"size too large", 99999, "SW_UPDATE_CHECKSUM_MISMATCH"},
		{"zero size", 0, "SW_UPDATE_MANIFEST_INVALID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			stageDir := t.TempDir()
			platDir := filepath.Join(stageDir, "darwin-arm64")
			if err := os.MkdirAll(platDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(platDir, "somewhere"), []byte("#!/bin/sh\necho somewhere\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			mgr := fixtureManager(home, "v1.0.0")
			mgr.HostOS = "darwin"
			mgr.HostArch = "arm64"
			mgr.AllowDevSigners = []string{fp}
			mgr.Runner = devSignedFixtureRunner{}
			mgr.Clock = realClock{}

			m, _, _ := makeLocalSignedManifest(t, ChannelLocal, "dev-20261227T120000Z-abc1234", "abc1234", true)
			c := m.Platforms["darwin-arm64"].Components["somewhere"]
			c.Size = tc.size
			m.Platforms["darwin-arm64"].Components["somewhere"] = c
			canonical, err := EncodeReleaseManifest(m)
			if err != nil {
				t.Fatal(err)
			}
			sigPEM, err := SignSSHSig(signer, canonical, DevReleaseNamespace)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stageDir, ManifestFilename), canonical, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stageDir, ManifestSignatureFilename), sigPEM, 0o644); err != nil {
				t.Fatal(err)
			}
			_, err = mgr.InstallLocalWithOptions(context.Background(), stageDir, InstallOptions{ApplyDaemon: true})
			assertErrorCode(t, err, tc.wantCode)
			if _, statErr := os.Lstat(currentLink(mgr.installRoot())); !os.IsNotExist(statErr) {
				t.Fatalf("current link must not exist after %s, err=%v", tc.name, statErr)
			}
		})
	}
}

func TestInstallSignedLocalFullTransactionAndFailClosed(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	stageDir := t.TempDir()
	platDir := filepath.Join(stageDir, "darwin-arm64")
	if err := os.MkdirAll(platDir, 0o755); err != nil {
		t.Fatal(err)
	}
	somewhereBin := []byte("#!/bin/sh\necho somewhere\n")
	swdBin := []byte("#!/bin/sh\necho swd\n")
	if err := os.WriteFile(filepath.Join(platDir, "somewhere"), somewhereBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(platDir, "swd"), swdBin, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest, digest, err := WriteReleaseManifest(WriteManifestOptions{
		Dir:       stageDir,
		Layout:    "dist",
		Version:   "dev-20261227T120000Z-abc1234",
		Channel:   ChannelLocal,
		Commit:    "abc1234",
		Dirty:     true,
		BuildDate: "2026-12-27T12:00:00Z",
		Out:       filepath.Join(stageDir, ManifestFilename),
	})
	if err != nil {
		t.Fatal(err)
	}
	manifestRaw, err := os.ReadFile(filepath.Join(stageDir, ManifestFilename))
	if err != nil {
		t.Fatal(err)
	}
	signer, fp := newTestDevSigner(t)
	sigPEM, err := SignSSHSig(signer, manifestRaw, DevReleaseNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, ManifestSignatureFilename), sigPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	makeMgr := func(allow []string) (*Manager, *[]string) {
		var restarted []string
		mgr := fixtureManager(home, "v1.0.0")
		mgr.HostOS = "darwin"
		mgr.HostArch = "arm64"
		mgr.AllowDevSigners = allow
		mgr.Now = func() time.Time { return time.Date(2026, 12, 27, 12, 5, 0, 0, time.UTC) }
		mgr.Runner = devSignedFixtureRunner{}
		mgr.Clock = realClock{}
		mgr.HealthGateTimeout = 2 * time.Second
		mgr.GiveWayWait = 2 * time.Second
		mgr.HealthGatePoll = 10 * time.Millisecond
		daemonSwitched := false
		mgr.ProbeDaemon = func(context.Context, string) (*DaemonRunning, error) {
			if !daemonSwitched {
				return &DaemonRunning{Daemon: "d1", Epoch: 1, Serving: 1, Build: "swd v1.0.0 0000000"}, nil
			}
			return &DaemonRunning{Daemon: "d1", Epoch: 2, Serving: 2, Build: "swd dev-20261227T120000Z-abc1234 abc1234"}, nil
		}
		mgr.GiveWayDaemon = func(context.Context, string, string) error {
			daemonSwitched = true
			return nil
		}
		mgr.StopDaemon = func(context.Context) error {
			daemonSwitched = true
			return nil
		}
		mgr.RestartSiblings = func(context.Context) ([]SiblingRestartResult, error) {
			restarted = append(restarted, "dev.fairlycertain.somewhere.sw-artifact-cache")
			return []SiblingRestartResult{{Unit: "dev.fairlycertain.somewhere.sw-artifact-cache", Action: "restarted"}}, nil
		}
		return mgr, &restarted
	}

	// Missing signature alongside manifest fails closed.
	noSigDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(noSigDir, ManifestFilename), manifestRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	mgrNoSig, _ := makeMgr([]string{fp})
	_, err = mgrNoSig.InstallLocalWithOptions(context.Background(), noSigDir, InstallOptions{ReturnChannel: ChannelBeta})
	assertErrorCode(t, err, "SW_UPDATE_SIGNATURE_MISSING")

	// Unsigned dir with --expect-manifest-digest fails closed.
	unsignedDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(unsignedDir, "darwin-arm64"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unsignedDir, "darwin-arm64", "somewhere"), somewhereBin, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = mgrNoSig.InstallLocalWithOptions(context.Background(), unsignedDir, InstallOptions{ExpectManifestDigest: digest})
	assertErrorCode(t, err, "SW_UPDATE_MANIFEST_MISSING")

	// Mismatched --expect-manifest-digest fails closed before flipping current.
	mgrMismatch, _ := makeMgr([]string{fp})
	_, err = mgrMismatch.InstallLocalWithOptions(context.Background(), stageDir, InstallOptions{
		ExpectManifestDigest: "sha256:" + strings.Repeat("0", 64),
		ReturnChannel:        ChannelBeta,
		ApplyDaemon:          true,
	})
	assertErrorCode(t, err, "SW_UPDATE_DIGEST_MISMATCH")
	if _, statErr := os.Lstat(currentLink(mgrMismatch.installRoot())); !os.IsNotExist(statErr) {
		t.Fatalf("current link must not exist after digest mismatch, err=%v", statErr)
	}

	// Tampered manifest fails closed before flipping current.
	tamperedDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tamperedDir, "darwin-arm64"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tamperedDir, "darwin-arm64", "somewhere"), somewhereBin, 0o755); err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(manifestRaw), "abc1234", "deadbee", 1)
	if err := os.WriteFile(filepath.Join(tamperedDir, ManifestFilename), []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tamperedDir, ManifestSignatureFilename), sigPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = mgrMismatch.InstallLocalWithOptions(context.Background(), tamperedDir, InstallOptions{ApplyDaemon: true})
	assertErrorCode(t, err, "SW_UPDATE_SIGNATURE_INVALID")
	if _, statErr := os.Lstat(currentLink(mgrMismatch.installRoot())); !os.IsNotExist(statErr) {
		t.Fatalf("current link must not exist after tampered manifest, err=%v", statErr)
	}

	// Happy path: allowlisted dev signer activates through full transaction!
	mgr, restarted := makeMgr([]string{fp})
	res, err := mgr.InstallLocalWithOptions(context.Background(), stageDir, InstallOptions{
		ExpectManifestDigest: digest,
		ReturnChannel:        ChannelBeta,
		ApplyDaemon:          true,
	})
	if err != nil {
		t.Fatalf("expected signed local install to succeed, got %v", err)
	}
	if res.Version != manifest.Version || res.ManifestDigest != digest || res.SignerPrincipal != "dev:"+fp {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(*restarted) != 1 || (*restarted)[0] != "dev.fairlycertain.somewhere.sw-artifact-cache" {
		t.Fatalf("expected sw-artifact-cache sibling restart, got %+v", *restarted)
	}
	lease, ok, err := ReadDevOverride(home)
	if err != nil || !ok || !lease.Active || !lease.Dirty || lease.ReturnChannel != ChannelBeta || lease.ManifestDigest != digest {
		t.Fatalf("unexpected dev-override.json: lease=%+v ok=%v err=%v", lease, ok, err)
	}
	rawRec, err := os.ReadFile(filepath.Join(ComponentReceiptsDir(home), "somewhere.json"))
	if err != nil {
		t.Fatalf("missing somewhere receipt: %v", err)
	}
	var rec ComponentReceipt
	if err := json.Unmarshal(rawRec, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.SchemaVersion != 1 || !rec.DevOverride || rec.Channel != ChannelLocal {
		t.Fatalf("unexpected somewhere receipt: %+v", rec)
	}
	rawSwdRec, err := os.ReadFile(filepath.Join(ComponentReceiptsDir(home), "swd.json"))
	if err != nil {
		t.Fatalf("missing swd receipt: %v", err)
	}
	var swdRec ComponentReceipt
	if err := json.Unmarshal(rawSwdRec, &swdRec); err != nil {
		t.Fatal(err)
	}
	if swdRec.SchemaVersion != 1 || !swdRec.DevOverride || swdRec.Channel != ChannelLocal {
		t.Fatalf("unexpected swd receipt: %+v", swdRec)
	}
}
