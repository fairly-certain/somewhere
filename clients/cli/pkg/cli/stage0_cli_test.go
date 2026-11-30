package cli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
)

type optionCapturingUpdater struct {
	fakeUpdater
	lastOpts updater.InstallOptions
}

func (u *optionCapturingUpdater) InstallWithOptions(_ context.Context, opts updater.InstallOptions) (updater.Result, error) {
	u.lastOpts = opts
	ver := opts.Version
	if ver == "" {
		ver = "dev-20261125T210000Z-8d1ce54"
	}
	return updater.Result{Version: ver, ActivePath: "/tmp/forge"}, nil
}

func TestUpdatePassesApplyDaemonAndSignersFlags(t *testing.T) {
	t.Parallel()
	service := &optionCapturingUpdater{}
	var stdout bytes.Buffer
	command := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, Updater: service})
	command.SetArgs([]string{"update", "--from", "dist", "--apply-daemon", "--signers", "/tmp/release-signers"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if service.lastOpts.From != "dist" || !service.lastOpts.ApplyDaemon || service.lastOpts.SignersPath != "/tmp/release-signers" {
		t.Fatalf("unexpected captured options: %+v", service.lastOpts)
	}
}

func TestInternalWriteAndVerifyReleaseManifest(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	distDir := filepath.Join(dir, "dist")
	for _, plat := range []string{"linux-amd64", "darwin-arm64"} {
		for _, spec := range updater.HostComponents(plat) {
			p := filepath.Join(distDir, plat, spec.Name)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("bin-"+plat+"-"+spec.Name), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	manifestPath := filepath.Join(dir, "release-manifest.json")
	stdout, _, err := execute(t,
		"internal", "write-release-manifest",
		"--dir", distDir,
		"--layout", "dist",
		"--version", "dev-20261125T210000Z-8d1ce54",
		"--channel", "local",
		"--commit", "8d1ce5452",
		"--build-date", "2026-11-25T21:00:00Z",
		"--out", manifestPath,
	)
	if err != nil {
		t.Fatalf("write-release-manifest: %v", err)
	}
	digest := strings.TrimSpace(stdout)
	if !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("unexpected digest output %q", stdout)
	}

	keyPath := filepath.Join(dir, "release_key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ci", "-f", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen keygen: %v\n%s", err, out)
	}
	if out, err := exec.Command("ssh-keygen", "-q", "-Y", "sign", "-f", keyPath, "-n", updater.ReleaseNamespace, manifestPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen sign: %v\n%s", err, out)
	}
	pubRaw, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	signersPath := filepath.Join(dir, "release-signers")
	if err := os.WriteFile(signersPath, []byte(`release@fairlycertain.dev namespaces="sw-release" `+string(pubRaw)), 0o600); err != nil {
		t.Fatal(err)
	}

	verifyOut, _, err := execute(t,
		"internal", "verify-release-manifest",
		"--manifest", manifestPath,
		"--sig", manifestPath+".sig",
		"--signers", signersPath,
	)
	if err != nil {
		t.Fatalf("verify-release-manifest: %v", err)
	}
	if !strings.Contains(verifyOut, "release@fairlycertain.dev") || !strings.Contains(verifyOut, digest) {
		t.Fatalf("unexpected verify output: %q", verifyOut)
	}
}
