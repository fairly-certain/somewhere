package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"golang.org/x/crypto/ssh"
)

type fixedClock struct {
	now time.Time
}

func (c fixedClock) Now() time.Time {
	return c.now
}

func (c fixedClock) After(time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	ch <- c.now
	return ch
}

func writeComponentArchive(path, component string, contents []byte) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(file)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: component, Mode: 0o755, Size: int64(len(contents))}); err != nil {
		return err
	}
	if _, err := tw.Write(contents); err != nil {
		return err
	}
	return errors.Join(tw.Close(), gz.Close(), file.Close())
}

type testSigner struct {
	priv          ed25519.PrivateKey
	pub           ssh.PublicKey
	pubLine       string
	allowedSigner string
	principal     string
}

func newTestSigner(t *testing.T, principal string) testSigner {
	t.Helper()
	pubRaw, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pubRaw)
	if err != nil {
		t.Fatal(err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	return testSigner{
		priv:          priv,
		pub:           sshPub,
		pubLine:       pubLine,
		principal:     principal,
		allowedSigner: principal + ` namespaces="sw-release" ` + pubLine,
	}
}

func (s testSigner) signSSHSIG(t *testing.T, message []byte, namespace, hashAlg string) []byte {
	t.Helper()
	var digest []byte
	switch hashAlg {
	case "sha256":
		sum := sha256.Sum256(message)
		digest = sum[:]
	case "sha512":
		sum := sha512.Sum512(message)
		digest = sum[:]
	default:
		t.Fatalf("unsupported hashAlg %q", hashAlg)
	}
	signedPayload := struct {
		Namespace string
		Reserved  []byte
		HashAlg   string
		Hash      []byte
	}{
		Namespace: namespace,
		Reserved:  nil,
		HashAlg:   hashAlg,
		Hash:      digest,
	}
	signedData := append([]byte(sshSigMagic), ssh.Marshal(signedPayload)...)
	signer, err := ssh.NewSignerFromKey(s.priv)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(rand.Reader, signedData)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	buf.WriteString(sshSigMagic)
	_ = binary.Write(&buf, binary.BigEndian, sshSigVersion)
	writeSSHBytes(&buf, s.pub.Marshal())
	writeSSHBytes(&buf, []byte(namespace))
	writeSSHBytes(&buf, nil)
	writeSSHBytes(&buf, []byte(hashAlg))
	writeSSHBytes(&buf, ssh.Marshal(sig))
	return pem.EncodeToMemory(&pem.Block{Type: sshSigPEMType, Bytes: buf.Bytes()})
}

func writeSSHBytes(buf *bytes.Buffer, b []byte) {
	_ = binary.Write(buf, binary.BigEndian, uint32(len(b)))
	buf.Write(b)
}

func TestManifestCanonicalizationForwardCompatAndWriteLayouts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	distDir := filepath.Join(dir, "dist")
	for _, platform := range platforms {
		for _, comp := range HostComponents(platform) {
			p := filepath.Join(distDir, platform, comp.Name)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("bin-"+platform+"-"+comp.Name), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	outDist := filepath.Join(dir, "dist-manifest.json")
	mDist, dDist, err := WriteReleaseManifest(WriteManifestOptions{
		Dir:       distDir,
		Layout:    "dist",
		Version:   "dev-20261125T210000Z-8d1ce54",
		Channel:   ChannelLocal,
		Commit:    "8d1ce5452",
		BuildDate: "2026-11-25T21:00:00Z",
		Out:       outDist,
	})
	if err != nil {
		t.Fatalf("WriteReleaseManifest dist: %v", err)
	}
	if !strings.HasPrefix(dDist, "sha256:") || len(dDist) != 7+64 {
		t.Fatalf("unexpected digest %q", dDist)
	}
	if mDist.Platforms["linux-amd64"].Components["sw-machined"].Privileged != true {
		t.Fatal("linux sw-machined must be privileged")
	}
	if _, ok := mDist.Platforms["darwin-arm64"].Components["sw-vpn-helper"]; ok {
		t.Fatal("darwin manifest must not include retired sw-vpn-helper")
	}
	if mDist.Platforms["darwin-arm64"].Components["sw-machined"].Privileged != false {
		t.Fatal("darwin sw-machined must not be privileged")
	}
	rawDist, err := os.ReadFile(outDist)
	if err != nil {
		t.Fatal(err)
	}
	canonicalDist, err := kernel.Canonicalize(rawDist)
	if err != nil || !bytes.Equal(rawDist, canonicalDist) {
		t.Fatalf("dist manifest is not RFC 8785 canonical JSON: err=%v", err)
	}
	if bytes.Contains(rawDist, []byte(`"archive"`)) || bytes.Contains(rawDist, []byte(`"archive_sha256"`)) {
		t.Fatalf("local manifest should omit archive fields: %s", rawDist)
	}

	// Build release-assets layout + mac-app/appcast.
	assetsDir := filepath.Join(dir, "assets")
	if err := os.MkdirAll(assetsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, platform := range platforms {
		for _, comp := range HostComponents(platform) {
			arch := filepath.Join(assetsDir, componentArchiveName(comp.Name, platform))
			if err := writeComponentArchive(arch, comp.Name, []byte("bin-"+platform+"-"+comp.Name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	macZip := filepath.Join(assetsDir, "ForgeMac-0.42.0.zip")
	macAppcast := filepath.Join(assetsDir, "appcast.xml")
	if err := os.WriteFile(macZip, []byte("mac-app-zip-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(macAppcast, []byte("<rss/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	outRelease := filepath.Join(assetsDir, "release-manifest.json")
	mRel, _, err := WriteReleaseManifest(WriteManifestOptions{
		Dir:        assetsDir,
		Layout:     "release-assets",
		Version:    "v0.42.0",
		Channel:    ChannelStable,
		Commit:     "8d1ce5452",
		BuildDate:  "2026-11-25T21:00:00Z",
		Out:        outRelease,
		MacApp:     macZip,
		MacAppcast: macAppcast,
	})
	if err != nil {
		t.Fatalf("WriteReleaseManifest release-assets: %v", err)
	}
	if mRel.Clients["mac-app"].Archive != "ForgeMac-0.42.0.zip" || mRel.Clients["mac-app"].Appcast != "appcast.xml" || mRel.Clients["mac-app"].MinDaemonAPI != 8 {
		t.Fatalf("unexpected mac-app client metadata: %+v", mRel.Clients["mac-app"])
	}

	// N+1 forward compatibility: unknown fields MUST be ignored on decode.
	rawRel, err := os.ReadFile(outRelease)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(rawRel, &generic); err != nil {
		t.Fatal(err)
	}
	generic["future_top_level_field"] = map[string]any{"x": 1}
	withFuture, err := json.Marshal(generic)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, _, _, err := ParseReleaseManifest(withFuture)
	if err != nil {
		t.Fatalf("manifest with unknown fields rejected: %v", err)
	}
	if parsed.Version != "v0.42.0" {
		t.Fatalf("unexpected parsed version %q", parsed.Version)
	}
}

func TestSSHSIGVerificationAndTrustRootRotation(t *testing.T) {
	t.Parallel()
	embedded, err := EmbeddedTrustRoots()
	if err != nil {
		t.Fatal(err)
	}
	if embedded.Namespace != ReleaseNamespace || len(embedded.Signers) != 1 {
		t.Fatalf("unexpected embedded trust roots: %+v", embedded)
	}
	signer0 := embedded.Signers[0]
	if signer0.KeyID != "somewhere-epoch-0-2026" || signer0.Principal != "release@fairlycertain.dev" || signer0.Status != "active" || len(ParseAllowedSigners(signer0.AllowedSigner, ReleaseNamespace)) != 1 {
		t.Fatalf("unexpected embedded release signer: %+v", signer0)
	}

	now := time.Date(2026, 11, 25, 21, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}
	s1 := newTestSigner(t, "release@example.com")
	s2 := newTestSigner(t, "backup@example.com")
	unknown := newTestSigner(t, "unknown@example.com")

	manifest := ReleaseManifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       "v0.42.0",
		Channel:       ChannelStable,
		Commit:        "8d1ce5452",
		BuildDate:     "2026-11-25T21:00:00Z",
		Protocols:     DefaultProtocols(),
		Platforms: map[string]PlatformRelease{
			"linux-amd64": {Components: map[string]ComponentRelease{
				"forge": {
					Archive: "forge_linux_amd64.tar.gz", ArchiveSHA256: strings.Repeat("a", 64),
					Binary: "forge", BinarySHA256: strings.Repeat("b", 64), Size: 100,
				},
			}},
		},
	}
	canonical, err := EncodeReleaseManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	// Sign non-canonical JSON with canonical bytes to prove verifier canonicalizes raw bytes.
	nonCanonical := append([]byte("  \n"), canonical...)

	sig256 := s1.signSSHSIG(t, canonical, ReleaseNamespace, "sha256")
	sig512 := s1.signSSHSIG(t, canonical, ReleaseNamespace, "sha512")
	wrongNS := s1.signSSHSIG(t, canonical, "sw-bundle", "sha256")
	unknownSig := unknown.signSSHSIG(t, canonical, ReleaseNamespace, "sha256")

	roots := &TrustRootsConfig{
		SchemaVersion:  1,
		Namespace:      ReleaseNamespace,
		RotationPolicy: RotationPolicy{MinOverlapDays: 30, RevokedKeyIDs: []string{"revoked-by-list"}},
		Signers: []TrustRootSigner{
			{
				KeyID: "active-1", Principal: "release@example.com", Status: "active",
				ValidFrom: "2026-01-01T00:00:00Z", ValidUntil: "2027-01-01T00:00:00Z",
				AllowedSigner: s1.allowedSigner,
			},
		},
	}

	for _, sig := range [][]byte{sig256, sig512} {
		v, err := VerifySignedManifest(nonCanonical, sig, VerifyManifestOptions{TrustRoots: roots, Clock: clk})
		if err != nil || v.SignerPrincipal != "release@example.com" {
			t.Fatalf("valid SSHSIG failed: v=%+v err=%v", v, err)
		}
	}

	if _, err := VerifySignedManifest(canonical, nil, VerifyManifestOptions{TrustRoots: roots, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNATURE_MISSING") {
		t.Fatalf("missing signature: %v", err)
	}
	if _, err := VerifySignedManifest(canonical, wrongNS, VerifyManifestOptions{TrustRoots: roots, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNATURE_NAMESPACE") {
		t.Fatalf("wrong namespace: %v", err)
	}
	if _, err := VerifySignedManifest(canonical, unknownSig, VerifyManifestOptions{TrustRoots: roots, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNER_UNKNOWN") {
		t.Fatalf("unknown signer: %v", err)
	}
	emptyRoots := &TrustRootsConfig{SchemaVersion: 1, Namespace: ReleaseNamespace}
	if _, err := VerifySignedManifest(canonical, sig256, VerifyManifestOptions{TrustRoots: emptyRoots, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_TRUST_ROOTS_UNCONFIGURED") {
		t.Fatalf("unconfigured trust roots: %v", err)
	}

	tampered := bytes.ReplaceAll(canonical, []byte("v0.42.0"), []byte("v0.42.1"))
	if _, err := VerifySignedManifest(tampered, sig256, VerifyManifestOptions{TrustRoots: roots, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNATURE_INVALID") {
		t.Fatalf("tampered manifest: %v", err)
	}

	// Expired & revoked signer checks.
	expiredRoots := *roots
	expiredRoots.Signers = []TrustRootSigner{{
		KeyID: "expired-1", Principal: "release@example.com", Status: "active",
		ValidFrom: "2025-01-01T00:00:00Z", ValidUntil: "2026-01-01T00:00:00Z",
		AllowedSigner: s1.allowedSigner,
	}}
	if _, err := VerifySignedManifest(canonical, sig256, VerifyManifestOptions{TrustRoots: &expiredRoots, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNER_EXPIRED") {
		t.Fatalf("expired signer: %v", err)
	}

	revokedRoots := *roots
	revokedRoots.Signers = []TrustRootSigner{{
		KeyID: "revoked-by-list", Principal: "release@example.com", Status: "active",
		ValidFrom: "2026-01-01T00:00:00Z", ValidUntil: "2027-01-01T00:00:00Z",
		AllowedSigner: s1.allowedSigner,
	}}
	if _, err := VerifySignedManifest(canonical, sig256, VerifyManifestOptions{TrustRoots: &revokedRoots, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNER_REVOKED") {
		t.Fatalf("revoked signer: %v", err)
	}

	// Operator signers file (~/.config/somewhere/release-signers) & allowed_signers parsing rules.
	home := t.TempDir()
	signersFile := DefaultOperatorSignersPath(home)
	if err := os.MkdirAll(filepath.Dir(signersFile), 0o755); err != nil {
		t.Fatal(err)
	}
	allowedText := "# comment\n" +
		"ca@example.com cert-authority " + s2.pubLine + "\n" +
		"git@example.com namespaces=\"git\" " + s2.pubLine + "\n" +
		"backup@example.com namespaces=\"git,sw-release\" " + s2.pubLine + "\n"
	if err := os.WriteFile(signersFile, []byte(allowedText), 0o600); err != nil {
		t.Fatal(err)
	}
	parsedSigners := ParseAllowedSigners(allowedText, ReleaseNamespace)
	if len(parsedSigners) != 1 || parsedSigners[0].Principals[0] != "backup@example.com" {
		t.Fatalf("unexpected ParseAllowedSigners result: %+v", parsedSigners)
	}
	sig2 := s2.signSSHSIG(t, canonical, ReleaseNamespace, "sha256")
	v2, err := VerifySignedManifest(canonical, sig2, VerifyManifestOptions{HomeDir: home, Clock: clk})
	if err != nil || v2.SignerPrincipal != "backup@example.com" {
		t.Fatalf("operator signers verification failed: %+v err=%v", v2, err)
	}
}

func TestSSHSIGInteropWithSSHKeygen(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "release_key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ci-release", "-f", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen keygen: %v\n%s", err, out)
	}
	pubRaw, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	signersPath := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(signersPath, []byte(`release@fairlycertain.dev namespaces="sw-release" `+string(pubRaw)), 0o600); err != nil {
		t.Fatal(err)
	}

	manifest := ReleaseManifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       "v0.42.0",
		Channel:       ChannelStable,
		Commit:        "8d1ce5452",
		BuildDate:     "2026-11-25T21:00:00Z",
		Protocols:     DefaultProtocols(),
		Platforms: map[string]PlatformRelease{
			"linux-amd64": {Components: map[string]ComponentRelease{
				"forge": {
					Archive: "forge_linux_amd64.tar.gz", ArchiveSHA256: strings.Repeat("c", 64),
					Binary: "forge", BinarySHA256: strings.Repeat("d", 64), Size: 2048,
				},
			}},
		},
	}
	canonical, err := EncodeReleaseManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "release-manifest.json")
	if err := os.WriteFile(manifestPath, canonical, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ssh-keygen", "-q", "-Y", "sign", "-f", keyPath, "-n", ReleaseNamespace, manifestPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y sign: %v\n%s", err, out)
	}
	sigRaw, err := os.ReadFile(manifestPath + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifySignedManifest(canonical, sigRaw, VerifyManifestOptions{SignersPath: signersPath})
	if err != nil {
		t.Fatalf("VerifySignedManifest failed on ssh-keygen signature: %v", err)
	}
	if verified.SignerPrincipal != "release@fairlycertain.dev" {
		t.Fatalf("principal = %q", verified.SignerPrincipal)
	}
}

func TestIsGoComponentMatchesHostComponents(t *testing.T) {
	t.Parallel()
	for _, platform := range []string{"linux-amd64", "darwin-arm64"} {
		specs := HostComponents(platform)
		if len(specs) == 0 {
			t.Fatalf("HostComponents(%q) returned empty", platform)
		}
		for _, spec := range specs {
			if got := IsGoComponent(spec.Name); got != spec.IsGo {
				t.Fatalf("IsGoComponent(%q) on %s = %v, want %v", spec.Name, platform, got, spec.IsGo)
			}
		}
	}
	if IsGoComponent("unknown-binary") {
		t.Fatal("IsGoComponent(unknown-binary) = true, want false")
	}
}
