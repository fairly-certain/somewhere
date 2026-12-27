package updater

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sampleSuiteCatalog() SuiteCatalog {
	return SuiteCatalog{
		SchemaVersion: SuiteCatalogSchemaVersion,
		Channel:       ChannelCanary,
		Version:       "v1.4.0-canary.12.abcdef123",
		PublishedAt:   "2026-12-27T03:00:00Z",
		Compatibility: DefaultSuiteCompatibility(),
		Components: map[string]SuiteComponentRelease{
			"somewhere": {
				Version:        "1.4.0-canary.12.abcdef123",
				Repo:           "fairly-certain/somewhere",
				Tag:            "v1.4.0-canary.12.abcdef123",
				ManifestURL:    "https://github.com/fairly-certain/somewhere/releases/download/v1.4.0-canary.12.abcdef123/release-manifest.json",
				ManifestSHA256: strings.Repeat("a", 64),
				SignatureURL:   "https://github.com/fairly-certain/somewhere/releases/download/v1.4.0-canary.12.abcdef123/release-manifest.sig",
				MinDaemonAPI:   8,
				Required:       true,
			},
			"somewhere-desktop": {
				Version:        "0.2.0-canary.5.1111111",
				Repo:           "fairly-certain/somewhere-desktop",
				Tag:            "v0.2.0-canary.5.1111111",
				ManifestURL:    "https://github.com/fairly-certain/somewhere-desktop/releases/download/v0.2.0-canary.5.1111111/release-manifest.json",
				ManifestSHA256: strings.Repeat("b", 64),
				MinDaemonAPI:   8,
			},
		},
	}
}

func TestSuiteCatalogValidationAndCanonicalization(t *testing.T) {
	t.Parallel()
	if got := SuiteCatalogFilename(ChannelCanary); got != "suite-channel-canary.json" {
		t.Fatalf("SuiteCatalogFilename = %q", got)
	}
	if got := SuiteCatalogSignatureFilename(ChannelStable); got != "suite-channel-stable.json.sig" {
		t.Fatalf("SuiteCatalogSignatureFilename = %q", got)
	}

	valid := sampleSuiteCatalog()
	raw, err := EncodeSuiteCatalog(valid)
	if err != nil {
		t.Fatalf("EncodeSuiteCatalog: %v", err)
	}
	// Non-canonical whitespace + unknown forward-compat field must parse cleanly.
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	generic["future_suite_field"] = map[string]any{"enabled": true}
	withFuture, err := json.MarshalIndent(generic, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	parsed, canonical, digest, err := ParseSuiteCatalog(withFuture)
	if err != nil {
		t.Fatalf("ParseSuiteCatalog with unknown field failed: %v", err)
	}
	if parsed.Version != valid.Version || !strings.HasPrefix(digest, "sha256:") || len(canonical) == 0 {
		t.Fatalf("unexpected parse result: %+v digest=%q", parsed, digest)
	}

	cases := map[string]func(*SuiteCatalog){
		"wrong schema version": func(c *SuiteCatalog) { c.SchemaVersion = 2 },
		"invalid channel":      func(c *SuiteCatalog) { c.Channel = ChannelLocal },
		"canary wrong version": func(c *SuiteCatalog) { c.Version = "v1.4.0" },
		"beta wrong version": func(c *SuiteCatalog) {
			c.Channel = ChannelBeta
			c.Version = "v1.4.0-canary.1.abcdef1"
		},
		"stable wrong version": func(c *SuiteCatalog) {
			c.Channel = ChannelStable
			c.Version = "v1.4.0-beta.1"
		},
		"empty published_at":     func(c *SuiteCatalog) { c.PublishedAt = "" },
		"non-rfc3339 published":  func(c *SuiteCatalog) { c.PublishedAt = "2026-12-27 03:00:00" },
		"non-utc published_at":   func(c *SuiteCatalog) { c.PublishedAt = "2026-12-27T03:00:00+02:00" },
		"daemon_api zero min":    func(c *SuiteCatalog) { c.Compatibility.DaemonAPI.Min = 0 },
		"bundle_rpc inverted":    func(c *SuiteCatalog) { c.Compatibility.BundleRPC = VersionRange{Min: 3, Max: 2} },
		"guest_control zero":     func(c *SuiteCatalog) { c.Compatibility.GuestControl = VersionRange{Min: 0, Max: 1} },
		"seat_protocol inverted": func(c *SuiteCatalog) { c.Compatibility.SeatWireProtocol = VersionRange{Min: 2, Max: 1} },
		"empty components":       func(c *SuiteCatalog) { c.Components = map[string]SuiteComponentRelease{} },
		"missing somewhere":      func(c *SuiteCatalog) { delete(c.Components, "somewhere") },
		"bad component key": func(c *SuiteCatalog) {
			c.Components["Bad_Key"] = c.Components["somewhere-desktop"]
		},
		"bad repo format": func(c *SuiteCatalog) {
			comp := c.Components["somewhere"]
			comp.Repo = "fairly-certain/somewhere/extra"
			c.Components["somewhere"] = comp
		},
		"dotdot in repo": func(c *SuiteCatalog) {
			comp := c.Components["somewhere"]
			comp.Repo = "fairly-certain/.."
			c.Components["somewhere"] = comp
		},
		"http manifest_url": func(c *SuiteCatalog) {
			comp := c.Components["somewhere"]
			comp.ManifestURL = "http://github.com/fairly-certain/somewhere/releases/download/v1.4.0/release-manifest.json"
			c.Components["somewhere"] = comp
		},
		"http signature_url": func(c *SuiteCatalog) {
			comp := c.Components["somewhere"]
			comp.SignatureURL = "http://example.com/sig"
			c.Components["somewhere"] = comp
		},
		"bad manifest_sha256": func(c *SuiteCatalog) {
			comp := c.Components["somewhere"]
			comp.ManifestSHA256 = "sha256:" + strings.Repeat("a", 64)
			c.Components["somewhere"] = comp
		},
		"uppercase manifest_sha256": func(c *SuiteCatalog) {
			comp := c.Components["somewhere"]
			comp.ManifestSHA256 = strings.Repeat("A", 64)
			c.Components["somewhere"] = comp
		},
		"negative min_daemon_api": func(c *SuiteCatalog) {
			comp := c.Components["somewhere-desktop"]
			comp.MinDaemonAPI = -1
			c.Components["somewhere-desktop"] = comp
		},
		"incompatible min_daemon_api": func(c *SuiteCatalog) {
			comp := c.Components["somewhere-desktop"]
			comp.MinDaemonAPI = c.Compatibility.DaemonAPI.Max + 1
			c.Components["somewhere-desktop"] = comp
		},
		"empty component tag": func(c *SuiteCatalog) {
			comp := c.Components["somewhere"]
			comp.Tag = " "
			c.Components["somewhere"] = comp
		},
		"empty component version": func(c *SuiteCatalog) {
			comp := c.Components["somewhere"]
			comp.Version = ""
			c.Components["somewhere"] = comp
		},
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := sampleSuiteCatalog()
			mutate(&c)
			b, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := ParseSuiteCatalog(b); err == nil {
				t.Fatalf("%s: expected ParseSuiteCatalog error, got nil", name)
			}
		})
	}
}

func TestSuiteCatalogVerifySignatureTrustWindowAndRevocation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}
	s1 := newTestSigner(t, "release@fairlycertain.dev")
	unknown := newTestSigner(t, "unknown@example.com")

	catalog := sampleSuiteCatalog()
	canonical, err := EncodeSuiteCatalog(catalog)
	if err != nil {
		t.Fatal(err)
	}
	nonCanonical := append([]byte("  \n"), canonical...)

	validSig := s1.signSSHSIG(t, canonical, SuiteCatalogNamespace, "sha512")
	wrongNS := s1.signSSHSIG(t, canonical, ReleaseNamespace, "sha512")
	unknownSig := unknown.signSSHSIG(t, canonical, SuiteCatalogNamespace, "sha512")

	roots := &TrustRootsConfig{
		SchemaVersion:  1,
		Namespace:      ReleaseNamespace,
		RotationPolicy: RotationPolicy{MinOverlapDays: 30, RevokedKeyIDs: []string{"revoked-1"}},
		Signers: []TrustRootSigner{
			{
				KeyID: "active-1", Principal: "release@fairlycertain.dev", Status: "active",
				ValidFrom: "2026-01-01T00:00:00Z", ValidUntil: "2028-01-01T00:00:00Z",
				AllowedSigner: s1.allowedSigner,
			},
		},
	}

	verified, err := VerifySuiteCatalog(nonCanonical, validSig, VerifyManifestOptions{TrustRoots: roots, Clock: clk})
	if err != nil {
		t.Fatalf("VerifySuiteCatalog valid sig failed: %v", err)
	}
	if verified.SignerPrincipal != "release@fairlycertain.dev" || !bytes.Equal(verified.CanonicalBytes, canonical) {
		t.Fatalf("unexpected verified result: %+v", verified)
	}

	if _, err := VerifySuiteCatalog(canonical, nil, VerifyManifestOptions{TrustRoots: roots, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNATURE_MISSING") {
		t.Fatalf("missing signature: %v", err)
	}
	if _, err := VerifySuiteCatalog(canonical, wrongNS, VerifyManifestOptions{TrustRoots: roots, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNATURE_NAMESPACE") {
		t.Fatalf("wrong namespace: %v", err)
	}
	if _, err := VerifySuiteCatalog(canonical, unknownSig, VerifyManifestOptions{TrustRoots: roots, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNER_UNKNOWN") {
		t.Fatalf("unknown signer: %v", err)
	}

	tampered := bytes.ReplaceAll(canonical, []byte("1.4.0-canary.12.abcdef123"), []byte("1.4.0-canary.13.abcdef123"))
	if _, err := VerifySuiteCatalog(tampered, validSig, VerifyManifestOptions{TrustRoots: roots, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNATURE_INVALID") {
		t.Fatalf("tampered catalog: %v", err)
	}

	expiredRoots := *roots
	expiredRoots.Signers = []TrustRootSigner{{
		KeyID: "expired-1", Principal: "release@fairlycertain.dev", Status: "active",
		ValidFrom: "2025-01-01T00:00:00Z", ValidUntil: "2026-01-01T00:00:00Z",
		AllowedSigner: s1.allowedSigner,
	}}
	if _, err := VerifySuiteCatalog(canonical, validSig, VerifyManifestOptions{TrustRoots: &expiredRoots, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNER_EXPIRED") {
		t.Fatalf("expired signer: %v", err)
	}

	revokedRoots := *roots
	revokedRoots.Signers = []TrustRootSigner{{
		KeyID: "revoked-1", Principal: "release@fairlycertain.dev", Status: "active",
		ValidFrom: "2026-01-01T00:00:00Z", ValidUntil: "2028-01-01T00:00:00Z",
		AllowedSigner: s1.allowedSigner,
	}}
	if _, err := VerifySuiteCatalog(canonical, validSig, VerifyManifestOptions{TrustRoots: &revokedRoots, Clock: clk}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNER_REVOKED") {
		t.Fatalf("revoked signer: %v", err)
	}

	// Dev-signed signatures must never verify a suite catalog.
	devSig := s1.signSSHSIG(t, canonical, DevReleaseNamespace, "sha512")
	if _, err := VerifySuiteCatalog(canonical, devSig, VerifyManifestOptions{
		TrustRoots:      &TrustRootsConfig{SchemaVersion: 1, Namespace: ReleaseNamespace},
		AllowDevSigners: []string{"SHA256:" + strings.Repeat("A", 43)},
		Clock:           clk,
	}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNATURE_NAMESPACE") {
		t.Fatalf("dev-signed suite catalog accepted: %v", err)
	}
}

func TestSuiteCatalogSSHKeygenInterop(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "release_key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "suite-ci", "-f", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen keygen: %v\n%s", err, out)
	}
	pubRaw, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	signersPath := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(signersPath, []byte(`release@fairlycertain.dev namespaces="sw-suite-catalog" `+string(pubRaw)), 0o600); err != nil {
		t.Fatal(err)
	}

	releaseDir, manifestPath := writeCanaryRelease(t)
	_ = releaseDir
	catalogPath := filepath.Join(dir, SuiteCatalogFilename(ChannelCanary))
	written, _, err := WriteSuiteCatalog(WriteSuiteCatalogOptions{
		Channel:           ChannelCanary,
		Version:           "v1.3.0-canary.7.abcdef1",
		PublishedAt:       "2026-12-27T03:00:00Z",
		SomewhereManifest: manifestPath,
		Repo:              "fairly-certain/somewhere",
		Out:               catalogPath,
		Components: map[string]SuiteComponentRelease{
			"plugged-in-agent": {
				Version:        "0.5.0-canary.2.1234567",
				Repo:           "fairly-certain/plugged-in",
				Tag:            "v0.5.0-canary.2.1234567",
				ManifestURL:    "https://github.com/fairly-certain/plugged-in/releases/download/v0.5.0-canary.2.1234567/release-manifest.json",
				ManifestSHA256: strings.Repeat("c", 64),
				MinDaemonAPI:   8,
			},
		},
	})
	if err != nil {
		t.Fatalf("WriteSuiteCatalog: %v", err)
	}
	if _, ok := written.Components["somewhere"]; !ok {
		t.Fatal("missing somewhere component")
	}
	if _, ok := written.Components["plugged-in-agent"]; !ok {
		t.Fatal("missing plugged-in-agent component")
	}

	if out, err := exec.Command("ssh-keygen", "-q", "-Y", "sign", "-f", keyPath, "-n", SuiteCatalogNamespace, catalogPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y sign: %v\n%s", err, out)
	}
	catalogRaw, err := os.ReadFile(catalogPath)
	if err != nil {
		t.Fatal(err)
	}
	sigRaw, err := os.ReadFile(catalogPath + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifySuiteCatalog(catalogRaw, sigRaw, VerifyManifestOptions{SignersPath: signersPath})
	if err != nil {
		t.Fatalf("VerifySuiteCatalog failed on ssh-keygen signature: %v", err)
	}
	if verified.SignerPrincipal != "release@fairlycertain.dev" {
		t.Fatalf("unexpected principal %q", verified.SignerPrincipal)
	}
}

func TestPromoteSuiteCatalogPreservesComponentsAndCompatibility(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	releaseDir, canaryManifestPath := writeCanaryRelease(t)
	betaManifestPath := filepath.Join(dir, "beta-manifest.json")
	if _, _, err := PromoteManifest(PromoteOptions{
		In: canaryManifestPath, Dir: releaseDir, Version: "v1.4.0-beta.1", Channel: ChannelBeta, Out: betaManifestPath,
	}); err != nil {
		t.Fatalf("PromoteManifest beta: %v", err)
	}
	stableManifestPath := filepath.Join(dir, "stable-manifest.json")
	if _, _, err := PromoteManifest(PromoteOptions{
		In: betaManifestPath, Dir: releaseDir, Version: "v1.4.0", Channel: ChannelStable, Out: stableManifestPath,
	}); err != nil {
		t.Fatalf("PromoteManifest stable: %v", err)
	}

	canaryPath := filepath.Join(dir, SuiteCatalogFilename(ChannelCanary))
	canary, _, err := WriteSuiteCatalog(WriteSuiteCatalogOptions{
		Channel:           ChannelCanary,
		Version:           "v1.3.0-canary.7.abcdef1",
		PublishedAt:       "2026-12-27T03:00:00Z",
		SomewhereManifest: canaryManifestPath,
		Repo:              "fairly-certain/somewhere",
		Out:               canaryPath,
		Components: map[string]SuiteComponentRelease{
			"somewhere-desktop": sampleSuiteCatalog().Components["somewhere-desktop"],
		},
	})
	if err != nil {
		t.Fatalf("WriteSuiteCatalog: %v", err)
	}
	canaryRaw, err := os.ReadFile(canaryPath)
	if err != nil {
		t.Fatal(err)
	}
	// Attach an unknown forward-compatible field to ensure promotion preserves it.
	var generic map[string]any
	if err := json.Unmarshal(canaryRaw, &generic); err != nil {
		t.Fatal(err)
	}
	generic["future_marker"] = json.Number("4242424242")
	canaryWithFuture, err := json.Marshal(generic)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(canaryPath, canaryWithFuture, 0o600); err != nil {
		t.Fatal(err)
	}

	// Omitting either --source-manifest or --somewhere-manifest MUST fail closed.
	betaPath := filepath.Join(dir, SuiteCatalogFilename(ChannelBeta))
	if _, _, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In: canaryPath, Channel: ChannelBeta, Version: "v1.4.0-beta.1", PublishedAt: "2026-12-28T03:00:00Z",
		PromotedSomewhereManifest: betaManifestPath, Out: betaPath,
	}); err == nil {
		t.Fatal("missing SourceSomewhereManifest accepted")
	}
	if _, _, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In: canaryPath, Channel: ChannelBeta, Version: "v1.4.0-beta.1", PublishedAt: "2026-12-28T03:00:00Z",
		SourceSomewhereManifest: canaryManifestPath, Out: betaPath,
	}); err == nil {
		t.Fatal("missing PromotedSomewhereManifest accepted")
	}

	beta, betaDigest, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In:                        canaryPath,
		Channel:                   ChannelBeta,
		Version:                   "v1.4.0-beta.1",
		PublishedAt:               "2026-12-28T03:00:00Z",
		SourceSomewhereManifest:   canaryManifestPath,
		PromotedSomewhereManifest: betaManifestPath,
		Out:                       betaPath,
	})
	if err != nil {
		t.Fatalf("canary -> beta failed: %v", err)
	}
	if beta.Channel != ChannelBeta || beta.Version != "v1.4.0-beta.1" || beta.PublishedAt != "2026-12-28T03:00:00Z" || !strings.HasPrefix(betaDigest, "sha256:") {
		t.Fatalf("unexpected beta catalog: %+v digest=%q", beta, betaDigest)
	}

	stablePath := filepath.Join(dir, SuiteCatalogFilename(ChannelStable))
	stable, _, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In:                        betaPath,
		Channel:                   ChannelStable,
		Version:                   "v1.4.0",
		PublishedAt:               "2026-12-29T03:00:00Z",
		SourceSomewhereManifest:   betaManifestPath,
		PromotedSomewhereManifest: stableManifestPath,
		Out:                       stablePath,
	})
	if err != nil {
		t.Fatalf("beta -> stable failed: %v", err)
	}
	if stable.Compatibility != canary.Compatibility {
		t.Fatalf("compatibility mutated across promotion: %+v -> %+v", canary.Compatibility, stable.Compatibility)
	}
	if stable.Components["somewhere-desktop"] != canary.Components["somewhere-desktop"] {
		t.Fatalf("companion mutated across promotion: want %+v, got %+v", canary.Components["somewhere-desktop"], stable.Components["somewhere-desktop"])
	}
	stableManifestRaw, err := os.ReadFile(stableManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if stable.Components["somewhere"].Tag != "v1.4.0" || stable.Components["somewhere"].ManifestSHA256 != sha256BytesHex(stableManifestRaw) {
		t.Fatalf("somewhere component not bound to promoted stable manifest: %+v", stable.Components["somewhere"])
	}
	stableRaw, err := os.ReadFile(stablePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(stableRaw, []byte(`"future_marker":4242424242`)) {
		t.Fatalf("unknown field lost on promotion: %s", stableRaw)
	}

	// Refuse downgrades, same-channel promotion, and mismatched version tags.
	if _, _, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In: stablePath, Channel: ChannelBeta, Version: "v1.4.1-beta.1", PublishedAt: "2026-12-30T00:00:00Z",
		SourceSomewhereManifest: stableManifestPath, PromotedSomewhereManifest: betaManifestPath, Out: filepath.Join(dir, "x.json"),
	}); err == nil {
		t.Fatal("stable -> beta downgrade accepted")
	}
	if _, _, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In: stablePath, Channel: ChannelStable, Version: "v1.4.1", PublishedAt: "2026-12-30T00:00:00Z",
		SourceSomewhereManifest: stableManifestPath, PromotedSomewhereManifest: stableManifestPath, Out: filepath.Join(dir, "x.json"),
	}); err == nil {
		t.Fatal("stable -> stable accepted")
	}
	if _, _, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In: betaPath, Channel: ChannelBeta, Version: "v1.4.0-beta.2", PublishedAt: "2026-12-30T00:00:00Z",
		SourceSomewhereManifest: betaManifestPath, PromotedSomewhereManifest: betaManifestPath, Out: filepath.Join(dir, "x.json"),
	}); err == nil {
		t.Fatal("beta -> beta accepted")
	}
	if _, _, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In: canaryPath, Channel: ChannelStable, Version: "v1.4.0-beta.1", PublishedAt: "2026-12-30T00:00:00Z",
		SourceSomewhereManifest: canaryManifestPath, PromotedSomewhereManifest: betaManifestPath, Out: filepath.Join(dir, "x.json"),
	}); err == nil {
		t.Fatal("mismatched stable version accepted")
	}
}

func TestPromoteSuiteCatalogBindingAndCompanionPreservation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	releaseDir, canaryManifestPath := writeCanaryRelease(t)
	canaryManifestRaw, err := os.ReadFile(canaryManifestPath)
	if err != nil {
		t.Fatal(err)
	}

	companions := map[string]SuiteComponentRelease{
		"somewhere-desktop": {
			Version:        "0.2.0-canary.5.1111111",
			Repo:           "fairly-certain/somewhere-desktop",
			Tag:            "v0.2.0-canary.5.1111111",
			ManifestURL:    "https://github.com/fairly-certain/somewhere-desktop/releases/download/v0.2.0-canary.5.1111111/clients-somewhere-desktop.json",
			ManifestSHA256: strings.Repeat("b", 64),
			MinDaemonAPI:   8,
		},
		"plugged-in-desktop": {
			Version:        "0.3.0-canary.1.2222222",
			Repo:           "fairly-certain/plugged-in-desktop",
			Tag:            "v0.3.0-canary.1.2222222",
			ManifestURL:    "https://github.com/fairly-certain/plugged-in-desktop/releases/download/v0.3.0-canary.1.2222222/clients-plugged-in-desktop.json",
			ManifestSHA256: strings.Repeat("c", 64),
			MinDaemonAPI:   8,
		},
		"plugged-in-agent": {
			Version:        "0.4.0-canary.2.3333333",
			Repo:           "fairly-certain/plugged-in",
			Tag:            "v0.4.0-canary.2.3333333",
			ManifestURL:    "https://github.com/fairly-certain/plugged-in/releases/download/v0.4.0-canary.2.3333333/clients-plugged-in-agent.json",
			ManifestSHA256: strings.Repeat("d", 64),
			MinDaemonAPI:   8,
		},
		"io-fabric": {
			Version:        "0.5.0-canary.3.4444444",
			Repo:           "fairly-certain/io-fabric",
			Tag:            "v0.5.0-canary.3.4444444",
			ManifestURL:    "https://github.com/fairly-certain/io-fabric/releases/download/v0.5.0-canary.3.4444444/clients-io-fabric.json",
			ManifestSHA256: strings.Repeat("e", 64),
			MinDaemonAPI:   8,
		},
	}

	canaryCatalogPath := filepath.Join(dir, SuiteCatalogFilename(ChannelCanary))
	if _, _, err := WriteSuiteCatalog(WriteSuiteCatalogOptions{
		Channel:           ChannelCanary,
		Version:           "v1.3.0-canary.7.abcdef1",
		PublishedAt:       "2026-12-27T03:00:00Z",
		SomewhereManifest: canaryManifestPath,
		Repo:              "fairly-certain/somewhere",
		Components:        companions,
		Out:               canaryCatalogPath,
	}); err != nil {
		t.Fatalf("WriteSuiteCatalog: %v", err)
	}

	betaManifestPath := filepath.Join(dir, "beta-release-manifest.json")
	if _, _, err := PromoteManifest(PromoteOptions{
		In: canaryManifestPath, Dir: releaseDir, Version: "v1.3.0-beta.1", Channel: ChannelBeta, Out: betaManifestPath,
	}); err != nil {
		t.Fatalf("PromoteManifest canary->beta: %v", err)
	}
	betaManifestRaw, err := os.ReadFile(betaManifestPath)
	if err != nil {
		t.Fatal(err)
	}

	stableManifestPath := filepath.Join(dir, "stable-release-manifest.json")
	if _, _, err := PromoteManifest(PromoteOptions{
		In: betaManifestPath, Dir: releaseDir, Version: "v1.3.0", Channel: ChannelStable, Out: stableManifestPath,
	}); err != nil {
		t.Fatalf("PromoteManifest beta->stable: %v", err)
	}
	stableManifestRaw, err := os.ReadFile(stableManifestPath)
	if err != nil {
		t.Fatal(err)
	}

	// (a) Mismatched source channel, version, somewhere tag, and manifest SHA-256 must fail closed.
	wrongManifestPath := filepath.Join(dir, "wrong-manifest.json")
	tamperedManifest := bytes.Replace(canaryManifestRaw, []byte("abcdef1"), []byte("abcdef2"), 1)
	if err := os.WriteFile(wrongManifestPath, tamperedManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In:                        canaryCatalogPath,
		Channel:                   ChannelBeta,
		Version:                   "v1.3.0-beta.1",
		PublishedAt:               "2026-12-28T03:00:00Z",
		SourceSomewhereManifest:   wrongManifestPath,
		PromotedSomewhereManifest: betaManifestPath,
		Out:                       filepath.Join(dir, "bad-sha.json"),
	}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_CHECKSUM_MISMATCH") {
		t.Fatalf("mismatched source manifest SHA-256 accepted: %v", err)
	}

	if _, _, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In:                        canaryCatalogPath,
		Channel:                   ChannelStable,
		Version:                   "v1.3.0",
		PublishedAt:               "2026-12-29T03:00:00Z",
		SourceSomewhereManifest:   betaManifestPath, // beta manifest vs canary suite catalog
		PromotedSomewhereManifest: stableManifestPath,
		Out:                       filepath.Join(dir, "bad-channel.json"),
	}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SUITE_PROMOTE_INVALID") {
		t.Fatalf("mismatched source channel/version accepted: %v", err)
	}

	// Source catalog with wrong somewhere.tag must fail closed.
	wrongTagCat := filepath.Join(dir, "wrong-tag-suite.json")
	rawCat, err := os.ReadFile(canaryCatalogPath)
	if err != nil {
		t.Fatal(err)
	}
	var catObj map[string]any
	if err := json.Unmarshal(rawCat, &catObj); err != nil {
		t.Fatal(err)
	}
	catObj["components"].(map[string]any)["somewhere"].(map[string]any)["tag"] = "v1.3.0-canary.9.abcdef1"
	wrongTagBytes, _ := json.Marshal(catObj)
	if err := os.WriteFile(wrongTagCat, wrongTagBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In:                        wrongTagCat,
		Channel:                   ChannelBeta,
		Version:                   "v1.3.0-beta.1",
		PublishedAt:               "2026-12-28T03:00:00Z",
		SourceSomewhereManifest:   canaryManifestPath,
		PromotedSomewhereManifest: betaManifestPath,
		Out:                       filepath.Join(dir, "bad-tag.json"),
	}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SUITE_PROMOTE_INVALID") {
		t.Fatalf("mismatched somewhere.tag accepted: %v", err)
	}

	// URL overrides without PromotedSomewhereManifest must fail closed.
	if _, _, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In:                   canaryCatalogPath,
		Channel:              ChannelBeta,
		Version:              "v1.3.0-beta.1",
		PublishedAt:          "2026-12-28T03:00:00Z",
		SomewhereManifestURL: "https://github.com/fairly-certain/somewhere/releases/download/v1.3.0-beta.1/release-manifest.json",
		Out:                  filepath.Join(dir, "bad-override.json"),
	}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SUITE_PROMOTE_INVALID") {
		t.Fatalf("URL override without --somewhere-manifest accepted: %v", err)
	}

	// (b) canary -> beta -> stable binds somewhere to each promoted manifest and keeps companions intact.
	betaCatalogPath := filepath.Join(dir, SuiteCatalogFilename(ChannelBeta))
	betaCat, _, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In:                        canaryCatalogPath,
		Channel:                   ChannelBeta,
		Version:                   "v1.3.0-beta.1",
		PublishedAt:               "2026-12-28T03:00:00Z",
		SourceSomewhereManifest:   canaryManifestPath,
		PromotedSomewhereManifest: betaManifestPath,
		Out:                       betaCatalogPath,
	})
	if err != nil {
		t.Fatalf("canary->beta suite promotion failed: %v", err)
	}
	wantBetaSW := SuiteComponentRelease{
		Version:        "1.3.0-beta.1",
		Repo:           "fairly-certain/somewhere",
		Tag:            "v1.3.0-beta.1",
		ManifestURL:    "https://github.com/fairly-certain/somewhere/releases/download/v1.3.0-beta.1/release-manifest.json",
		ManifestSHA256: sha256BytesHex(betaManifestRaw),
		SignatureURL:   "https://github.com/fairly-certain/somewhere/releases/download/v1.3.0-beta.1/release-manifest.sig",
		MinDaemonAPI:   betaCat.Compatibility.DaemonAPI.Min,
		Required:       true,
	}
	if got := betaCat.Components["somewhere"]; got != wantBetaSW {
		t.Fatalf("beta somewhere entry mismatch:\nwant: %+v\ngot:  %+v", wantBetaSW, got)
	}
	for id, want := range companions {
		if got := betaCat.Components[id]; got != want {
			t.Fatalf("beta companion %s mutated: want %+v, got %+v", id, want, got)
		}
	}

	stableCatalogPath := filepath.Join(dir, SuiteCatalogFilename(ChannelStable))
	stableCat, _, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In:                        betaCatalogPath,
		Channel:                   ChannelStable,
		Version:                   "v1.3.0",
		PublishedAt:               "2026-12-29T03:00:00Z",
		SourceSomewhereManifest:   betaManifestPath,
		PromotedSomewhereManifest: stableManifestPath,
		Out:                       stableCatalogPath,
	})
	if err != nil {
		t.Fatalf("beta->stable suite promotion failed: %v", err)
	}
	wantStableSW := SuiteComponentRelease{
		Version:        "1.3.0",
		Repo:           "fairly-certain/somewhere",
		Tag:            "v1.3.0",
		ManifestURL:    "https://github.com/fairly-certain/somewhere/releases/download/v1.3.0/release-manifest.json",
		ManifestSHA256: sha256BytesHex(stableManifestRaw),
		SignatureURL:   "https://github.com/fairly-certain/somewhere/releases/download/v1.3.0/release-manifest.sig",
		MinDaemonAPI:   stableCat.Compatibility.DaemonAPI.Min,
		Required:       true,
	}
	if got := stableCat.Components["somewhere"]; got != wantStableSW {
		t.Fatalf("stable somewhere entry mismatch:\nwant: %+v\ngot:  %+v", wantStableSW, got)
	}
	for id, want := range companions {
		if got := stableCat.Components[id]; got != want {
			t.Fatalf("stable companion %s mutated: want %+v, got %+v", id, want, got)
		}
	}
}

func TestSuiteCatalogRefusesSymlinksAndOversizedReads(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, realManifestPath := writeCanaryRelease(t)
	linkManifest := filepath.Join(dir, "manifest-link.json")
	if err := os.Symlink(realManifestPath, linkManifest); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if _, _, err := WriteSuiteCatalog(WriteSuiteCatalogOptions{
		Channel:           ChannelCanary,
		Version:           "v1.3.0-canary.7.abcdef1",
		PublishedAt:       "2026-12-27T03:00:00Z",
		SomewhereManifest: linkManifest,
		Out:               filepath.Join(dir, "out.json"),
	}); err == nil {
		t.Fatal("WriteSuiteCatalog accepted symlink release manifest")
	}

	realCatalogPath := filepath.Join(dir, SuiteCatalogFilename(ChannelCanary))
	if _, _, err := WriteSuiteCatalog(WriteSuiteCatalogOptions{
		Channel:           ChannelCanary,
		Version:           "v1.3.0-canary.7.abcdef1",
		PublishedAt:       "2026-12-27T03:00:00Z",
		SomewhereManifest: realManifestPath,
		Out:               realCatalogPath,
	}); err != nil {
		t.Fatalf("WriteSuiteCatalog: %v", err)
	}
	linkCatalog := filepath.Join(dir, "catalog-link.json")
	if err := os.Symlink(realCatalogPath, linkCatalog); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, _, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In:          linkCatalog,
		Channel:     ChannelBeta,
		Version:     "v1.3.0-beta.1",
		PublishedAt: "2026-12-28T03:00:00Z",
		Out:         filepath.Join(dir, "promoted.json"),
	}); err == nil {
		t.Fatal("PromoteSuiteCatalog accepted symlink source catalog")
	}
	if _, _, err := PromoteSuiteCatalog(PromoteSuiteCatalogOptions{
		In:                      realCatalogPath,
		Channel:                 ChannelBeta,
		Version:                 "v1.3.0-beta.1",
		PublishedAt:             "2026-12-28T03:00:00Z",
		SourceSomewhereManifest: linkManifest,
		Out:                     filepath.Join(dir, "promoted-src-link.json"),
	}); err == nil {
		t.Fatal("PromoteSuiteCatalog accepted symlink source manifest")
	}

	bigFile := filepath.Join(dir, "big.json")
	if err := os.WriteFile(bigFile, bytes.Repeat([]byte("a"), 128), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularNoFollowBounded(bigFile, 64); err == nil {
		t.Fatal("ReadRegularNoFollowBounded accepted oversized file")
	}
	if _, err := ReadRegularNoFollowBounded(linkCatalog, 4096); err == nil {
		t.Fatal("ReadRegularNoFollowBounded accepted symlink")
	}
}
