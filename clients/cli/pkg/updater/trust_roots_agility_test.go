package updater

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestEmbeddedTrustRootsDeclaresAlgorithmAndRejectsMismatch(t *testing.T) {
	roots, err := EmbeddedTrustRoots()
	if err != nil {
		t.Fatalf("EmbeddedTrustRoots: %v", err)
	}
	if len(roots.SupportedAlgorithms) == 0 || roots.SupportedAlgorithms[0] != "ssh-ed25519" {
		t.Fatalf("expected supported_algorithms to list ssh-ed25519, got %v", roots.SupportedAlgorithms)
	}
	if len(roots.Signers) == 0 || roots.Signers[0].Algorithm != "ssh-ed25519" {
		t.Fatalf("expected Epoch-0 signer algorithm ssh-ed25519, got %+v", roots.Signers)
	}

	// Declared algorithm outside supported_algorithms must fail closed.
	unsupportedDeclared := roots
	unsupportedDeclared.Signers = append([]TrustRootSigner(nil), roots.Signers...)
	unsupportedDeclared.Signers[0].Algorithm = "ml-dsa-65"
	_, _, err = loadEvaluatedSigners(VerifyManifestOptions{TrustRoots: &unsupportedDeclared}, time.Now())
	if err == nil || !strings.Contains(err.Error(), "declares unsupported algorithm") {
		t.Fatalf("expected unsupported declared algorithm rejection, got %v", err)
	}

	// Declared algorithm allowed by supported_algorithms but mismatched with key type must fail closed.
	badAlg := roots
	badAlg.SupportedAlgorithms = []string{"ssh-ed25519", "ml-dsa-65"}
	badAlg.Signers = append([]TrustRootSigner(nil), roots.Signers...)
	badAlg.Signers[0].Algorithm = "ml-dsa-65"
	_, _, err = loadEvaluatedSigners(VerifyManifestOptions{TrustRoots: &badAlg}, time.Now())
	if err == nil || !strings.Contains(err.Error(), "declares algorithm") {
		t.Fatalf("expected algorithm mismatch rejection, got %v", err)
	}

	// Key algorithm outside supported_algorithms must fail closed even when entry.Algorithm is omitted.
	disallowed := roots
	disallowed.SupportedAlgorithms = []string{"ml-dsa-65"}
	disallowed.Signers = append([]TrustRootSigner(nil), roots.Signers...)
	disallowed.Signers[0].Algorithm = ""
	_, _, err = loadEvaluatedSigners(VerifyManifestOptions{TrustRoots: &disallowed}, time.Now())
	if err == nil || !strings.Contains(err.Error(), "supported_algorithms") {
		t.Fatalf("expected supported_algorithms rejection, got %v", err)
	}

	// Unsupported schema_version must fail closed.
	badSchema := roots
	badSchema.SchemaVersion = 2
	_, _, err = loadEvaluatedSigners(VerifyManifestOptions{TrustRoots: &badSchema}, time.Now())
	if err == nil || !strings.Contains(err.Error(), "schema_version") {
		t.Fatalf("expected schema_version rejection, got %v", err)
	}

	// Unparseable allowed_signer must fail closed instead of silently skipping.
	badLine := roots
	badLine.Signers = append([]TrustRootSigner(nil), roots.Signers...)
	badLine.Signers[0].AllowedSigner = "release@fairlycertain.dev garbage-not-a-key"
	_, _, err = loadEvaluatedSigners(VerifyManifestOptions{TrustRoots: &badLine}, time.Now())
	if err == nil || !strings.Contains(err.Error(), "unparseable") {
		t.Fatalf("expected unparseable allowed_signer rejection, got %v", err)
	}
}

func TestDuplicateKeyRevocationDominatesActiveEntry(t *testing.T) {
	signer := newTestSigner(t, "release@fairlycertain.dev")
	line := fmt.Sprintf(`release@fairlycertain.dev namespaces="%s" %s`, ReleaseNamespace, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.pub))))

	roots := TrustRootsConfig{
		SchemaVersion:       1,
		Namespace:           ReleaseNamespace,
		SupportedAlgorithms: []string{"ssh-ed25519"},
		Signers: []TrustRootSigner{
			{
				KeyID:         "active-copy",
				Principal:     "release@fairlycertain.dev",
				Algorithm:     "ssh-ed25519",
				Status:        "active",
				AllowedSigner: line,
			},
			{
				KeyID:         "revoked-copy",
				Principal:     "release@fairlycertain.dev",
				Algorithm:     "ssh-ed25519",
				Status:        "revoked",
				AllowedSigner: line,
			},
		},
	}

	canonical := []byte(`{"schema_version":1,"version":"0.0.1-test"}`)
	sigPEM := signer.signSSHSIG(t, canonical, ReleaseNamespace, "sha512")
	parsedSig, err := ParseSSHSig(sigPEM, ReleaseNamespace)
	if err != nil {
		t.Fatalf("ParseSSHSig: %v", err)
	}
	_, err = verifySignerAndKey(canonical, parsedSig, VerifyManifestOptions{TrustRoots: &roots}, time.Now())
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected revoked key rejection despite earlier active duplicate, got %v", err)
	}
}
