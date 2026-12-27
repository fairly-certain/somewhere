package updater

import (
	"bytes"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"golang.org/x/crypto/ssh"
)

// Clock abstracts wall-clock time and timers for deterministic verification and health gates.
type Clock interface {
	Now() time.Time
	After(time.Duration) <-chan time.Time
}

//go:embed official_trust_roots.json
var officialTrustRootsJSON []byte

// TrustRootsConfig defines the embedded or test-injected release trust roots and rotation policy.
type TrustRootsConfig struct {
	SchemaVersion       int               `json:"schema_version" yaml:"schema_version"`
	Namespace           string            `json:"namespace" yaml:"namespace"`
	SupportedAlgorithms []string          `json:"supported_algorithms,omitempty" yaml:"supported_algorithms,omitempty"`
	RotationPolicy      RotationPolicy    `json:"rotation_policy" yaml:"rotation_policy"`
	Signers             []TrustRootSigner `json:"signers" yaml:"signers"`
}

// RotationPolicy defines overlap and revocation rules for release signing keys.
type RotationPolicy struct {
	MinOverlapDays      int      `json:"min_overlap_days" yaml:"min_overlap_days"`
	RevokedKeyIDs       []string `json:"revoked_key_ids" yaml:"revoked_key_ids"`
	RevokedFingerprints []string `json:"revoked_fingerprints,omitempty" yaml:"revoked_fingerprints,omitempty"`
}

// TrustRootSigner represents one key entry in official_trust_roots.json.
type TrustRootSigner struct {
	KeyID         string `json:"key_id" yaml:"key_id"`
	Principal     string `json:"principal" yaml:"principal"`
	Algorithm     string `json:"algorithm,omitempty" yaml:"algorithm,omitempty"`
	Status        string `json:"status" yaml:"status"` // "active" | "rotating" | "revoked"
	ValidFrom     string `json:"valid_from" yaml:"valid_from"`
	ValidUntil    string `json:"valid_until" yaml:"valid_until"`
	NotBefore     string `json:"not_before,omitempty" yaml:"not_before,omitempty"`
	NotAfter      string `json:"not_after,omitempty" yaml:"not_after,omitempty"`
	AllowedSigner string `json:"allowed_signer" yaml:"allowed_signer"`
}

// AllowedSigner is one parsed OpenSSH allowed_signers entry.
type AllowedSigner struct {
	Principals []string      `json:"principals" yaml:"principals"`
	Key        ssh.PublicKey `json:"-" yaml:"-"`
}

// VerifiedManifest holds the verified manifest, canonical bytes, digest, and signing principal.
type VerifiedManifest struct {
	Manifest        ReleaseManifest
	CanonicalBytes  []byte
	Digest          string
	Digest12        string
	SignerPrincipal string
	DevSigned       bool
}

// EmbeddedTrustRoots returns the parsed official_trust_roots.json embedded into the binary.
func EmbeddedTrustRoots() (TrustRootsConfig, error) {
	var cfg TrustRootsConfig
	if err := json.Unmarshal(officialTrustRootsJSON, &cfg); err != nil {
		return TrustRootsConfig{}, clierror.New("SW_UPDATE_TRUST_ROOTS_UNCONFIGURED", "cannot parse embedded trust roots").WithCause(err)
	}
	return cfg, nil
}

// DefaultOperatorSignersPath returns ~/.config/somewhere/release-signers.
func DefaultOperatorSignersPath(home string) string {
	return filepath.Join(home, ".config", "somewhere", "release-signers")
}

// ParseAllowedSigners parses OpenSSH allowed_signers text for namespace, matching
// daemon/extensions/src/signature.rs: blank/# lines ignored, cert-authority rejected,
// and if namespaces="..." is present it must contain namespace.
func ParseAllowedSigners(text, namespace string) []AllowedSigner {
	var signers []AllowedSigner
	for _, rawLine := range strings.Split(text, "\n") {
		if parsed, ok := parseAllowedSignerLine(rawLine, namespace); ok {
			signers = append(signers, parsed)
		}
	}
	return signers
}

func parseAllowedSignerLine(rawLine, namespace string) (AllowedSigner, bool) {
	line := strings.TrimSpace(rawLine)
	if line == "" || strings.HasPrefix(line, "#") {
		return AllowedSigner{}, false
	}
	principalsField, rest, ok := splitOnceWhitespace(line)
	if !ok {
		return AllowedSigner{}, false
	}
	rest = strings.TrimLeftFunc(rest, unicode.IsSpace)
	if !strings.HasPrefix(rest, "ssh-") && !strings.HasPrefix(rest, "ecdsa-") && !strings.HasPrefix(rest, "sk-") && !strings.HasPrefix(rest, "ml-dsa-") {
		options, after, ok := splitAllowedSignerOptions(rest)
		if !ok {
			return AllowedSigner{}, false
		}
		for _, opt := range options {
			name, value, _ := strings.Cut(opt, "=")
			switch strings.ToLower(name) {
			case "cert-authority":
				return AllowedSigner{}, false
			case "namespaces":
				trimmed := strings.Trim(value, `"`)
				matched := false
				for _, ns := range strings.Split(trimmed, ",") {
					if strings.TrimSpace(ns) == namespace {
						matched = true
						break
					}
				}
				if !matched {
					return AllowedSigner{}, false
				}
			}
		}
		rest = after
	}
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rest))
	if err != nil {
		return AllowedSigner{}, false
	}
	var principals []string
	for _, p := range strings.Split(principalsField, ",") {
		if p != "" {
			principals = append(principals, p)
		}
	}
	if len(principals) == 0 {
		return AllowedSigner{}, false
	}
	return AllowedSigner{Principals: principals, Key: pubKey}, true
}

func splitOnceWhitespace(s string) (string, string, bool) {
	idx := strings.IndexFunc(s, unicode.IsSpace)
	if idx < 0 {
		return "", "", false
	}
	return s[:idx], s[idx:], true
}

func splitAllowedSignerOptions(text string) ([]string, string, bool) {
	var options []string
	var current strings.Builder
	quoted := false
	for i, r := range text {
		switch {
		case r == '"':
			quoted = !quoted
			current.WriteRune(r)
		case r == ',' && !quoted:
			options = append(options, current.String())
			current.Reset()
		case unicode.IsSpace(r) && !quoted:
			options = append(options, current.String())
			return options, strings.TrimLeftFunc(text[i:], unicode.IsSpace), true
		default:
			current.WriteRune(r)
		}
	}
	return nil, "", false
}

// VerifySignedManifest parses, canonicalizes, and verifies release-manifest.json and release-manifest.sig.
func VerifySignedManifest(manifestRaw, sigRaw []byte, opts VerifyManifestOptions) (VerifiedManifest, error) {
	manifest, canonical, digest, digest12, err := ParseReleaseManifest(manifestRaw)
	if err != nil {
		return VerifiedManifest{}, err
	}
	if len(sigRaw) == 0 {
		return VerifiedManifest{}, clierror.New("SW_UPDATE_SIGNATURE_MISSING", "release manifest signature is missing")
	}
	parsedSig, err := ParseSSHSigAnyNamespace(sigRaw)
	if err != nil {
		return VerifiedManifest{}, err
	}
	now := time.Now
	if opts.Clock != nil {
		now = opts.Clock.Now
	}

	switch parsedSig.Namespace {
	case ReleaseNamespace:
		// AllowDevSigners is NEVER consulted for sw-release signatures.
		principal, err := verifySignerAndKey(canonical, parsedSig, opts, now())
		if err != nil {
			return VerifiedManifest{}, err
		}
		return VerifiedManifest{
			Manifest:        manifest,
			CanonicalBytes:  canonical,
			Digest:          digest,
			Digest12:        digest12,
			SignerPrincipal: principal,
			DevSigned:       false,
		}, nil
	case DevReleaseNamespace:
		principal, err := verifyDevSigner(manifest, canonical, parsedSig, opts.AllowDevSigners)
		if err != nil {
			return VerifiedManifest{}, err
		}
		return VerifiedManifest{
			Manifest:        manifest,
			CanonicalBytes:  canonical,
			Digest:          digest,
			Digest12:        digest12,
			SignerPrincipal: principal,
			DevSigned:       true,
		}, nil
	default:
		return VerifiedManifest{}, clierror.New(
			"SW_UPDATE_SIGNATURE_NAMESPACE",
			fmt.Sprintf("release signature namespace %q does not match %q or %q", parsedSig.Namespace, ReleaseNamespace, DevReleaseNamespace),
		)
	}
}

func verifyDevSigner(manifest ReleaseManifest, canonical []byte, parsedSig *ParsedSSHSig, allowList []string) (string, error) {
	if len(allowList) == 0 {
		return "", clierror.New(
			"SW_UPDATE_DEV_SIGNER_NOT_ALLOWED",
			"dev-signed release manifests are rejected because updates.allow_dev_signers is empty",
		).WithHint("Add the dev signer fingerprint under [updates] allow_dev_signers in ~/.config/somewhere/config.toml to opt in")
	}
	for _, allowed := range allowList {
		if err := ValidateDevSignerFingerprint(allowed); err != nil {
			return "", err
		}
	}
	if manifest.Channel != ChannelLocal {
		return "", clierror.New(
			"SW_UPDATE_DEV_SIGNER_CHANNEL_INVALID",
			fmt.Sprintf("dev-signed manifest cannot claim channel %q (only %q is allowed)", manifest.Channel, ChannelLocal),
		)
	}
	gotFP := ssh.FingerprintSHA256(parsedSig.PublicKey)
	matched := 0
	for _, allowed := range allowList {
		matched |= subtle.ConstantTimeCompare([]byte(gotFP), []byte(allowed))
	}
	if matched != 1 {
		return "", clierror.New(
			"SW_UPDATE_SIGNER_UNKNOWN",
			fmt.Sprintf("dev signing key %s is not listed in updates.allow_dev_signers", gotFP),
		).WithHint(fmt.Sprintf("Add %q to allow_dev_signers under [updates] in ~/.config/somewhere/config.toml to trust this dev signer", gotFP))
	}
	if parsedSig.Namespace != DevReleaseNamespace {
		return "", clierror.New(
			"SW_UPDATE_SIGNATURE_NAMESPACE",
			fmt.Sprintf("release signature namespace %q does not match %q", parsedSig.Namespace, DevReleaseNamespace),
		)
	}
	if err := parsedSig.Verify(canonical, parsedSig.PublicKey); err != nil {
		return "", err
	}
	return "dev:" + gotFP, nil
}

// VerifyManifestOptions configures trust roots and clock for manifest verification.
type VerifyManifestOptions struct {
	HomeDir         string
	SignersPath     string
	TrustRoots      *TrustRootsConfig
	AllowDevSigners []string
	Clock           Clock
}

type evaluatedSigner struct {
	principal string
	key       ssh.PublicKey
	revoked   bool
	expired   bool
	reason    string
}

func verifySignerAndKey(canonical []byte, parsedSig *ParsedSSHSig, opts VerifyManifestOptions, now time.Time) (string, error) {
	return verifySignerAndKeyForNamespace(canonical, parsedSig, opts, []string{ReleaseNamespace}, ReleaseNamespace, now)
}

func verifySignerAndKeyForNamespace(canonical []byte, parsedSig *ParsedSSHSig, opts VerifyManifestOptions, allowedRootNamespaces []string, operatorNamespace string, now time.Time) (string, error) {
	candidates, configuredCount, err := loadEvaluatedSignersForNamespace(opts, allowedRootNamespaces, operatorNamespace, now)
	if err != nil {
		return "", err
	}
	sigKeyBytes := parsedSig.PublicKey.Marshal()
	var matched *evaluatedSigner
	for i := range candidates {
		if !bytes.Equal(candidates[i].key.Marshal(), sigKeyBytes) {
			continue
		}
		// Revocation always dominates: never allow an earlier active entry to shadow a later revocation.
		if candidates[i].revoked {
			return "", clierror.New("SW_UPDATE_SIGNER_REVOKED", fmt.Sprintf("release signing key for %s has been revoked: %s", candidates[i].principal, candidates[i].reason))
		}
		if matched == nil || (matched.expired && !candidates[i].expired) {
			matched = &candidates[i]
		}
	}
	if matched == nil {
		if configuredCount == 0 {
			return "", clierror.New("SW_UPDATE_TRUST_ROOTS_UNCONFIGURED", "no release signing trust roots are configured").
				WithHint("Configure release signers in ~/.config/somewhere/release-signers or pass --signers")
		}
		return "", clierror.New("SW_UPDATE_SIGNER_UNKNOWN", "release manifest was signed by an untrusted key")
	}
	if matched.expired {
		return "", clierror.New("SW_UPDATE_SIGNER_EXPIRED", fmt.Sprintf("release signing key for %s is outside its validity window: %s", matched.principal, matched.reason))
	}
	if err := parsedSig.Verify(canonical, matched.key); err != nil {
		return "", err
	}
	return matched.principal, nil
}

func loadEvaluatedSigners(opts VerifyManifestOptions, now time.Time) ([]evaluatedSigner, int, error) {
	return loadEvaluatedSignersForNamespace(opts, []string{ReleaseNamespace}, ReleaseNamespace, now)
}

func loadEvaluatedSignersForNamespace(opts VerifyManifestOptions, allowedRootNamespaces []string, operatorNamespace string, now time.Time) ([]evaluatedSigner, int, error) {
	var roots TrustRootsConfig
	if opts.TrustRoots != nil {
		roots = *opts.TrustRoots
	} else {
		embedded, err := EmbeddedTrustRoots()
		if err != nil {
			return nil, 0, err
		}
		roots = embedded
	}

	if roots.SchemaVersion != 1 {
		return nil, 0, clierror.New(
			"SW_UPDATE_TRUST_ROOTS_INVALID",
			fmt.Sprintf("unsupported trust_roots schema_version %d (expected 1)", roots.SchemaVersion),
		)
	}
	if !slices.Contains(allowedRootNamespaces, roots.Namespace) {
		return nil, 0, clierror.New(
			"SW_UPDATE_TRUST_ROOTS_INVALID",
			fmt.Sprintf("trust_roots namespace %q does not match %s", roots.Namespace, strings.Join(allowedRootNamespaces, " or ")),
		)
	}
	for _, fp := range roots.RotationPolicy.RevokedFingerprints {
		if err := ValidateDevSignerFingerprint(fp); err != nil {
			return nil, 0, clierror.New(
				"SW_UPDATE_TRUST_ROOTS_INVALID",
				fmt.Sprintf("invalid revoked_fingerprints entry %q: %s", fp, err.Error()),
			).WithCause(err)
		}
	}

	var candidates []evaluatedSigner
	configuredCount := 0

	for _, entry := range roots.Signers {
		if entry.Algorithm != "" && len(roots.SupportedAlgorithms) > 0 && !slices.Contains(roots.SupportedAlgorithms, entry.Algorithm) {
			return nil, 0, clierror.New(
				"SW_UPDATE_TRUST_ROOTS_INVALID",
				fmt.Sprintf("trust root %q declares unsupported algorithm %q", entry.KeyID, entry.Algorithm),
			)
		}
		fromRaw, untilRaw, err := resolveSignerWindow(entry)
		if err != nil {
			return nil, 0, err
		}
		parsed := ParseAllowedSigners(entry.AllowedSigner, roots.Namespace)
		if len(parsed) == 0 {
			if strings.TrimSpace(entry.AllowedSigner) != "" {
				return nil, 0, clierror.New(
					"SW_UPDATE_TRUST_ROOTS_INVALID",
					fmt.Sprintf("trust root %q has unparseable or out-of-namespace allowed_signer", entry.KeyID),
				)
			}
			continue
		}
		if len(parsed) != 1 {
			return nil, 0, clierror.New(
				"SW_UPDATE_TRUST_ROOTS_INVALID",
				fmt.Sprintf("trust root %q must declare exactly one allowed_signer entry (got %d)", entry.KeyID, len(parsed)),
			)
		}
		keyAlg := parsed[0].Key.Type()
		if entry.Algorithm != "" && entry.Algorithm != keyAlg {
			return nil, 0, clierror.New(
				"SW_UPDATE_TRUST_ROOTS_INVALID",
				fmt.Sprintf("trust root %q declares algorithm %q but key type is %q", entry.KeyID, entry.Algorithm, keyAlg),
			)
		}
		if len(roots.SupportedAlgorithms) > 0 && !slices.Contains(roots.SupportedAlgorithms, keyAlg) {
			return nil, 0, clierror.New(
				"SW_UPDATE_TRUST_ROOTS_INVALID",
				fmt.Sprintf("trust root %q key algorithm %q is not in supported_algorithms", entry.KeyID, keyAlg),
			)
		}
		configuredCount++
		principal := entry.Principal
		if principal == "" {
			principal = parsed[0].Principals[0]
		}
		keyFP := ssh.FingerprintSHA256(parsed[0].Key)
		revokedByFP := slices.Contains(roots.RotationPolicy.RevokedFingerprints, keyFP)
		revoked := entry.Status == "revoked" || slices.Contains(roots.RotationPolicy.RevokedKeyIDs, entry.KeyID) || revokedByFP
		reason := ""
		if revoked {
			if revokedByFP {
				reason = fmt.Sprintf("fingerprint %s is revoked", keyFP)
			} else {
				reason = fmt.Sprintf("key_id %s status=%s", entry.KeyID, entry.Status)
			}
		}
		expired := false
		if !revoked {
			exp, expReason := signerOutsideWindow(fromRaw, untilRaw, now)
			expired = exp
			reason = expReason
		}
		candidates = append(candidates, evaluatedSigner{
			principal: principal,
			key:       parsed[0].Key,
			revoked:   revoked,
			expired:   expired,
			reason:    reason,
		})
	}

	signersPath := opts.SignersPath
	explicitSigners := signersPath != ""
	if !explicitSigners && opts.HomeDir != "" {
		signersPath = DefaultOperatorSignersPath(opts.HomeDir)
	}
	if signersPath != "" {
		data, err := os.ReadFile(filepath.Clean(signersPath)) // #nosec G304 -- operator signers file path.
		if err != nil {
			if explicitSigners || !errors.Is(err, os.ErrNotExist) {
				return nil, 0, clierror.New("SW_UPDATE_TRUST_ROOTS_UNCONFIGURED", fmt.Sprintf("cannot read release signers file %s", signersPath)).WithCause(err)
			}
		} else {
			for _, parsed := range ParseAllowedSigners(string(data), operatorNamespace) {
				if len(roots.SupportedAlgorithms) > 0 && !slices.Contains(roots.SupportedAlgorithms, parsed.Key.Type()) {
					return nil, 0, clierror.New(
						"SW_UPDATE_TRUST_ROOTS_INVALID",
						fmt.Sprintf("operator signer key algorithm %q in %s is not in supported_algorithms", parsed.Key.Type(), signersPath),
					)
				}
				keyFP := ssh.FingerprintSHA256(parsed.Key)
				revokedByFP := slices.Contains(roots.RotationPolicy.RevokedFingerprints, keyFP)
				reason := ""
				if revokedByFP {
					reason = fmt.Sprintf("fingerprint %s is revoked", keyFP)
				}
				configuredCount++
				candidates = append(candidates, evaluatedSigner{
					principal: parsed.Principals[0],
					key:       parsed.Key,
					revoked:   revokedByFP,
					reason:    reason,
				})
			}
		}
	}

	return candidates, configuredCount, nil
}

func resolveSignerWindow(entry TrustRootSigner) (fromRaw, untilRaw string, err error) {
	if entry.ValidFrom != "" && entry.NotBefore != "" && entry.ValidFrom != entry.NotBefore {
		return "", "", clierror.New(
			"SW_UPDATE_TRUST_ROOTS_INVALID",
			fmt.Sprintf("trust root %q has conflicting valid_from %q and not_before %q", entry.KeyID, entry.ValidFrom, entry.NotBefore),
		)
	}
	if entry.ValidUntil != "" && entry.NotAfter != "" && entry.ValidUntil != entry.NotAfter {
		return "", "", clierror.New(
			"SW_UPDATE_TRUST_ROOTS_INVALID",
			fmt.Sprintf("trust root %q has conflicting valid_until %q and not_after %q", entry.KeyID, entry.ValidUntil, entry.NotAfter),
		)
	}
	fromRaw = entry.ValidFrom
	if fromRaw == "" {
		fromRaw = entry.NotBefore
	}
	untilRaw = entry.ValidUntil
	if untilRaw == "" {
		untilRaw = entry.NotAfter
	}
	return fromRaw, untilRaw, nil
}

func signerOutsideWindow(validFromRaw, validUntilRaw string, now time.Time) (bool, string) {
	if validFromRaw != "" {
		validFrom, err := time.Parse(time.RFC3339, validFromRaw)
		if err != nil {
			return true, fmt.Sprintf("invalid valid_from %q", validFromRaw)
		}
		if now.Before(validFrom) {
			return true, fmt.Sprintf("not valid until %s", validFrom.UTC().Format(time.RFC3339))
		}
	}
	if validUntilRaw != "" {
		validUntil, err := time.Parse(time.RFC3339, validUntilRaw)
		if err != nil {
			return true, fmt.Sprintf("invalid valid_until %q", validUntilRaw)
		}
		if now.After(validUntil) {
			return true, fmt.Sprintf("expired at %s", validUntil.UTC().Format(time.RFC3339))
		}
	}
	return false, ""
}
