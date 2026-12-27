package updater

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

const (
	// SuiteCatalogSchemaVersion is the current SuiteCatalog schema version.
	SuiteCatalogSchemaVersion = 1
	// SuiteCatalogNamespace is the OpenSSH SSHSIG namespace for suite catalogs.
	SuiteCatalogNamespace = "sw-suite-catalog"
)

var (
	suiteComponentIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	suiteOwnerRepoPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)
	// canonicalSuiteComponents documents the first-party suite component identifiers.
	canonicalSuiteComponents = map[string]struct{}{
		"somewhere":          {},
		"somewhere-desktop":  {},
		"plugged-in-desktop": {},
		"plugged-in-agent":   {},
		"io-fabric":          {},
	}
)

// SuiteCatalog is the Schema v1 signed catalog describing a channel cut across the suite.
type SuiteCatalog struct {
	SchemaVersion int                              `json:"schema_version"`
	Channel       string                           `json:"channel"`      // canary | beta | stable
	Version       string                           `json:"version"`      // canonical tag for channel
	PublishedAt   string                           `json:"published_at"` // RFC3339 UTC
	Compatibility SuiteCompatibility               `json:"compatibility"`
	Components    map[string]SuiteComponentRelease `json:"components"`
}

// SuiteCompatibility declares the inclusive protocol version ranges supported by a suite cut.
type SuiteCompatibility struct {
	DaemonAPI        VersionRange `json:"daemon_api"`
	BundleRPC        VersionRange `json:"bundle_rpc"`
	GuestControl     VersionRange `json:"guest_control"`
	SeatWireProtocol VersionRange `json:"seat_wire_protocol"`
}

// SuiteComponentRelease describes one signed component manifest referenced by a suite catalog.
type SuiteComponentRelease struct {
	Version        string `json:"version"`
	Repo           string `json:"repo"` // e.g. "fairly-certain/somewhere"
	Tag            string `json:"tag"`
	ManifestURL    string `json:"manifest_url"`
	ManifestSHA256 string `json:"manifest_sha256"` // 64 lowercase hex
	SignatureURL   string `json:"signature_url,omitempty"`
	MinDaemonAPI   int    `json:"min_daemon_api,omitempty"`
	Required       bool   `json:"required,omitempty"`
}

// VerifiedSuiteCatalog holds a verified suite catalog, its canonical bytes, digest, and signing principal.
type VerifiedSuiteCatalog struct {
	Catalog         SuiteCatalog
	CanonicalBytes  []byte
	Digest          string
	SignerPrincipal string
}

// WriteSuiteCatalogOptions configures suite-channel-<channel>.json generation.
type WriteSuiteCatalogOptions struct {
	Channel           string
	Version           string
	PublishedAt       string
	SomewhereManifest string
	Repo              string
	ManifestURL       string
	SignatureURL      string
	SeatWireProtocol  VersionRange
	Components        map[string]SuiteComponentRelease
	Out               string
}

// PromoteSuiteCatalogOptions configures zero-rebuild suite catalog promotion.
type PromoteSuiteCatalogOptions struct {
	In                        string
	Channel                   string
	Version                   string
	PublishedAt               string
	SourceSomewhereManifest   string
	PromotedSomewhereManifest string
	SomewhereRepo             string
	SomewhereManifestURL      string
	SomewhereSignatureURL     string
	Out                       string
}

// SuiteCatalogFilename returns the canonical filename for a channel's suite catalog.
func SuiteCatalogFilename(channel string) string {
	return "suite-channel-" + channel + ".json"
}

// SuiteCatalogSignatureFilename returns the canonical detached SSHSIG filename for a channel's suite catalog.
func SuiteCatalogSignatureFilename(channel string) string {
	return SuiteCatalogFilename(channel) + ".sig"
}

// DefaultSuiteCompatibility returns the current suite protocol compatibility ranges.
func DefaultSuiteCompatibility() SuiteCompatibility {
	p := DefaultProtocols()
	return SuiteCompatibility{
		DaemonAPI:        p.DaemonAPI,
		BundleRPC:        p.BundleRPC,
		GuestControl:     p.GuestControl,
		SeatWireProtocol: VersionRange{Min: 2, Max: 2},
	}
}

// CanonicalizeSuiteCatalog returns RFC 8785 canonical JSON and its sha256:<hex> digest.
func CanonicalizeSuiteCatalog(raw []byte) ([]byte, string, error) {
	canonical, err := kernel.Canonicalize(raw)
	if err != nil {
		return nil, "", clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", "suite catalog is not valid canonical JSON").WithCause(err)
	}
	digest, err := kernel.DigestOf(canonical)
	if err != nil {
		return nil, "", clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", "cannot digest suite catalog").WithCause(err)
	}
	return canonical, string(digest), nil
}

// ParseSuiteCatalog canonicalizes raw JSON, decodes Schema v1 (ignoring unknown fields for
// N+1 forward compatibility), and strictly validates all fields and compatibility bounds.
func ParseSuiteCatalog(raw []byte) (SuiteCatalog, []byte, string, error) {
	canonical, digest, err := CanonicalizeSuiteCatalog(raw)
	if err != nil {
		return SuiteCatalog{}, nil, "", err
	}
	var catalog SuiteCatalog
	if err := json.Unmarshal(canonical, &catalog); err != nil {
		return SuiteCatalog{}, nil, "", clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", "cannot decode suite catalog").WithCause(err)
	}
	if catalog.SchemaVersion != SuiteCatalogSchemaVersion {
		return SuiteCatalog{}, nil, "", clierror.New(
			"SW_UPDATE_SUITE_CATALOG_VERSION",
			fmt.Sprintf("unsupported suite catalog schema version %d (expected %d)", catalog.SchemaVersion, SuiteCatalogSchemaVersion),
		)
	}
	if err := validateSuiteCatalog(catalog); err != nil {
		return SuiteCatalog{}, nil, "", err
	}
	return catalog, canonical, digest, nil
}

func validateSuiteCatalog(catalog SuiteCatalog) error {
	if err := validateSuiteChannelVersion(catalog.Channel, catalog.Version); err != nil {
		return err
	}
	if err := validateRFC3339UTC(catalog.PublishedAt, "published_at"); err != nil {
		return err
	}
	if err := validateSuiteCompatibility(catalog.Compatibility); err != nil {
		return err
	}
	if len(catalog.Components) == 0 {
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", "suite catalog defines no components")
	}
	if _, ok := catalog.Components["somewhere"]; !ok {
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", "suite catalog must include the \"somewhere\" component")
	}
	for id, comp := range catalog.Components {
		if !isValidSuiteComponentID(id) {
			return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("suite catalog component key %q is invalid", id))
		}
		if err := validateSuiteComponent(id, comp, catalog.Compatibility.DaemonAPI); err != nil {
			return err
		}
	}
	return nil
}

func validateSuiteChannelVersion(channel, ver string) error {
	if ver == "" {
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", "suite catalog version is empty")
	}
	switch channel {
	case ChannelCanary:
		if !version.IsCanaryRelease(ver) {
			return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("canary suite catalog version %q is not a vX.Y.Z-canary.N.COMMIT tag", ver))
		}
	case ChannelBeta:
		if !version.IsBetaRelease(ver) {
			return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("beta suite catalog version %q is not a vX.Y.Z-beta.N tag", ver))
		}
	case ChannelStable:
		if !version.IsStableRelease(ver) {
			return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("stable suite catalog version %q is not a canonical semver tag", ver))
		}
	default:
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("invalid suite catalog channel %q (expected canary, beta, or stable)", channel))
	}
	return nil
}

func validateRFC3339UTC(value, field string) error {
	if value == "" {
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("suite catalog %s is empty", field))
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("suite catalog %s %q is not valid RFC 3339", field, value)).WithCause(err)
	}
	if _, offset := t.Zone(); offset != 0 {
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("suite catalog %s %q must be UTC", field, value))
	}
	return nil
}

func validateSuiteCompatibility(c SuiteCompatibility) error {
	ranges := []struct {
		name string
		r    VersionRange
	}{
		{name: "daemon_api", r: c.DaemonAPI},
		{name: "bundle_rpc", r: c.BundleRPC},
		{name: "guest_control", r: c.GuestControl},
		{name: "seat_wire_protocol", r: c.SeatWireProtocol},
	}
	for _, item := range ranges {
		if item.r.Min < 1 || item.r.Max < item.r.Min {
			return clierror.New(
				"SW_UPDATE_SUITE_CATALOG_INVALID",
				fmt.Sprintf("suite catalog compatibility.%s range [%d, %d] is invalid (require min >= 1 and max >= min)", item.name, item.r.Min, item.r.Max),
			)
		}
	}
	return nil
}

func isValidSuiteComponentID(id string) bool {
	if _, ok := canonicalSuiteComponents[id]; ok {
		return true
	}
	return suiteComponentIDPattern.MatchString(id)
}

func validateSuiteComponent(id string, comp SuiteComponentRelease, daemonAPI VersionRange) error {
	if strings.TrimSpace(comp.Version) == "" {
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("component %q version is empty", id))
	}
	if strings.TrimSpace(comp.Tag) == "" {
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("component %q tag is empty", id))
	}
	if !isValidOwnerRepo(comp.Repo) {
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("component %q repo %q must be owner/repo", id, comp.Repo))
	}
	if err := validateHTTPSURL(comp.ManifestURL, fmt.Sprintf("component %q manifest_url", id)); err != nil {
		return err
	}
	if !isValidSHA256Hex(comp.ManifestSHA256) {
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("component %q manifest_sha256 must be 64 lowercase hex characters", id))
	}
	if comp.SignatureURL != "" {
		if err := validateHTTPSURL(comp.SignatureURL, fmt.Sprintf("component %q signature_url", id)); err != nil {
			return err
		}
	}
	if comp.MinDaemonAPI < 0 {
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("component %q min_daemon_api %d must be non-negative", id, comp.MinDaemonAPI))
	}
	if comp.MinDaemonAPI > daemonAPI.Max {
		return clierror.New(
			"SW_UPDATE_SUITE_CATALOG_INVALID",
			fmt.Sprintf("component %q min_daemon_api %d exceeds compatibility.daemon_api.max %d", id, comp.MinDaemonAPI, daemonAPI.Max),
		)
	}
	return nil
}

func isValidOwnerRepo(repo string) bool {
	if !suiteOwnerRepoPattern.MatchString(repo) {
		return false
	}
	owner, name, ok := strings.Cut(repo, "/")
	if !ok {
		return false
	}
	return !strings.Contains(owner, "..") && !strings.Contains(name, "..")
}

func validateHTTPSURL(raw, label string) error {
	if raw == "" {
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("%s is empty", label))
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("%s contains whitespace or control characters", label))
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("%s %q is not a valid URL", label, raw)).WithCause(err)
	}
	if parsed.Scheme != "https" || parsed.Host == "" {
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("%s %q must use https://", label, raw))
	}
	if parsed.User != nil || parsed.Fragment != "" {
		return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("%s %q must not contain userinfo or fragment", label, raw))
	}
	return nil
}

// EncodeSuiteCatalog encodes c in RFC 8785 canonical JSON.
func EncodeSuiteCatalog(c SuiteCatalog) ([]byte, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", "cannot encode suite catalog").WithCause(err)
	}
	canonical, err := kernel.Canonicalize(raw)
	if err != nil {
		return nil, clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", "cannot canonicalize suite catalog").WithCause(err)
	}
	return canonical, nil
}

// VerifySuiteCatalog parses, canonicalizes, and verifies a suite catalog and its detached
// OpenSSH SSHSIG signature under the sw-suite-catalog namespace.
func VerifySuiteCatalog(catalogRaw, sigRaw []byte, opts VerifyManifestOptions) (VerifiedSuiteCatalog, error) {
	catalog, canonical, digest, err := ParseSuiteCatalog(catalogRaw)
	if err != nil {
		return VerifiedSuiteCatalog{}, err
	}
	if len(sigRaw) == 0 {
		return VerifiedSuiteCatalog{}, clierror.New("SW_UPDATE_SIGNATURE_MISSING", "suite catalog signature is missing")
	}
	parsedSig, err := ParseSSHSig(sigRaw, SuiteCatalogNamespace)
	if err != nil {
		return VerifiedSuiteCatalog{}, err
	}
	now := time.Now
	if opts.Clock != nil {
		now = opts.Clock.Now
	}
	principal, err := verifySignerAndKeyForNamespace(
		canonical,
		parsedSig,
		opts,
		[]string{ReleaseNamespace, SuiteCatalogNamespace},
		SuiteCatalogNamespace,
		now(),
	)
	if err != nil {
		return VerifiedSuiteCatalog{}, err
	}
	return VerifiedSuiteCatalog{
		Catalog:         catalog,
		CanonicalBytes:  canonical,
		Digest:          digest,
		SignerPrincipal: principal,
	}, nil
}

// WriteSuiteCatalog builds a validated Schema v1 SuiteCatalog (optionally deriving the
// "somewhere" component and compatibility ranges from SomewhereManifest) and writes
// RFC 8785 canonical JSON atomically to opts.Out.
func WriteSuiteCatalog(opts WriteSuiteCatalogOptions) (SuiteCatalog, string, error) {
	if opts.Out == "" {
		return SuiteCatalog{}, "", clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", "write-suite-catalog requires --out")
	}
	publishedAt := opts.PublishedAt
	if publishedAt == "" {
		publishedAt = time.Now().UTC().Format(time.RFC3339)
	}
	compat := DefaultSuiteCompatibility()
	if opts.SeatWireProtocol.Min != 0 || opts.SeatWireProtocol.Max != 0 {
		compat.SeatWireProtocol = opts.SeatWireProtocol
	}
	components := make(map[string]SuiteComponentRelease, len(opts.Components)+1)
	for id, comp := range opts.Components {
		components[id] = comp
	}

	if opts.SomewhereManifest != "" {
		manifestRaw, err := readRegularNoFollowBounded(opts.SomewhereManifest, MaxManifestBytes)
		if err != nil {
			return SuiteCatalog{}, "", clierror.New("SW_UPDATE_MANIFEST_MISSING", fmt.Sprintf("cannot read release manifest %s", opts.SomewhereManifest)).WithCause(err)
		}
		manifest, _, _, _, err := ParseReleaseManifest(manifestRaw)
		if err != nil {
			return SuiteCatalog{}, "", err
		}
		manifestSHA := sha256BytesHex(manifestRaw)
		compat.DaemonAPI = manifest.Protocols.DaemonAPI
		compat.BundleRPC = manifest.Protocols.BundleRPC
		compat.GuestControl = manifest.Protocols.GuestControl

		repo := opts.Repo
		if repo == "" {
			repo = "fairly-certain/somewhere"
		}
		tag := opts.Version
		if tag == "" {
			tag = manifest.Version
		}
		baseURL := fmt.Sprintf("https://github.com/%s/releases/download/%s", repo, tag)
		manifestURL := opts.ManifestURL
		if manifestURL == "" {
			manifestURL = baseURL + "/" + ManifestFilename
		}
		signatureURL := opts.SignatureURL
		if signatureURL == "" {
			signatureURL = baseURL + "/" + ManifestSignatureFilename
		}
		components["somewhere"] = SuiteComponentRelease{
			Version:        strings.TrimPrefix(tag, "v"),
			Repo:           repo,
			Tag:            tag,
			ManifestURL:    manifestURL,
			ManifestSHA256: manifestSHA,
			SignatureURL:   signatureURL,
			MinDaemonAPI:   manifest.Protocols.DaemonAPI.Min,
			Required:       true,
		}
	}

	catalog := SuiteCatalog{
		SchemaVersion: SuiteCatalogSchemaVersion,
		Channel:       opts.Channel,
		Version:       opts.Version,
		PublishedAt:   publishedAt,
		Compatibility: compat,
		Components:    components,
	}
	encoded, err := EncodeSuiteCatalog(catalog)
	if err != nil {
		return SuiteCatalog{}, "", err
	}
	parsed, canonical, digest, err := ParseSuiteCatalog(encoded)
	if err != nil {
		return SuiteCatalog{}, "", err
	}
	if err := atomicfile.Write(opts.Out, canonical, 0o644, 0o755); err != nil {
		return SuiteCatalog{}, "", clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot write suite catalog").WithCause(err)
	}
	return parsed, digest, nil
}

// PromoteSuiteCatalog promotes a verified suite catalog from canary -> beta -> stable
// without rebuilding any component. It requires both SourceSomewhereManifest (to bind the
// source suite catalog to the exact source release manifest's channel, version, tag, and
// SHA-256) and PromotedSomewhereManifest (to bind components["somewhere"] to the newly
// promoted manifest), while preserving Compatibility, every companion component entry, and
// any unknown forward-compatible fields bit-for-bit.
func PromoteSuiteCatalog(opts PromoteSuiteCatalogOptions) (SuiteCatalog, string, error) {
	if opts.In == "" || opts.Out == "" || opts.Version == "" || opts.Channel == "" ||
		opts.SourceSomewhereManifest == "" || opts.PromotedSomewhereManifest == "" {
		return SuiteCatalog{}, "", clierror.New(
			"SW_UPDATE_SUITE_PROMOTE_INVALID",
			"promote-suite-catalog requires --in, --channel, --version, --out, --source-manifest, and --somewhere-manifest",
		)
	}
	switch {
	case opts.Channel == ChannelBeta && version.IsBetaRelease(opts.Version):
	case opts.Channel == ChannelStable && version.IsStableRelease(opts.Version):
	case opts.Channel != ChannelBeta && opts.Channel != ChannelStable:
		return SuiteCatalog{}, "", clierror.New("SW_UPDATE_SUITE_PROMOTE_INVALID", fmt.Sprintf("a suite catalog is promoted to beta or stable, not %q", opts.Channel))
	default:
		return SuiteCatalog{}, "", clierror.New("SW_UPDATE_SUITE_PROMOTE_INVALID", fmt.Sprintf("version %q is not a %s release version", opts.Version, opts.Channel))
	}
	publishedAt := opts.PublishedAt
	if publishedAt == "" {
		publishedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if err := validateRFC3339UTC(publishedAt, "published_at"); err != nil {
		return SuiteCatalog{}, "", err
	}

	raw, err := readRegularNoFollowBounded(opts.In, MaxManifestBytes)
	if err != nil {
		return SuiteCatalog{}, "", clierror.New("SW_UPDATE_SUITE_CATALOG_MISSING", fmt.Sprintf("cannot read source suite catalog %s", opts.In)).WithCause(err)
	}
	source, canonicalSource, _, err := ParseSuiteCatalog(raw)
	if err != nil {
		return SuiteCatalog{}, "", err
	}
	if rank(source.Channel) >= rank(opts.Channel) || rank(source.Channel) < rank(ChannelCanary) {
		return SuiteCatalog{}, "", clierror.New(
			"SW_UPDATE_SUITE_PROMOTE_INVALID",
			fmt.Sprintf("a %s suite catalog cannot be promoted to %s", source.Channel, opts.Channel),
		).WithHint("Promote a canary catalog to beta or stable, or a beta catalog to stable.")
	}

	srcManifestRaw, err := readRegularNoFollowBounded(opts.SourceSomewhereManifest, MaxManifestBytes)
	if err != nil {
		return SuiteCatalog{}, "", clierror.New("SW_UPDATE_MANIFEST_MISSING", fmt.Sprintf("cannot read source release manifest %s", opts.SourceSomewhereManifest)).WithCause(err)
	}
	srcManifest, _, _, _, err := ParseReleaseManifest(srcManifestRaw)
	if err != nil {
		return SuiteCatalog{}, "", err
	}
	if source.Channel != srcManifest.Channel {
		return SuiteCatalog{}, "", clierror.New(
			"SW_UPDATE_SUITE_PROMOTE_INVALID",
			fmt.Sprintf("source suite catalog channel %q does not match source release manifest channel %q", source.Channel, srcManifest.Channel),
		)
	}
	if source.Version != srcManifest.Version {
		return SuiteCatalog{}, "", clierror.New(
			"SW_UPDATE_SUITE_PROMOTE_INVALID",
			fmt.Sprintf("source suite catalog version %q does not match source release manifest version %q", source.Version, srcManifest.Version),
		)
	}
	srcSomewhere := source.Components["somewhere"]
	if srcSomewhere.Tag != srcManifest.Version {
		return SuiteCatalog{}, "", clierror.New(
			"SW_UPDATE_SUITE_PROMOTE_INVALID",
			fmt.Sprintf("source suite catalog somewhere tag %q does not match source release manifest version %q", srcSomewhere.Tag, srcManifest.Version),
		)
	}
	srcManifestSHA := sha256BytesHex(srcManifestRaw)
	if srcSomewhere.ManifestSHA256 != srcManifestSHA {
		return SuiteCatalog{}, "", clierror.New(
			"SW_UPDATE_CHECKSUM_MISMATCH",
			fmt.Sprintf("source suite catalog somewhere manifest_sha256 %s does not match source release manifest SHA-256 %s", srcSomewhere.ManifestSHA256, srcManifestSHA),
		)
	}

	decoder := json.NewDecoder(bytes.NewReader(canonicalSource))
	decoder.UseNumber()
	var generic map[string]any
	if err := decoder.Decode(&generic); err != nil {
		return SuiteCatalog{}, "", clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", "cannot decode source suite catalog").WithCause(err)
	}
	generic["channel"] = opts.Channel
	generic["version"] = opts.Version
	generic["published_at"] = publishedAt

	promotedManifestRaw, err := readRegularNoFollowBounded(opts.PromotedSomewhereManifest, MaxManifestBytes)
	if err != nil {
		return SuiteCatalog{}, "", clierror.New("SW_UPDATE_MANIFEST_MISSING", fmt.Sprintf("cannot read promoted release manifest %s", opts.PromotedSomewhereManifest)).WithCause(err)
	}
	promotedManifest, _, _, _, err := ParseReleaseManifest(promotedManifestRaw)
	if err != nil {
		return SuiteCatalog{}, "", err
	}
	if promotedManifest.Channel != opts.Channel || promotedManifest.Version != opts.Version {
		return SuiteCatalog{}, "", clierror.New(
			"SW_UPDATE_SUITE_PROMOTE_INVALID",
			fmt.Sprintf("promoted release manifest (%s/%s) does not match target (%s/%s)", promotedManifest.Channel, promotedManifest.Version, opts.Channel, opts.Version),
		)
	}
	promotedManifestSHA := sha256BytesHex(promotedManifestRaw)
	compsMap, ok := generic["components"].(map[string]any)
	if !ok {
		return SuiteCatalog{}, "", clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", "suite catalog components is not an object")
	}
	swMap, ok := compsMap["somewhere"].(map[string]any)
	if !ok {
		return SuiteCatalog{}, "", clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", "suite catalog somewhere component is not an object")
	}
	repo := opts.SomewhereRepo
	if repo == "" {
		repo = source.Components["somewhere"].Repo
	}
	baseURL := fmt.Sprintf("https://github.com/%s/releases/download/%s", repo, opts.Version)
	manifestURL := opts.SomewhereManifestURL
	if manifestURL == "" {
		manifestURL = baseURL + "/" + ManifestFilename
	}
	signatureURL := opts.SomewhereSignatureURL
	if signatureURL == "" {
		signatureURL = baseURL + "/" + ManifestSignatureFilename
	}
	swMap["version"] = strings.TrimPrefix(opts.Version, "v")
	swMap["tag"] = opts.Version
	swMap["repo"] = repo
	swMap["manifest_url"] = manifestURL
	swMap["signature_url"] = signatureURL
	swMap["manifest_sha256"] = promotedManifestSHA

	promotedRaw, err := json.Marshal(generic)
	if err != nil {
		return SuiteCatalog{}, "", clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", "cannot encode promoted suite catalog").WithCause(err)
	}
	promoted, canonical, digest, err := ParseSuiteCatalog(promotedRaw)
	if err != nil {
		return SuiteCatalog{}, "", err
	}
	if err := atomicfile.Write(opts.Out, canonical, 0o644, 0o755); err != nil {
		return SuiteCatalog{}, "", clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot write promoted suite catalog").WithCause(err)
	}
	return promoted, digest, nil
}
