package cli

import (
	"bufio"
	"bytes"
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

var (
	fleetHostPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	machineNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

const machineStuckThreshold = 5 * time.Minute

func validFleetHost(name string) bool { return fleetHostPattern.MatchString(name) }

func validateMachineName(name string) error {
	if !machineNamePattern.MatchString(name) {
		return clierror.New("SW_MACHINE_NAME_INVALID", "machine name must use lowercase letters, digits, and internal hyphens")
	}
	return nil
}

func stuckMachineWarning(_ string, stuck []string) string {
	if len(stuck) == 0 {
		return ""
	}
	return fmt.Sprintf("%d machine(s) stuck in a transitional state for over %s (%s); the state never resolves on its own: restart the machine provider",
		len(stuck), machineStuckThreshold, strings.Join(stuck, ", "))
}

func knownBackendNames() []string { return []string{backendApple, backendFirecracker} }

func validBackendName(name string) bool {
	switch strings.TrimSpace(name) {
	case "", backendApple, backendFirecracker:
		return true
	}
	return false
}

func unsupportedBackendError(name string) error {
	return clierror.New("SW_BACKEND_UNSUPPORTED", fmt.Sprintf("backend %q is not implemented in this Somewhere build", name))
}

func invalidBackendError(name string) error {
	return clierror.New("SW_BACKEND_INVALID", fmt.Sprintf("unknown backend %q", name)).
		WithHint("Valid backends: " + strings.Join(knownBackendNames(), ", "))
}

var openEditorAliases = map[string]string{
	"code":               "code",
	"vscode":             "code",
	"visual-studio-code": "code",
	"zed":                "zed",
	"z":                  "zed",
	"cursor":             "cursor",
	"idea":               "idea",
	"intellij":           "idea",
	"webstorm":           "webstorm",
	"pycharm":            "pycharm",
	"goland":             "goland",
	"rider":              "rider",
	"clion":              "clion",
	"datagrip":           "datagrip",
	"dataspell":          "dataspell",
	"rubymine":           "rubymine",
	"rustrover":          "rustrover",
	"phpstorm":           "phpstorm",
	"aqua":               "aqua",
	"fleet":              "fleet",
	"android-studio":     "android-studio",
	"studio":             "android-studio",
	"writerside":         "writerside",
}

func openEditorNames() []string {
	return []string{"code", "zed", "cursor", "idea", "webstorm", "pycharm", "goland", "rider", "clion", "datagrip", "dataspell", "rubymine", "rustrover", "phpstorm", "aqua", "fleet", "android-studio", "writerside"}
}

func openActionNames() []string { return []string{"editor", "terminal", "copy"} }

func canonicalOpenAction(value string) (string, error) {
	action := strings.ToLower(strings.TrimSpace(value))
	if action == "" {
		action = "editor"
	}
	if slices.Contains(openActionNames(), action) {
		return action, nil
	}
	return "", clierror.New("SW_OPEN_ACTION_INVALID", fmt.Sprintf("unsupported action %q; expected one of: %s", value, strings.Join(openActionNames(), ", ")))
}

func canonicalOpenEditor(value string) (string, error) {
	key := strings.ToLower(strings.TrimSpace(value))
	canonical, ok := openEditorAliases[key]
	if !ok {
		return "", clierror.New("SW_EDITOR_INVALID", fmt.Sprintf("unsupported editor %q; expected one of: %s", value, strings.Join(openEditorNames(), ", ")))
	}
	return canonical, nil
}

type repoManifestEntry struct {
	Path       string
	GitLabPath string
	SeedPath   string
}

type repoManifest struct {
	entries []repoManifestEntry
}

var embeddedRepoManifest = func() []byte { return assets.RepositoryManifest }

func loadEmbeddedRepoManifest() (repoManifest, error) {
	entries := make([]repoManifestEntry, 0)
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(bytes.NewReader(embeddedRepoManifest()))
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return repoManifest{}, clierror.New("SW_REPOSITORY_MANIFEST_INVALID", fmt.Sprintf("manifest line %d must contain path, GitLab path, and seed path", lineNumber))
		}
		entry := repoManifestEntry{Path: fields[0], GitLabPath: fields[1], SeedPath: fields[2]}
		if seen[entry.Path] {
			return repoManifest{}, clierror.New("SW_REPOSITORY_MANIFEST_INVALID", fmt.Sprintf("duplicate repository path %q", entry.Path))
		}
		seen[entry.Path] = true
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return repoManifest{}, clierror.New("SW_REPOSITORY_MANIFEST_INVALID", "cannot read repository manifest").WithCause(err)
	}
	return repoManifest{entries: entries}, nil
}

func (m repoManifest) Entries() []repoManifestEntry {
	return append([]repoManifestEntry(nil), m.entries...)
}

func (m repoManifest) Resolve(value string) (repoManifestEntry, error) {
	value = strings.TrimSpace(value)
	for _, entry := range m.entries {
		if entry.Path == value {
			return entry, nil
		}
	}
	matches := make([]repoManifestEntry, 0)
	for _, entry := range m.entries {
		if strings.EqualFold(filepath.Base(entry.Path), value) {
			matches = append(matches, entry)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return repoManifestEntry{}, clierror.New("SW_REPOSITORY_REFERENCE_INVALID", fmt.Sprintf("repository or alias %q is not in the Somewhere manifest", value))
	default:
		paths := make([]string, len(matches))
		for i := range matches {
			paths[i] = matches[i].Path
		}
		return repoManifestEntry{}, clierror.New("SW_REPOSITORY_REFERENCE_AMBIGUOUS", fmt.Sprintf("repository alias %q matches: %s", value, strings.Join(paths, ", "))).
			WithHint("Pass the complete manifest repository path")
	}
}

func resolveRepoEntry(manifest repoManifest, value string) (repoManifestEntry, error) {
	entry, err := manifest.Resolve(value)
	if err == nil {
		return entry, nil
	}
	if len(manifest.entries) == 0 {
		clean, cleanErr := cleanRelativeRepoPath(strings.TrimSpace(value))
		if cleanErr != nil {
			return repoManifestEntry{}, cleanErr
		}
		return repoManifestEntry{Path: clean}, nil
	}
	return repoManifestEntry{}, err
}

func resolveGuestCompanion(homeDir string, guest guestPlatform, opts cliSyncOptions) (string, string, error) {
	if opts.From != "" {
		source, err := filepath.Abs(opts.From)
		if err != nil {
			return "", "", clierror.New("SW_MACHINE_SYNC_FROM_INVALID", "cannot resolve --from").WithCause(err)
		}
		info, err := os.Stat(source)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			return "", "", clierror.New("SW_MACHINE_SYNC_FROM_INVALID", fmt.Sprintf("--from %s is not an executable file", opts.From))
		}
		if err := verifyGuestELFBinary(source, guest.Arch); err != nil {
			return "", "", clierror.New("SW_MACHINE_SYNC_FROM_INVALID", fmt.Sprintf("--from %s is not a %s binary", opts.From, guest)).WithCause(err).
				WithHint("Provide a linux/" + guest.Arch + " executable with --from")
		}
		return source, "", nil
	}
	active := filepath.Join(homeDir, ".local", "bin", "somewhere")
	target, err := filepath.EvalSymlinks(active)
	if err != nil {
		return "", "", clierror.New("SW_INSTALLATION_NOT_VERSIONED", "active Somewhere installation is not a valid versioned link").WithCause(err)
	}
	forgeRoot := filepath.Join(homeDir, ".local", "share", "somewhere")
	resolvedRoot, err := filepath.EvalSymlinks(forgeRoot)
	if err != nil {
		return "", "", clierror.New("SW_INSTALLATION_NOT_VERSIONED", "cannot resolve the versioned installation root").WithCause(err)
	}
	relative, err := filepath.Rel(resolvedRoot, target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return "", "", clierror.New("SW_INSTALLATION_NOT_VERSIONED", "active Somewhere binary is outside the versioned installation")
	}
	parts := strings.Split(relative, string(os.PathSeparator))
	hostPlat := runtime.GOOS + "-" + runtime.GOARCH
	if len(parts) != 4 || parts[2] != hostPlat || parts[3] != "somewhere" {
		return "", "", clierror.New("SW_INSTALLATION_NOT_VERSIONED", "active Somewhere link has an unexpected layout")
	}
	var installDir, installVersion string
	switch parts[0] {
	case "releases":
		installDir = filepath.Join(resolvedRoot, "releases", parts[1])
		stripped, ok := stripCompanionDigestSuffix(parts[1])
		if !ok {
			return "", "", clierror.New("SW_INSTALLATION_NOT_VERSIONED", "active Somewhere link has an unexpected layout")
		}
		installVersion = stripped
	case "versions":
		installDir = filepath.Join(resolvedRoot, "versions", parts[1])
		installVersion = parts[1]
	default:
		return "", "", clierror.New("SW_INSTALLATION_NOT_VERSIONED", "active Somewhere link has an unexpected layout")
	}
	releaseVersion := installVersion
	if !version.IsStableRelease(installVersion) {
		if version.Current().Version != "dev" || !strings.HasPrefix(installVersion, "dev-") {
			return "", "", clierror.New("SW_INSTALLATION_NOT_VERSIONED", "active Somewhere link has an unexpected layout")
		}
		releaseVersion = "dev"
	}
	source := filepath.Join(installDir, guest.String(), "somewhere")
	resolvedSource, resolveErr := filepath.EvalSymlinks(source)
	info, statErr := os.Lstat(source)
	if resolveErr != nil || statErr != nil {
		return "", "", clierror.New("SW_LINUX_COMPANION_MISSING", fmt.Sprintf("active Somewhere version has no %s companion", guest))
	}
	if filepath.Clean(resolvedSource) != filepath.Clean(source) || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", "", clierror.New("SW_LINUX_COMPANION_UNTRUSTED", "active Somewhere guest companion must be a managed executable regular file")
	}
	if err := verifyGuestELFBinary(source, guest.Arch); err != nil {
		return "", "", clierror.New("SW_LINUX_COMPANION_UNTRUSTED", "active Somewhere guest companion has an invalid binary identity").WithCause(err)
	}
	return source, releaseVersion, nil
}

func stripCompanionDigestSuffix(dirName string) (string, bool) {
	if len(dirName) <= 13 || dirName[len(dirName)-13] != '-' {
		return "", false
	}
	for _, r := range dirName[len(dirName)-12:] {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return "", false
		}
	}
	return dirName[:len(dirName)-13], true
}

func verifyGuestELFBinary(path, arch string) error {
	binary, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("not an ELF binary: %w", err)
	}
	want := elf.EM_AARCH64
	if arch == "amd64" {
		want = elf.EM_X86_64
	}
	if binary.Machine != want {
		_ = binary.Close()
		return fmt.Errorf("ELF binary is not %s", arch)
	}
	if err := binary.Close(); err != nil {
		return err
	}
	return version.VerifyGuestCommandFile(path)
}
