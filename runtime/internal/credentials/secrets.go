package credentials

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

var exportedSecret = regexp.MustCompile(`^\s*export\s+([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)[A-Z0-9_]*)=(.*)$`)

// storedSecret accepts the `export NAME=value` lines Sync and the legacy
// legacy secret-sync script write, and the bare `NAME=value` form an
// older Forge wrote or a person may have added by hand.
var storedSecret = regexp.MustCompile(`^(?:export\s+)?([A-Z0-9_]+)=`)

type SecretsService struct {
	HomeDir string
	Now     func() time.Time
}

type SecretsStatus struct {
	Path    string   `json:"path" yaml:"path"`
	Exists  bool     `json:"exists" yaml:"exists"`
	Secure  bool     `json:"secure_permissions" yaml:"secure_permissions"`
	Mode    string   `json:"mode,omitempty" yaml:"mode,omitempty"`
	Names   []string `json:"names" yaml:"names"`
	Missing []string `json:"missing_recommended,omitempty" yaml:"missing_recommended,omitempty"`
}

func (s SecretsService) Sync() (SecretsStatus, error) {
	values := make(map[string]string)
	for _, name := range []string{".zshenv", ".zprofile", ".zshrc"} {
		file, err := os.Open(filepath.Join(s.HomeDir, name))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return SecretsStatus{}, err
		}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			match := exportedSecret.FindStringSubmatch(scanner.Text())
			if match != nil {
				name := match[1]
				value := strings.TrimSpace(match[2])
				if previous, exists := values[name]; exists && previous != value {
					_ = file.Close()
					return SecretsStatus{}, clierror.New("SW_SECRETS_CONFLICT", fmt.Sprintf("conflicting exported assignments for %s", name)).
						WithHint("Keep one value for each secret name across .zshenv, .zprofile, and .zshrc")
				}
				values[name] = value
			}
		}
		closeErr := file.Close()
		if err := errors.Join(scanner.Err(), closeErr); err != nil {
			return SecretsStatus{}, err
		}
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	now := s.Now
	if now == nil {
		now = time.Now
	}
	var contents strings.Builder
	_, _ = fmt.Fprintf(&contents, "# generated %s by sw secrets sync - do not edit\n", now().UTC().Format(time.RFC3339))
	for _, name := range names {
		// `export` is part of the writer contract: guests `source` this file
		// without `set -a` (see provision/guest/zshrc.vm), so a bare assignment
		// would stay a shell-local variable and never reach child processes or
		// os.Getenv. The legacy legacy secret-sync wrote the same form.
		_, _ = fmt.Fprintf(&contents, "export %s=%s\n", name, values[name])
	}
	path := s.path()
	if err := atomicfile.Write(path, []byte(contents.String()), 0o600, 0o700); err != nil {
		return SecretsStatus{}, clierror.New("SW_SECRETS_SYNC_FAILED", "cannot write the shared secrets file").WithCause(err)
	}
	return s.Check()
}

func (s SecretsService) Check() (SecretsStatus, error) {
	path := s.path()
	result := SecretsStatus{Path: path, Names: make([]string, 0)}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return result, clierror.New("SW_SECRETS_MISSING", "shared secrets.env does not exist").WithHint("Run sw secrets sync on the Mac")
		}
		return result, err
	}
	result.Exists = true
	result.Mode = info.Mode().Perm().String()
	result.Secure = info.Mode().Perm() == 0o600
	data, err := os.ReadFile(path)
	if err != nil {
		return result, err
	}
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		if match := storedSecret.FindStringSubmatch(strings.TrimSpace(line)); match != nil {
			seen[match[1]] = true
		}
	}
	for name := range seen {
		result.Names = append(result.Names, name)
	}
	sort.Strings(result.Names)
	for _, name := range []string{"GITHUB_TOKEN", "GITLAB_ACCESS_TOKEN"} {
		if !seen[name] {
			result.Missing = append(result.Missing, name)
		}
	}
	if !result.Secure {
		return result, clierror.New("SW_SECRETS_PERMISSIONS_UNSAFE", "secrets.env permissions must be 0600")
	}
	return result, nil
}

func (s SecretsService) path() string {
	return filepath.Join(s.HomeDir, ".config", "somewhere", "secrets.env")
}
