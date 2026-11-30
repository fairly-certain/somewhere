package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
)

func localSSHConfig(options *globalOptions, write bool) (cliSSHConfigResult, error) {
	selected := resolveBackendName(options.backend, options.config.Backend, os.LookupEnv)
	home, _ := os.UserHomeDir()
	self, _ := os.Executable()
	return buildLocalSSHConfig(selected, runtime.GOOS, runtime.GOARCH, home, self, options.config, write)
}

func buildLocalSSHConfig(kind, goos, goarch, homeDir, selfBinary string, cfg config.Config, write bool) (cliSSHConfigResult, error) {
	if kind == "" {
		return cliSSHConfigResult{}, unsupportedBackendError(goos)
	}
	if !validBackendName(kind) {
		return cliSSHConfigResult{}, invalidBackendError(kind)
	}
	switch kind {
	case backendFirecracker:
		if goos != "linux" {
			return cliSSHConfigResult{}, unsupportedBackendError(kind)
		}
	case backendApple:
		if goos != "darwin" || goarch != "arm64" {
			return cliSSHConfigResult{}, unsupportedBackendError(kind)
		}
	}
	block, startMarker, endMarker := localSSHConfigBlock(kind, homeDir, selfBinary, cfg)
	result := cliSSHConfigResult{
		Backend: kind,
		Needed:  true,
		Block:   block,
		Path:    filepath.Join(homeDir, ".ssh", "config"),
	}
	if !write {
		return result, nil
	}
	existing, err := os.ReadFile(result.Path) // #nosec G304 -- ~/.ssh/config of the current user.
	if err != nil && !os.IsNotExist(err) {
		return result, clierror.New("SW_SSH_CONFIG_FAILED", "cannot read the SSH client configuration").WithCause(err)
	}
	updated, previous, found := installManagedSSHBlock(string(existing), result.Block, startMarker, endMarker)
	if found && previous == result.Block {
		return result, nil
	}
	result.Replaced = found
	mode := os.FileMode(0o600)
	if len(existing) > 0 {
		if info, statErr := os.Stat(result.Path); statErr == nil {
			mode = info.Mode().Perm()
		}
	}
	if err := atomicfile.Write(result.Path, []byte(updated), mode, 0o700); err != nil {
		return result, clierror.New("SW_SSH_CONFIG_FAILED", "cannot write the SSH client configuration").WithCause(err)
	}
	result.Written = true
	return result, nil
}

func sshConfigLiteral(value string) string {
	return strconv.Quote(strings.ReplaceAll(value, "%", "%%"))
}

// localSSHConfigBlock renders the provider's managed ~/.ssh/config stanza without
// importing internal/providers/* or internal/backend/{apple,firecracker}.
// TestLocalSSHConfigMatchesBackends verifies byte-for-byte parity with both backends.
func localSSHConfigBlock(kind, homeDir, selfBinary string, cfg config.Config) (block, startMarker, endMarker string) {
	switch kind {
	case backendApple:
		startMarker, endMarker = "# forge apple machines", "# end forge apple machines"
		username := filepath.Base(homeDir)
		block = startMarker + "\n" +
			"Host *.forge-apple\n" +
			"  User " + username + "\n" +
			"  IdentityFile " + homeDir + "/.ssh/id_ed25519\n" +
			"  IdentitiesOnly yes\n" +
			"  StrictHostKeyChecking accept-new\n" +
			"  UserKnownHostsFile " + homeDir + "/.ssh/known_hosts.forge-apple\n" +
			"  ProxyCommand " + homeDir + "/.local/bin/somewhere machine ssh-proxy %h\n" +
			endMarker + "\n"
		return block, startMarker, endMarker
	default:
		startMarker, endMarker = "# forge firecracker machines", "# end forge firecracker machines"
		socket := cfg.Firecracker.Socket
		if socket == "" {
			socket = runtimeDefaultSocket
		}
		binary := selfBinary
		if binary == "" {
			binary = "somewhere"
		}
		imports := ""
		for _, id := range cfg.Firecracker.ImportedMachineIDs {
			imports += " --imported-machine " + sshConfigLiteral(id)
		}
		for _, id := range cfg.Firecracker.ImportedBaseGenerations {
			imports += " --imported-generation " + sshConfigLiteral(id)
		}
		block = startMarker + "\nHost *.forge.test\n  IdentityFile " + sshConfigLiteral(homeDir+"/.ssh/id_ed25519") + "\n  IdentitiesOnly yes\n  StrictHostKeyChecking yes\n  UserKnownHostsFile /dev/null\n  GlobalKnownHostsFile /dev/null\n  CheckHostIP no\n  VerifyHostKeyDNS no\n  UpdateHostKeys no\n  HostKeyAlgorithms ssh-ed25519\n  KnownHostsCommand " + strconv.Quote(binary) + " host runtime ssh-known-hosts --socket " + sshConfigLiteral(socket) + imports + " %k %H\n" + endMarker + "\n"
		return block, startMarker, endMarker
	}
}

func installManagedSSHBlock(text, block, startMarker, endMarker string) (updated, previous string, found bool) {
	lines := strings.Split(text, "\n")
	for index := 0; index < len(lines); index++ {
		if strings.TrimSpace(lines[index]) != startMarker {
			continue
		}
		last := index
		for cursor := index + 1; cursor < len(lines); cursor++ {
			line := lines[cursor]
			if strings.TrimSpace(line) == endMarker {
				last = cursor
				break
			}
			trimmed := strings.TrimSpace(line)
			indented := strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
			if trimmed == "" || indented || (cursor == index+1 && strings.HasPrefix(trimmed, "Host ")) {
				if trimmed != "" {
					last = cursor
				}
				continue
			}
			break
		}
		previous = strings.Join(lines[index:last+1], "\n") + "\n"
		kept := append([]string{}, lines[:index]...)
		kept = append(kept, strings.Split(strings.TrimSuffix(block, "\n"), "\n")...)
		kept = append(kept, lines[last+1:]...)
		return strings.Join(kept, "\n"), previous, true
	}
	return block + "Host *\n" + text, "", false
}
