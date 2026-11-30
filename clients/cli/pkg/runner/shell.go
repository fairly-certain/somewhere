package runner

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// shellSafe matches values a POSIX shell interprets literally. A leading "="
// stays quoted: zsh, a common login shell for rendered pane commands, expands
// =word to a command path.
var shellSafe = regexp.MustCompile(`^[A-Za-z0-9_@%+:,./-][A-Za-z0-9_@%+=:,./-]*$`)

// CommandLine renders a command as one POSIX shell line, quoting arguments
// that need it. Commands carrying sensitive arguments, or environment not
// declared in PublicEnv, are refused so a secret can never be written into a
// shell history or a terminal pane.
func CommandLine(command Command) (string, error) {
	if len(command.SensitiveArgs) > 0 {
		return "", fmt.Errorf("runner: refusing to render a command line with sensitive arguments")
	}
	// Environment values render too, so each must be declared non-secret.
	for key := range command.Env {
		if !command.PublicEnv[key] {
			return "", fmt.Errorf("runner: refusing to render undeclared environment %s in a command line", key)
		}
	}
	if strings.TrimSpace(command.Name) == "" {
		return "", fmt.Errorf("runner: executable name is required")
	}
	parts := make([]string, 0, len(command.Args)+len(command.Env)+1)
	// Environment entries render as leading KEY=value assignments, which is how a
	// POSIX shell passes variables to one command without exporting them.
	for _, key := range slices.Sorted(maps.Keys(command.Env)) {
		parts = append(parts, ShellQuote(key)+"="+ShellQuote(command.Env[key]))
	}
	parts = append(parts, ShellQuote(command.Name))
	for _, argument := range command.Args {
		parts = append(parts, ShellQuote(argument))
	}
	return strings.Join(parts, " "), nil
}

// PublicEnv marks every key of env as non-secret. It suits an environment the
// caller built as an explicit allow-list rather than from the host environment.
func PublicEnv(env map[string]string) map[string]bool {
	if len(env) == 0 {
		return nil
	}
	public := make(map[string]bool, len(env))
	for key := range env {
		public[key] = true
	}
	return public
}

// ShellQuote returns value as a single POSIX shell word.
func ShellQuote(value string) string {
	if value != "" && shellSafe.MatchString(value) {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}
