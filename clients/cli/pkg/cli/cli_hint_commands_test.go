package cli

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/spf13/cobra"
)

var (
	backtickSWPattern    = regexp.MustCompile("`(sw [^`]+)`")
	backtickFmtSWPattern = regexp.MustCompile("`%s ([^`]+)`")
	nextClauseSplit      = regexp.MustCompile(`\s*(?:&&|\||;|,\s+then\s+|\(or\s+|\)\s*,?\s*then\s+|\)\s*)`)
	formatVerbToken      = regexp.MustCompile(`^%[-+# 0-9.*]*[a-zA-Z]$`)
)

// TestRenderInitResultSuggestedCommandsExist exercises every branch of renderInitResult
// and proves that every suggested `sw ...` invocation resolves to a real runnable command
// on NewRootCommand (never falling back to root or a non-runnable group command).
func TestRenderInitResultSuggestedCommandsExist(t *testing.T) {
	root := NewRootCommand(Dependencies{Role: role.Host})
	cases := []struct {
		name string
		res  initResult
	}{
		{
			name: "no runtime and no daemon",
			res: initResult{
				ManifestPath:    "/tmp/repo/somewhere.toml",
				LineCount:       4,
				Runtime:         detectedRuntime{Kind: "docker", Available: false, Detail: "Docker socket not found"},
				DaemonInstalled: false,
			},
		},
		{
			name: "no runtime with daemon installed",
			res: initResult{
				ManifestPath:    "/tmp/repo/somewhere.toml",
				LineCount:       4,
				Runtime:         detectedRuntime{Kind: "apple", Available: false, Detail: "Apple container CLI not found"},
				DaemonInstalled: true,
			},
		},
		{
			name: "runtime available but daemon not installed",
			res: initResult{
				ManifestPath:    "/tmp/repo/somewhere.toml",
				LineCount:       4,
				Runtime:         detectedRuntime{Kind: "apple", Available: true, Detail: "Apple containerization"},
				DaemonInstalled: false,
			},
		},
		{
			name: "daemon installed but not running",
			res: initResult{
				ManifestPath:    "/tmp/repo/somewhere.toml",
				LineCount:       4,
				Runtime:         detectedRuntime{Kind: "docker", Available: true, Detail: "Docker socket"},
				DaemonInstalled: true,
				DaemonRunning:   false,
			},
		},
		{
			name: "provider not configured (apple)",
			res: initResult{
				ManifestPath:       "/tmp/repo/somewhere.toml",
				LineCount:          4,
				Runtime:            detectedRuntime{Kind: "apple", Available: true, Detail: "Apple containerization"},
				DaemonInstalled:    true,
				DaemonRunning:      true,
				ProviderConfigured: false,
			},
		},
		{
			name: "provider not configured (docker)",
			res: initResult{
				ManifestPath:       "/tmp/repo/somewhere.toml",
				LineCount:          4,
				Runtime:            detectedRuntime{Kind: "docker", Available: true, Detail: "Docker socket"},
				DaemonInstalled:    true,
				DaemonRunning:      true,
				ProviderConfigured: false,
			},
		},
		{
			name: "ready",
			res: initResult{
				ManifestPath:       "/tmp/repo/somewhere.toml",
				LineCount:          4,
				Runtime:            detectedRuntime{Kind: "docker", Available: true, Detail: "Docker socket"},
				DaemonInstalled:    true,
				DaemonRunning:      true,
				ProviderConfigured: true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			renderInitResult(&out, "sw", tc.res)
			rendered := out.String()
			cmds := extractHintCommands(rendered)
			if len(cmds) == 0 {
				t.Fatalf("expected at least one sw command in renderInitResult output:\n%s", rendered)
			}
			for _, cmdLine := range cmds {
				if err := verifyHintCommandResolves(root, cmdLine); err != nil {
					t.Errorf("renderInitResult(%s) suggested invalid command %q: %v\nfull output:\n%s", tc.name, cmdLine, err, rendered)
				}
			}
		})
	}
}

// TestHintAndNextLiteralCommandsExist scans every non-test Go source file in
// clients/cli/pkg/cli for backticked `sw ...` invocations and "Next: ..." command
// suggestions, refusing any phantom subcommand that does not resolve on NewRootCommand.
func TestHintAndNextLiteralCommandsExist(t *testing.T) {
	root := NewRootCommand(Dependencies{Role: role.Host})
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		src, readErr := os.ReadFile(path) // #nosec G304 -- package's own Go sources.
		if readErr != nil {
			t.Fatal(readErr)
		}
		parsed, parseErr := parser.ParseFile(fset, path, src, 0)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", path, parseErr)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			val, unquoteErr := strconv.Unquote(lit.Value)
			if unquoteErr != nil {
				return true
			}
			cmds := extractHintCommands(val)
			pos := fset.Position(lit.Pos())
			for _, cmdLine := range cmds {
				checked++
				if err := verifyHintCommandResolves(root, cmdLine); err != nil {
					t.Errorf("%s:%d: phantom CLI command %q in string literal: %v", pos.Filename, pos.Line, cmdLine, err)
				}
			}
			return true
		})
	}
	if checked < 10 {
		t.Fatalf("expected to validate at least 10 CLI hint commands across pkg/cli, only checked %d", checked)
	}
}

// TestHintCommandValidatorRejectsPhantomCommands proves the validator itself fails
// on missing top-level commands, missing subcommands under groups, and unknown flags.
func TestHintCommandValidatorRejectsPhantomCommands(t *testing.T) {
	root := NewRootCommand(Dependencies{Role: role.Host})
	for _, bogus := range []string{
		"sw provider nonexistent docker",
		"sw operation get op_123",
		"sw boguscmd",
		"sw provider add --bogus-flag docker",
		"sw provider",
		"sw daemon",
		"sw doctor bogus",
		"sw daemon install bogus",
		"sw provider add docker bogus",
		"sw dev reset [--bogus-flag]",
		"sw dev reset [--channel]",
		"sw dev reset [--channel] [--bogus-flag]",
	} {
		if err := verifyHintCommandResolves(root, bogus); err == nil {
			t.Errorf("verifyHintCommandResolves(%q) succeeded, want error", bogus)
		}
	}
}

// extractHintCommands collects backticked `sw ...` spans and `Next: ...` command clauses
// from a rendered hint string or Go string literal (including format strings where `%s`
// represents the CLI binary name).
func extractHintCommands(text string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || seen[trimmed] {
			return
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}

	for _, match := range backtickSWPattern.FindAllStringSubmatch(text, -1) {
		add(match[1])
	}

	for _, line := range strings.Split(text, "\n") {
		idx := strings.Index(line, "Next:")
		if idx < 0 {
			continue
		}
		rest := strings.TrimSpace(line[idx+len("Next:"):])
		for _, m := range backtickFmtSWPattern.FindAllStringSubmatch(rest, -1) {
			fields := strings.Fields(m[1])
			if len(fields) >= 1 && isLiteralWord(fields[0]) {
				add("sw " + m[1])
			}
		}
		for _, clause := range nextClauseSplit.Split(rest, -1) {
			clause = strings.TrimSpace(clause)
			// Backticked spans inside a Next: line are handled both here and above.
			for _, m := range backtickSWPattern.FindAllStringSubmatch(clause, -1) {
				add(m[1])
			}
			// Also handle format strings such as "`%s daemon install`" or "%s provider add %s".
			clause = strings.ReplaceAll(clause, "`", "")
			clause = strings.TrimLeft(clause, "(")
			clause = strings.TrimRight(clause, ").,")
			clause = strings.TrimSpace(clause)
			switch {
			case strings.HasPrefix(clause, "sw "):
				add(clause)
			case strings.HasPrefix(clause, "%s "):
				fields := strings.Fields(clause)
				if len(fields) >= 2 && isLiteralWord(fields[1]) {
					add("sw " + strings.Join(fields[1:], " "))
				}
			}
		}
	}
	return out
}

func isLiteralWord(tok string) bool {
	if tok == "" || strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "<") || strings.HasPrefix(tok, "[") || strings.HasPrefix(tok, "%") {
		return false
	}
	for _, r := range tok {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

func normalizeSingleHintToken(tok string) string {
	if formatVerbToken.MatchString(tok) || tok == "..." {
		return "<arg>"
	}
	if strings.Contains(tok, "=") {
		k, v, _ := strings.Cut(tok, "=")
		if formatVerbToken.MatchString(v) || strings.Contains(v, "<") || v == "..." {
			return k + "=<arg>"
		}
	}
	return tok
}

func parseHintTokens(cmdLine string) ([]string, [][]string, error) {
	fields := strings.Fields(cmdLine)
	if len(fields) < 2 || fields[0] != "sw" {
		return nil, nil, nil
	}
	var base []string
	var optGroups [][]string
	var curGroup []string
	inOptFlag := false
	for _, raw := range fields[1:] {
		tok := strings.TrimRight(raw, ".,;:)")
		if tok == "" {
			continue
		}
		if !inOptFlag && strings.HasPrefix(tok, "[-") {
			inner := strings.TrimPrefix(tok, "[")
			if strings.HasSuffix(inner, "]") {
				inner = strings.TrimSuffix(inner, "]")
				if inner == "" {
					return nil, nil, &hintResolveError{cmdLine: cmdLine, reason: "empty optional flag group"}
				}
				optGroups = append(optGroups, []string{normalizeSingleHintToken(inner)})
			} else {
				inOptFlag = true
				curGroup = []string{normalizeSingleHintToken(inner)}
			}
			continue
		}
		if inOptFlag {
			if strings.HasSuffix(tok, "]") {
				inner := strings.TrimSuffix(tok, "]")
				if inner != "" {
					curGroup = append(curGroup, normalizeSingleHintToken(inner))
				}
				optGroups = append(optGroups, curGroup)
				curGroup = nil
				inOptFlag = false
			} else {
				curGroup = append(curGroup, normalizeSingleHintToken(tok))
			}
			continue
		}
		base = append(base, normalizeSingleHintToken(tok))
	}
	if inOptFlag {
		return nil, nil, &hintResolveError{cmdLine: cmdLine, reason: "unclosed optional flag group"}
	}
	return base, optGroups, nil
}

// verifyHintCommandResolves verifies that a `sw ...` hint command resolves through both
// cobra.Command.Find (to a non-root runnable command) and CobraResolver (validating every
// subcommand token, flag, and optional `[--flag ...]` group boundary).
func verifyHintCommandResolves(root *cobra.Command, cmdLine string) error {
	base, optGroups, parseErr := parseHintTokens(cmdLine)
	if parseErr != nil {
		return parseErr
	}
	if len(base) == 0 {
		return nil
	}
	// Skip purely dynamic templates like `sw %s`.
	if !isLiteralWord(base[0]) && !strings.HasPrefix(base[0], "-") {
		return nil
	}
	validateSet := func(tokens []string, requireOptValAt int) error {
		// Strip flags when probing cobra.Command.Find so positional/flag combos still test
		// that the resolved command is a concrete runnable command (not root or a group).
		var nonFlag []string
		for i := 0; i < len(tokens); i++ {
			tok := tokens[i]
			if tok == "--" {
				break
			}
			if strings.HasPrefix(tok, "-") {
				if !strings.Contains(tok, "=") && lookupFlagOnTree(root, nonFlag, tok) {
					if requireOptValAt >= 0 && i >= requireOptValAt && i+1 >= len(tokens) {
						return &hintResolveError{cmdLine: cmdLine, reason: "optional flag " + tok + " requires a value"}
					}
					if i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1], "-") {
						// Leave flag values out of subcommand path lookup; CobraResolver validates flags below.
						i++
					}
				}
				continue
			}
			nonFlag = append(nonFlag, tok)
		}
		found, remaining, err := root.Find(nonFlag)
		if err != nil {
			return err
		}
		if found == nil || found == root {
			return &hintResolveError{cmdLine: cmdLine, reason: "fell back to root command (unknown subcommand)"}
		}
		if !found.Runnable() || found.Annotations[helpGroupAnnotation] == "true" {
			return &hintResolveError{cmdLine: cmdLine, reason: "resolved to non-runnable group command " + strconv.Quote(found.CommandPath())}
		}
		if len(remaining) > 0 && found.Args != nil {
			if argsErr := found.Args(found, remaining); argsErr != nil {
				return &hintResolveError{cmdLine: cmdLine, reason: argsErr.Error()}
			}
		}
		resolve := CobraResolver(root)
		if err := resolve(tokens); err != nil {
			return &hintResolveError{cmdLine: cmdLine, reason: err.Error()}
		}
		return nil
	}
	if err := validateSet(base, -1); err != nil {
		return err
	}
	for _, group := range optGroups {
		trial := append(append([]string(nil), base...), group...)
		if err := validateSet(trial, len(base)); err != nil {
			return err
		}
	}
	if len(optGroups) > 1 {
		combined := append([]string(nil), base...)
		for _, group := range optGroups {
			combined = append(combined, group...)
		}
		if err := validateSet(combined, len(base)); err != nil {
			return err
		}
	}
	return nil
}

func lookupFlagOnTree(root *cobra.Command, subPath []string, flagTok string) bool {
	target, _, err := root.Find(subPath)
	if err != nil || target == nil {
		target = root
	}
	name := strings.TrimLeft(flagTok, "-")
	f := lookupFlag(target, name, strings.HasPrefix(flagTok, "--"))
	return f != nil && f.Value.Type() != "bool"
}

type hintResolveError struct {
	cmdLine string
	reason  string
}

func (e *hintResolveError) Error() string {
	return e.reason
}
