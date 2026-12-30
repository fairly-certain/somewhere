//go:build ruleguard

package rules

import "github.com/quasilyte/go-ruleguard/dsl"

// commandLiteral finds an exec.Cmd built as a composite literal, which forbidigo's ban on
// exec.Command and exec.CommandContext does not see. Like that ban it holds non-test code
// outside internal/runner (class process).
func commandLiteral(m dsl.Matcher) {
	m.Import("os/exec")
	// Matched by type, so an import alias does not hide the literal.
	m.Match(`$t{$*_}`).
		Where(m["$$"].Node.Is(`CompositeLit`) && m["t"].Type.Is(`exec.Cmd`) &&
			!m.File().PkgPath.Matches(`/internal/runner$`) && !m.File().Name.Matches(`_test\.go$`)).
		Report(`process: start child processes through runner.Runner, the audited process boundary`)
}
