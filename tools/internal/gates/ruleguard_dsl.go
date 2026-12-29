//go:build ruleguard

package gates

// Keep github.com/quasilyte/go-ruleguard/dsl in tools/go.mod so golangci-lint
// compiles tools/lint/rules/*.go after tools/cmd/* is removed.
import _ "github.com/quasilyte/go-ruleguard/dsl"
