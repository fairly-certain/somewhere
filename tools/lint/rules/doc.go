// Package rules holds the ruleguard rules that gocritic loads from cli/.golangci.yml. Each rule
// file carries the ruleguard build constraint, which keeps it out of every build; this file
// lets go vet and golangci-lint load the package when a rule file changes.
package rules
