// Command stamped is built by the version tests; it only needs to link the version package.
package main

import "github.com/fairly-certain/somewhere/clients/cli/pkg/version"

func main() { _ = version.CurrentBuild() }
