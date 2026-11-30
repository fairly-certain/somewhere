// Package guestcredentials owns private guest stores that reusable bases must
// exclude. It shares coding-agent inspection with the authentication owner.
package guestcredentials

import (
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/agentauth"
)

// Copies lists files delivered by existing credential synchronisation. Keep
// deletion of those copies separate from stricter reusable-base inspection.
func Copies(home string) []string {
	files := []string{
		home + "/.config/somewhere/secrets.env",
		home + "/.config/somewhere/.env",
		home + "/.config/somewhere/db-refresh.env",
		home + "/.ssh/id_ed25519",
		home + "/.ssh/id_ed25519.pub",
		home + "/.ssh/authorized_keys",
		home + "/.config/glab-cli/config.yml",
		home + "/.aws/credentials",
	}
	return append(files, agentauth.Paths(home)...)
}

// BaseChecks refuses private stores in both login homes. It reads credential
// presence, never values, and retains the shared empty-OMP-database policy.
func BaseChecks(user string) []runner.Command {
	checks := make([]runner.Command, 0, 2)
	for _, home := range []string{"/home/" + user, "/root"} {
		files := append(Copies(home),
			home+"/.aws/config", home+"/.aws/sso/cache", home+"/.aws/cli/cache",
			home+"/.ssh/id_rsa", home+"/.ssh/id_ecdsa", home+"/.ssh/id_dsa",
			home+"/.git-credentials", home+"/.netrc", home+"/.npmrc", home+"/.pgpass",
			home+"/.docker/config.json", home+"/.config/containers/auth.json", home+"/.kube/config",
		)
		check := agentauth.SeedCheckCommand(home, files)
		// The image contract supplies this interpreter. Ignore Python's user
		// paths/environment and never resolve an executable through the home.
		check.Name, check.Args = "/usr/bin/python3", append([]string{"-I"}, check.Args...)
		checks = append(checks, check)
	}
	return checks
}
