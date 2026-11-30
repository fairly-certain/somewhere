package onboarding

import (
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// Steps lists native host setup operations. Commands pin the runtime.
func Steps(provider string) []Step {
	if provider != "" && provider != backend.Firecracker {
		return nil
	}
	steps := []Step{
		{ID: "prerequisites", Title: "Prepare missing host packages"},
		{ID: "bootstrap", Title: "Install the Somewhere management service"},
		{ID: "storage", Title: "Prepare separate Somewhere storage"},
		{ID: "artifacts", Title: "Import explicitly selected bootstrap artifacts"},
		{ID: "network", Title: "Prepare the owned Somewhere network"},
		{ID: "credentials", Title: "Synchronize private credentials", Detail: "Fill your private .env using .env.example; never put credentials in repository files."},
		{ID: "ssh", Title: "Install the managed SSH block", Detail: "Install the identity-checked SSH block. Guest authentication remains unverified until tested on a ticket machine."},
		{ID: "gateway", Title: "Confirm the company network route"},
		{ID: "seed", Title: "Prepare an application base"},
	}
	for i := range steps {
		steps[i].Command = "sw-machined --backend firecracker host setup --step " + steps[i].ID + " --apply --yes"
		if steps[i].ID == "seed" {
			steps[i].Command += " --refresh-db"
		}
	}
	return steps
}
func newPlan(provider string) Plan {
	if provider == "" {
		provider = backend.Firecracker
	}
	return Plan{Backend: provider, AdminGroup: machined.AdminGroup, Steps: Steps(provider), Connectivity: map[string]bool{}}
}
