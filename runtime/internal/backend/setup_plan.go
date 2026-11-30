package backend

// SetupStep is one item in a host readiness checklist returned by forged's
// host.setup.check.v1 capability and rendered by the CLI and dashboard.
type SetupStep struct {
	Applied string `json:"applied,omitempty"`
	ID      string `json:"id"`
	Title   string `json:"title"`
	Ready   bool   `json:"ready"`
	Detail  string `json:"detail"`
	Command string `json:"command"`
}

// SetupPlan is the host readiness checklist returned by forged's
// host.setup.check.v1 capability.
type SetupPlan struct {
	Backend      string          `json:"backend,omitempty"`
	AdminGroup   string          `json:"admin_group,omitempty"`
	Steps        []SetupStep     `json:"steps"`
	FreshLogin   bool            `json:"fresh_login"`
	Guest        string          `json:"guest,omitempty"`
	Connectivity map[string]bool `json:"connectivity"`
}

// Step returns the mutable step entry with the given ID, panicking if absent.
func (p *SetupPlan) Step(id string) *SetupStep {
	for i := range p.Steps {
		if p.Steps[i].ID == id {
			return &p.Steps[i]
		}
	}
	panic("setup catalogue lacks step " + id)
}
