package guestinfo

// Diagnostic coverage statuses.
const (
	CheckChecked     = "checked"
	CheckUnchecked   = "unchecked"
	CheckUnsupported = "unsupported"
	CheckUnavailable = "unavailable"
)

// Diagnostic verdicts.
const (
	VerdictFault   = "fault_found"
	VerdictNoFault = "no_fault_in_checked_evidence"
	VerdictUnknown = "unknown"
)

// DiagnosticCheck is one piece of observed or missing diagnostic evidence.
type DiagnosticCheck struct {
	Name     string `json:"name"`
	Source   string `json:"source"`
	Status   string `json:"status"`
	Value    any    `json:"value"`
	Detail   string `json:"detail,omitempty"`
	Selector string `json:"selector,omitempty"`
	Required bool   `json:"required,omitempty"`
}

// Recovery is a suggested next action with its effect class and rationale.
type Recovery struct {
	Title         string   `json:"title"`
	Capability    string   `json:"capability,omitempty"`
	Command       string   `json:"command,omitempty"`
	Effect        string   `json:"effect"`
	Reason        string   `json:"reason"`
	Prerequisites []string `json:"prerequisites,omitempty"`
}

// DiagnosticFinding is one inferred cause backed by named checks.
type DiagnosticFinding struct {
	Cause      string     `json:"cause"`
	Detail     string     `json:"detail"`
	BasedOn    []string   `json:"based_on"`
	Recoveries []Recovery `json:"recoveries,omitempty"`
}

// Diagnosis holds one profile's evidence, inferred findings and verdict.
type Diagnosis struct {
	Profile  string              `json:"profile"`
	Verdict  string              `json:"verdict"`
	Checks   []DiagnosticCheck   `json:"checks"`
	Findings []DiagnosticFinding `json:"findings"`
}

// Verdict computes the verdict from diagnostic checks and findings.
func Verdict(checks []DiagnosticCheck, findings []DiagnosticFinding) string {
	if len(findings) > 0 {
		return VerdictFault
	}
	for _, c := range checks {
		if c.Required && c.Status != CheckChecked {
			return VerdictUnknown
		}
	}
	return VerdictNoFault
}

// Branch selection vocabulary constants.
const (
	RefSourceRemote           = "remote"
	RefSourceLocal            = "local"
	RefSourceWorktree         = "worktree"
	FallbackRemoteAbsent      = "remote-absent"
	FallbackRemoteUnavailable = "remote-unavailable"
	FallbackBranchAbsent      = "branch-absent"
	FallbackLocalAhead        = "local-ahead"
	FallbackLocalDiverged     = "local-diverged"
	FallbackDirtyWorktree     = "dirty-worktree"
)

// KnownSelection reports whether refSource and reason are a valid selection pair.
func KnownSelection(refSource, reason string) bool {
	switch refSource {
	case RefSourceRemote:
		return reason == "" || reason == FallbackBranchAbsent
	case RefSourceLocal:
		switch reason {
		case FallbackRemoteAbsent, FallbackRemoteUnavailable, FallbackBranchAbsent, FallbackLocalAhead, FallbackLocalDiverged:
			return true
		}
	case RefSourceWorktree:
		return reason == FallbackDirtyWorktree
	}
	return false
}

// BranchResult records the branch selection outcome for one repository.
type BranchResult struct {
	Repository      string `json:"repository" yaml:"repository"`
	RequestedBranch string `json:"requested_branch" yaml:"requested_branch"`
	SelectedBranch  string `json:"selected_branch" yaml:"selected_branch"`
	DefaultBranch   string `json:"default_branch" yaml:"default_branch"`
	Commit          string `json:"commit,omitempty" yaml:"commit,omitempty"`
	RefSource       string `json:"ref_source,omitempty" yaml:"ref_source,omitempty"`
	FallbackReason  string `json:"fallback_reason,omitempty" yaml:"fallback_reason,omitempty"`
	Fallback        bool   `json:"fallback" yaml:"fallback"`
	Error           string `json:"error,omitempty" yaml:"error,omitempty"`
}
