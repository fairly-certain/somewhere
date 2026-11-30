package machined

// BaseVerificationGate names the proof that certifies an application candidate
// for publication. A plan, its certificate and the publication made from it
// each record the gate; a gate fixes how many clones the plan holds and which
// probe phases each clone's boots run.
type BaseVerificationGate string

const (
	// CompleteCampaignGate is the two-clone campaign: each clone boots once to
	// write and check its markers and once more, cold, to prove they persisted.
	// Every boot is released only after checked native inactivity.
	CompleteCampaignGate BaseVerificationGate = "complete-campaign-v1"
	// LocalGate is one clone booted once: the initial inspection, the SQL and
	// Git write probe and a checked inactive release. It suits a base the host
	// builds for itself and proves no cold persistence or clone independence.
	LocalGate BaseVerificationGate = "local-gate-v1"
)

// LocalGateCapability marks a runtime that accepts one-clone local gate plans,
// certificates and publications.
const LocalGateCapability = "local-base-gate"

// Effective reads a record written before gates existed, whose gate is empty,
// as the complete campaign: the only gate there was.
func (g BaseVerificationGate) Effective() BaseVerificationGate {
	if g == "" {
		return CompleteCampaignGate
	}
	return g
}

// Valid accepts the two named gates and the empty historical value.
func (g BaseVerificationGate) Valid() bool {
	switch g {
	case "", CompleteCampaignGate, LocalGate:
		return true
	}
	return false
}

// Clones is the number of independent verification clones the gate's plan holds.
func (g BaseVerificationGate) Clones() int {
	if g.Effective() == LocalGate {
		return 1
	}
	return 2
}

// Phases lists each clone's probe phases in boot order: one boot per phase.
func (g BaseVerificationGate) Phases() []string {
	if g.Effective() == LocalGate {
		return []string{"write"}
	}
	return []string{"write", "persist"}
}
