package machined

// verificationStep is one step of preparing a verification plan or admitting
// one of its boots. Every refusal of those paths that names a step names one
// from this set.
type verificationStep int

const (
	verificationStepRequest verificationStep = iota
	verificationStepReplay
	verificationStepGate
	verificationStepSource
	verificationStepClones
	verificationStepPhase
	verificationStepRecord
)

var verificationStepNames = [...]string{
	verificationStepRequest: "request",
	verificationStepReplay:  "replay",
	verificationStepGate:    "gate",
	verificationStepSource:  "source",
	verificationStepClones:  "clones",
	verificationStepPhase:   "phase",
	verificationStepRecord:  "record",
}

func (s verificationStep) String() string {
	if int(s) < len(verificationStepNames) && verificationStepNames[s] != "" {
		return verificationStepNames[s]
	}
	return "unknown"
}
func (verificationStep) runtimeStep() {}

// campaignStep is one step of certifying a plan's proofs.
type campaignStep int

const (
	campaignStepRequest campaignStep = iota
	campaignStepReplay
	campaignStepPlan
	campaignStepMembers
	campaignStepSource
	campaignStepBoots
	campaignStepRecord
)

var campaignStepNames = [...]string{
	campaignStepRequest: "request",
	campaignStepReplay:  "replay",
	campaignStepPlan:    "plan",
	campaignStepMembers: "members",
	campaignStepSource:  "source",
	campaignStepBoots:   "boots",
	campaignStepRecord:  "record",
}

func (s campaignStep) String() string {
	if int(s) < len(campaignStepNames) && campaignStepNames[s] != "" {
		return campaignStepNames[s]
	}
	return "unknown"
}
func (campaignStep) runtimeStep() {}

// publicationStep is one step of publishing an application base.
type publicationStep int

const (
	publicationStepRequest publicationStep = iota
	publicationStepReplay
	publicationStepHead
	publicationStepCertificate
	publicationStepConstruction
	publicationStepSnapshots
	publicationStepRecord
)

var publicationStepNames = [...]string{
	publicationStepRequest:      "request",
	publicationStepReplay:       "replay",
	publicationStepHead:         "head",
	publicationStepCertificate:  "certificate",
	publicationStepConstruction: "construction",
	publicationStepSnapshots:    "snapshots",
	publicationStepRecord:       "record",
}

func (s publicationStep) String() string {
	if int(s) < len(publicationStepNames) && publicationStepNames[s] != "" {
		return publicationStepNames[s]
	}
	return "unknown"
}
func (publicationStep) runtimeStep() {}
