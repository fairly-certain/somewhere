package machined

// publicBuildStep is one step of reserving a public base build. Every refusal
// of that path names a step from this set.
type publicBuildStep int

const (
	publicStepRequest publicBuildStep = iota
	publicStepReplay
	publicStepPriorBuild
	publicStepBuilder
	publicStepSource
	publicStepReview
	publicStepFacts
	publicStepRecord
	publicStepRun
	publicStepReceipt
)

var publicBuildStepNames = [...]string{
	publicStepRequest:    "request",
	publicStepReplay:     "replay",
	publicStepPriorBuild: "prior-build",
	publicStepBuilder:    "builder",
	publicStepSource:     "source",
	publicStepReview:     "review",
	publicStepFacts:      "facts",
	publicStepRecord:     "record",
	publicStepRun:        "run",
	publicStepReceipt:    "receipt",
}

func (s publicBuildStep) String() string {
	if int(s) < len(publicBuildStepNames) && publicBuildStepNames[s] != "" {
		return publicBuildStepNames[s]
	}
	return "unknown"
}
func (publicBuildStep) runtimeStep() {}
