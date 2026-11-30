package machined

import (
	"errors"
	"strings"
	"testing"
)

// Every stepped runtime path declares its steps as one closed enum. Each
// value names itself, no two values share a name, no value is "unknown", and
// failedAt keeps the first named step through later wrapping.
func TestRuntimeStepEnumsNameEveryValueOnce(t *testing.T) {
	paths := []struct {
		name  string
		steps []runtimeStep
	}{
		{"builder storage", stepsOf(builderStorageStepNames[:], func(i int) runtimeStep { return builderStorageStep(i) })},
		{"public build", stepsOf(publicBuildStepNames[:], func(i int) runtimeStep { return publicBuildStep(i) })},
		{"generation clone", stepsOf(generationCloneStepNames[:], func(i int) runtimeStep { return generationCloneStep(i) })},
		{"verification", stepsOf(verificationStepNames[:], func(i int) runtimeStep { return verificationStep(i) })},
		{"campaign", stepsOf(campaignStepNames[:], func(i int) runtimeStep { return campaignStep(i) })},
		{"publication", stepsOf(publicationStepNames[:], func(i int) runtimeStep { return publicationStep(i) })},
		{"machine stop", stepsOf(machineStopStepNames[:], func(i int) runtimeStep { return machineStopStep(i) })},
	}
	cause := errors.New("the cause")
	for _, path := range paths {
		seen := map[string]bool{}
		for _, step := range path.steps {
			step.runtimeStep()
			name := step.String()
			if name == "" || name == "unknown" || seen[name] {
				t.Errorf("%s: step %d names itself %q", path.name, step, name)
			}
			seen[name] = true
			err := failedAt(step, cause)
			if !errors.Is(err, cause) || !strings.HasPrefix(err.Error(), name+": ") {
				t.Errorf("%s: failedAt(%s) = %v", path.name, name, err)
			}
			if got, _ := failedStep(failedAt(path.steps[0], err)); got != name {
				t.Errorf("%s: a later wrap replaced step %s with %s", path.name, name, got)
			}
		}
	}
}

// stepsOf lists the named values of one enum; an enum whose first value is a
// zero placeholder leaves its name empty, and that value is not a step.
func stepsOf(names []string, step func(int) runtimeStep) []runtimeStep {
	steps := make([]runtimeStep, 0, len(names))
	for i, name := range names {
		if name != "" {
			steps = append(steps, step(i))
		}
	}
	return steps
}
