package baseverify

import (
	"strings"
	"testing"
)

func TestChallengeHoldsOneCloneOrTwoIndependentClones(t *testing.T) {
	clone := func(digit, guid string) ProbeClone {
		return ProbeClone{MachineID: strings.Repeat(digit, 32), RootID: strings.Repeat(digit, 32), RootGUID: guid, Nonce: strings.Repeat(digit, 32)}
	}
	challenge := func(clones ...ProbeClone) Challenge {
		return Challenge{Schema: 1, PlanID: strings.Repeat("a", 32), GenerationID: strings.Repeat("b", 32), SealingSHA256: strings.Repeat("c", 64), Clones: clones}
	}
	if err := challenge(clone("1", "100")).Validate(); err != nil {
		t.Fatal("a local gate challenge with one clone was refused", err)
	}
	if err := challenge(clone("1", "100"), clone("2", "200")).Validate(); err != nil {
		t.Fatal("a complete campaign challenge with two independent clones was refused", err)
	}
	shared := clone("2", "100")
	for name, c := range map[string]Challenge{
		"no clone":            challenge(),
		"three clones":        challenge(clone("1", "100"), clone("2", "200"), clone("3", "300")),
		"shared root GUID":    challenge(clone("1", "100"), shared),
		"same clone twice":    challenge(clone("1", "100"), clone("1", "100")),
		"malformed one clone": challenge(ProbeClone{MachineID: "short", RootID: strings.Repeat("1", 32), RootGUID: "100", Nonce: strings.Repeat("1", 32)}),
	} {
		if c.Validate() == nil {
			t.Fatal("challenge accepted:", name)
		}
	}
}
