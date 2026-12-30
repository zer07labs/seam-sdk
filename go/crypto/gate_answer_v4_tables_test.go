package crypto

import (
	"slices"
	"testing"
)

// A caller that changes an exported list must not change what a compact answer means.
func TestExportedListsDoNotSteerTheReader(t *testing.T) {
	kinds, arms, prefix := slices.Clone(InstructionKinds), slices.Clone(ExploreArms), slices.Clone(GateCompactPrefixV4)
	defer func() {
		copy(InstructionKinds, kinds)
		copy(ExploreArms, arms)
		copy(GateCompactPrefixV4, prefix)
	}()
	slices.Reverse(InstructionKinds)
	slices.Reverse(ExploreArms)
	slices.Reverse(GateCompactPrefixV4)
	if f := answerFacts(t, "certificate_asks_a_person"); f.Instruction != "escalate" {
		t.Fatalf("instruction %q", f.Instruction)
	}
}
