package crypto

import (
	"maps"
	"slices"
	"testing"
)

// A caller that changes an exported list must not change what a compact answer means.
func TestExportedListsDoNotSteerTheReader(t *testing.T) {
	kinds, arms, prefix := slices.Clone(InstructionKinds), slices.Clone(ExploreArms), slices.Clone(GateCompactPrefixV4)
	seals, reasons := maps.Clone(SealKinds), maps.Clone(OutageReasons)
	defer func() {
		maps.Copy(SealKinds, seals)
		maps.Copy(OutageReasons, reasons)
		copy(InstructionKinds, kinds)
		copy(ExploreArms, arms)
		copy(GateCompactPrefixV4, prefix)
	}()
	slices.Reverse(InstructionKinds)
	slices.Reverse(ExploreArms)
	slices.Reverse(GateCompactPrefixV4)
	SealKinds[6] = SealKindGateDisagrees
	clear(OutageReasons)
	if f := answerFacts(t, "certificate_asks_a_person"); f.Instruction != "escalate" {
		t.Fatalf("instruction %q", f.Instruction)
	}
	TestCommitmentProofCases(t) // every shared record still gets its own result
}
