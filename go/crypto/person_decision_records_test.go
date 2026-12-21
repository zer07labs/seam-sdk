package crypto

// person-decision.v1 end to end over the runtime-minted records in
// conformance/v7/person_decision_records.json: each case's `proof` (seamd's REST proof JSON) is read past
// its TCT, as a v7 reader reads it once the token is verified and bound to the file's decision_id: the
// Gate body (`gate_v2`), the person-aware voter re-check, the seal-kind cross-check and CheckPersonRoute
// (CheckPersonDecisionRecord). The TCT and the v7 commitment digest are checked over the same records in
// commitment_proof_test.go.
//
// Each case is the verdict the runtime's own verifier gives the record: a route, or a rule. The voter
// failures keep the runtime's names (BadSignature); the two records whose person decision names another
// session are the reader rule's person_decision_content_mismatch.

import (
	"encoding/json"
	"errors"
	"testing"
)

type personRecordProof struct {
	Action      string             `json:"action"`
	Explanation []ExplanationEntry `json:"explanation"`
	GateV2      []int              `json:"gate_v2"`
}

type personRecordCase struct {
	Name   string `json:"name"`
	Expect struct {
		Verified  bool     `json:"verified"`
		Route     *string  `json:"route"`
		Rule      string   `json:"rule"`
		RuleAnyOf []string `json:"rule_any_of"`
	} `json:"expect"`
	Proof personRecordProof `json:"proof"`
}

type personRecords struct {
	DecisionID      string             `json:"decision_id"`
	OtherDecisionID string             `json:"other_decision_id"`
	IssuerAID       string             `json:"issuer_aid"`
	Namespace       string             `json:"namespace"`
	Cases           []personRecordCase `json:"cases"`
}

func (p personRecordProof) gate(t *testing.T) []byte {
	t.Helper()
	if p.GateV2 == nil {
		return nil
	}
	out := make([]byte, len(p.GateV2))
	for i, b := range p.GateV2 {
		if b < 0 || b > 255 {
			t.Fatalf("gate_v2 byte %d out of range", b)
		}
		out[i] = byte(b)
	}
	return out
}

func loadPersonRecords(t *testing.T) (personRecords, map[string]personRecordCase) {
	t.Helper()
	var v personRecords
	readConformance(t, "v7/person_decision_records.json", &v)
	m := map[string]personRecordCase{}
	for _, c := range v.Cases {
		m[c.Name] = c
	}
	return v, m
}

// failureRule is the one rule an SDK reader reports: a *Refusal's rule or a voter failure's name.
func failureRule(t *testing.T, err error) string {
	t.Helper()
	var r *Refusal
	if errors.As(err, &r) {
		return r.Rule
	}
	var v *VoterCheckFailure
	if errors.As(err, &v) {
		return v.Failure
	}
	t.Fatalf("unexpected error %T: %v", err, err)
	return ""
}

func TestPersonRecordsTheFileIsTheOneThisReaderKnows(t *testing.T) {
	v, m := loadPersonRecords(t)
	if len(v.Cases) != 15 || len(m) != 15 || v.Namespace != "default" || v.OtherDecisionID == v.DecisionID {
		t.Fatalf("%d cases, namespace %q", len(v.Cases), v.Namespace)
	}
}

func TestPersonRecordsEveryRecordReadsAsTheRuntimeReadsIt(t *testing.T) {
	v, _ := loadPersonRecords(t)
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			p := c.Proof
			route, err := CheckPersonDecisionRecord(p.gate(t), p.Action, p.Explanation, v.IssuerAID, v.DecisionID, nil)
			if c.Expect.Verified {
				want := ""
				if c.Expect.Route != nil {
					want = *c.Expect.Route
				}
				if err != nil || route != want {
					t.Fatalf("route %q err %v, want %q", route, err, want)
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted (route %q), want %s", route, c.Expect.Rule)
			}
			got := failureRule(t, err)
			if got != c.Expect.Rule {
				t.Fatalf("rule %q, want %q", got, c.Expect.Rule)
			}
			found := false
			for _, r := range c.Expect.RuleAnyOf {
				found = found || r == got
			}
			if !found {
				t.Fatalf("rule %q not in %v", got, c.Expect.RuleAnyOf)
			}
		})
	}
}

func TestPersonRecordsAPersonDecidedSealWithoutADecisionIsUnchecked(t *testing.T) {
	v, m := loadPersonRecords(t)
	p := m["valid"].Proof
	for _, bad := range []string{"", "dec:acme:s1", "not-an-id"} {
		_, err := CheckPersonDecisionRecord(p.gate(t), p.Action, p.Explanation, v.IssuerAID, bad, nil)
		if got := failureRule(t, err); got != "seal_person_decided_unchecked" {
			t.Fatalf("%q: %s", bad, got)
		}
	}
}

// A decision id that names no v2 decision binds nothing, so it must not pass as one that was checked.
func TestPersonRecordsAnUnreadableDecisionIDIsRefused(t *testing.T) {
	v, m := loadPersonRecords(t)
	p := m["gate_disagrees_route_null"].Proof
	if _, err := CheckPersonDecisionRecord(p.gate(t), p.Action, p.Explanation, v.IssuerAID, v.DecisionID, nil); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"dec:acme:s1", "not-an-id"} {
		_, err := CheckPersonDecisionRecord(p.gate(t), p.Action, p.Explanation, v.IssuerAID, bad, nil)
		if err == nil {
			t.Fatalf("%q was accepted", bad)
		}
		if got := failureRule(t, err); got != "record_v7_decision_binding" {
			t.Fatalf("%q: %s", bad, got)
		}
	}
}

func TestPersonRecordsTheExpectedNamespaceBindsThePersonDecision(t *testing.T) {
	v, m := loadPersonRecords(t)
	p := m["valid"].Proof
	route, err := CheckPersonDecisionRecord(p.gate(t), p.Action, p.Explanation, v.IssuerAID, v.DecisionID, strp("default"))
	if err != nil || route != PersonRouteDecided {
		t.Fatalf("default: %q %v", route, err)
	}
	_, err = CheckPersonDecisionRecord(p.gate(t), p.Action, p.Explanation, v.IssuerAID, v.DecisionID, strp("other"))
	if got := failureRule(t, err); got != "person_decision_content_mismatch" {
		t.Fatalf("other: %s", got)
	}
}

func TestPersonRecordsARecordWithNoRouteNeedsNoDecision(t *testing.T) {
	v, m := loadPersonRecords(t)
	p := m["gate_disagrees_route_null"].Proof
	route, err := CheckPersonDecisionRecord(p.gate(t), p.Action, p.Explanation, v.IssuerAID, "", nil)
	if err != nil || route != "" {
		t.Fatalf("%q %v", route, err)
	}
}

func TestPersonRecordsTheVoterRecordsArePinnedToTheIssuer(t *testing.T) {
	v, m := loadPersonRecords(t)
	p := m["valid"].Proof
	_, err := CheckPersonDecisionRecord(p.gate(t), p.Action, p.Explanation, "aid:pubkey:someone-else", v.DecisionID, nil)
	if got := failureRule(t, err); got != VoterFailureWrongIssuer {
		t.Fatalf("%s", got)
	}
}

// ── the pieces, on their own ─────────────────────────────────────────────────────────────────────────

func TestPersonRecordsThePlainVoterCheckFailsClosedOnAPersonDecision(t *testing.T) {
	v, m := loadPersonRecords(t)
	entries := m["valid"].Proof.Explanation
	if !VerifyVoterRecord(entries[0]) {
		t.Fatal("the record does not re-check")
	}
	if VerifyCommitmentVoters(entries, v.IssuerAID, nil) {
		t.Fatal("the plain voter check accepted a person decision")
	}
	if got := CommitmentVotersFailure(entries, v.IssuerAID, nil, VoterCheckOptions{}); got != VoterFailurePersonDecisionUnchecked {
		t.Fatalf("%s", got)
	}
	if !VerifyCommitmentVotersWithPerson(entries, v.IssuerAID, nil) {
		t.Fatal("the person-aware voter check refused")
	}
	// The explanation digest frames the kind word.
	if _, err := ExplanationDigest(entries); err != nil {
		t.Fatal(err)
	}
}

func TestPersonRecordsAPersonDecisionWithoutItsRecordIsMissing(t *testing.T) {
	v, m := loadPersonRecords(t)
	e := m["valid"].Proof.Explanation[0]
	e.VoterVerification = nil
	if got := CommitmentVotersFailure([]ExplanationEntry{e}, v.IssuerAID, nil, VoterCheckOptions{PersonReader: true}); got != VoterFailureMissing {
		t.Fatalf("%s", got)
	}
}

func TestPersonRecordsAnEditedReasonFailsThePersonFraming(t *testing.T) {
	_, m := loadPersonRecords(t)
	e := m["valid"].Proof.Explanation[0]
	e.Reason = "edited"
	if got := VoterRecordFailure(e); got != VoterFailureBadSignature {
		t.Fatalf("%s", got)
	}
}

func TestCheckPersonRouteDirectly(t *testing.T) {
	v, m := loadPersonRecords(t)
	p := m["valid"].Proof
	gate, err := DecodeGateSealBody(p.gate(t))
	if err != nil {
		t.Fatal(err)
	}
	if route, err := CheckPersonRoute(&gate, p.Action, p.Explanation, v.DecisionID, nil); err != nil || route != PersonRouteDecided {
		t.Fatalf("%q %v", route, err)
	}
	for _, bad := range []string{"", "dec:acme:s1", "not-an-id"} {
		_, err := CheckPersonRoute(&gate, p.Action, p.Explanation, bad, nil)
		assertRule(t, err, "seal_person_decided_unchecked", bad)
	}
	_, err = CheckPersonRoute(nil, p.Action, p.Explanation, v.DecisionID, nil)
	assertRule(t, err, "person_decision_without_route", "ungated")
	if route, err := CheckPersonRoute(nil, p.Action, nil, "", nil); err != nil || route != "" {
		t.Fatalf("%q %v", route, err)
	}
	conf, ref := 0.5, "r"
	for name, edit := range map[string]func(*ExplanationEntry){
		"proposal_id":   func(e *ExplanationEntry) { e.ProposalID = "p1" },
		"confidence":    func(e *ExplanationEntry) { e.Confidence = &conf },
		"rationale_ref": func(e *ExplanationEntry) { e.RationaleRef = &ref },
		"no_record":     func(e *ExplanationEntry) { e.VoterVerification = nil },
	} {
		e := p.Explanation[0]
		edit(&e)
		_, err := CheckPersonRoute(&gate, p.Action, []ExplanationEntry{e}, v.DecisionID, nil)
		assertRule(t, err, "person_decision_malformed", name)
	}
}

// signV6TCT is signTCT under a v6 statement: the digest is recomputed under seam-commitment-digest:v6 and
// the statement carries that domain, so SelectCommitmentVersion picks v6.
func signV6TCT(t *testing.T, seedHex string, c Commitment) (issuerAID, jws string) {
	t.Helper()
	issuerAID = issuerFromSeed(t, seedHex)
	payload := attestationPayload(t, seedHex, c)
	digest, err := expectedCommitmentDigest(CommitmentV6, c)
	if err != nil {
		t.Fatal(err)
	}
	payload["ext"].(map[string]any)[CommitmentExtNamespace] = map[string]any{
		"type": CommitmentStatement, "commitment_digest": digest, "commitment_digest_domain": CommitmentDigestDomainV6,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return issuerAID, signRawTCT(t, seedHex, raw)
}

// A person's decision exists only in a v7 record. Under v5 and v6 nothing re-checks the entry's record, so an issuer-signed v5 or v6 statement over an explanation carrying one is refused
// (Python and TypeScript verify_tct: PersonDecisionUnchecked). The control is the same commitment with the
// entry as an evaluation: the token machinery itself verifies.
func TestVerifyTCTRefusesAPersonDecisionUnderV5AndV6(t *testing.T) {
	_, m := loadPersonRecords(t)
	p := m["valid"].Proof
	person := p.Explanation[0]
	if person.Kind != PersonDecisionKind || person.VoterVerification == nil {
		t.Fatalf("the valid record's first entry is %q", person.Kind)
	}
	const seed = "0101010101010101010101010101010101010101010101010101010101010101"
	commit := func(e ExplanationEntry) Commitment {
		return Commitment{
			ID: "c1", Action: p.Action, Authority: "gate", AuthMethod: "aitp", TrustBasis: "verified",
			Committer: "aid:pubkey:committer", Explanation: []ExplanationEntry{e},
		}
	}
	control := person
	control.Kind = "evaluation"
	control.VoterVerification = nil
	now := testIat + 1
	for _, tc := range []struct {
		name string
		sign func(Commitment) (string, string)
	}{
		{"v5", func(c Commitment) (string, string) { return signTCT(t, seed, c, 4853600000) }},
		{"v6", func(c Commitment) (string, string) { return signV6TCT(t, seed, c) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			iss, jws := tc.sign(commit(control))
			if !VerifyTCT(iss, jws, commit(control), now) {
				t.Fatal("control: the same commitment with an evaluation must verify")
			}
			iss, jws = tc.sign(commit(person))
			if VerifyTCT(iss, jws, commit(person), now) {
				t.Fatal("an issuer-signed statement over a person_decision entry verified outside v7")
			}
		})
	}
}
