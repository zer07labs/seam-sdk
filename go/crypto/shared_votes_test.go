package crypto

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/zer07labs/seam-sdk/go/lifecycle"
)

// The shared examples of conformance/votes/vectors.json: votes, a person's decisions and whole records,
// signed with Ed25519 and with P-256 keys. The Rust, Python, TypeScript, Java and Kotlin readers replay the
// same file, so one example has one answer in all of them.

type sharedAddress struct {
	Issuer         string `json:"issuer"`
	Audience       string `json:"audience"`
	Tenant         string `json:"tenant"`
	Namespace      string `json:"namespace"`
	SessionID      string `json:"session_id"`
	OpenedAtMillis uint64 `json:"opened_at_millis"`
}

type sharedPop struct {
	VoterAID    string `json:"voter_aid"`
	IssuedAtMs  uint64 `json:"issued_at_ms"`
	ExpiresAtMs uint64 `json:"expires_at_ms"`
}

type sharedVote struct {
	Name             string           `json:"name"`
	Because          string           `json:"because"`
	Target           sharedAddress    `json:"target"`
	Entry            ExplanationEntry `json:"entry"`
	Pop              sharedPop        `json:"pop"`
	NowMs            uint64           `json:"now_ms"`
	ContentDigestHex string           `json:"content_digest_hex"`
	SignatureHex     string           `json:"signature_hex"`
	Content          struct {
		sharedStatement
		Mode         string   `json:"mode"`
		ProposalID   string   `json:"proposal_id"`
		Content      string   `json:"content"`
		Participants []string `json:"participants"`
		OnBehalfOf   []string `json:"on_behalf_of"`
		Context      []struct {
			CtxRef      string `json:"ctx_ref"`
			ContentHash string `json:"content_hash"`
		} `json:"context"`
		Features map[string]string `json:"features"`
		Policy   *struct {
			PolicyVersion  string `json:"policy_version"`
			RulesDigestHex string `json:"rules_digest_hex"`
		} `json:"policy"`
	} `json:"content"`
}

type sharedStatement struct {
	GateCase *struct {
		Name    string `json:"domain"`
		JSONHex string `json:"case_json_hex"`
	} `json:"gate_case"`
	Unit *votesUnit `json:"unit"`
}

type votesCase struct {
	domain string
	json   []byte
}

func (c votesCase) Domain() string   { return c.domain }
func (c votesCase) CaseJSON() []byte { return c.json }

type votesUnit struct {
	Event *string `json:"business_event_id"`
	Ref   *string `json:"unit_ref"`
}

func (u votesUnit) BusinessEventID() (string, bool) { return orEmpty(u.Event), u.Event != nil }
func (u votesUnit) UnitRef() (string, bool)         { return orEmpty(u.Ref), u.Ref != nil }

func orEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (s sharedStatement) stated(t *testing.T) (c StatedCase, u StatedUnit) {
	t.Helper()
	if s.GateCase != nil {
		c = votesCase{s.GateCase.Name, mustHex(t, s.GateCase.JSONHex)}
	}
	if s.Unit != nil {
		u = *s.Unit
	}
	return c, u
}

type sharedVotes struct {
	Statements []struct {
		sharedStatement
		Name               string `json:"name"`
		Because            string `json:"because"`
		Answer             string `json:"answer"`
		StatementDigestHex string `json:"statement_digest_hex"`
	} `json:"statements"`
	Sessions []struct {
		Name      string          `json:"name"`
		Answer    string          `json:"answer"`
		Open      sharedStatement `json:"open"`
		LaterCall sharedStatement `json:"later_call"`
	} `json:"sessions"`
	Selections []struct {
		Name    string `json:"name"`
		Because string `json:"because"`
		Block   struct {
			SelectionBlock
			RulesDigestHex     string  `json:"rules_digest_hex"`
			StatementDigestHex *string `json:"statement_digest_hex"`
		} `json:"block"`
		Entries []struct {
			ExplanationEntry
			VV *struct {
				Method           string `json:"method"`
				Principal        string `json:"principal"`
				ContentDigestHex string `json:"content_digest_hex"`
			} `json:"voter_verification"`
		} `json:"entries"`
		TrailerBodyHex     string `json:"trailer_body_hex"`
		SelectionDigestHex string `json:"selection_digest_hex"`
	} `json:"selections"`
	VotesV2         []sharedVote `json:"votes_v2"`
	Votes           []sharedVote `json:"votes"`
	PersonDecisions []struct {
		Name    string `json:"name"`
		Because string `json:"because"`
		Content struct {
			Tenant     string `json:"tenant"`
			Namespace  string `json:"namespace"`
			DecisionID string `json:"decision_id"`
			Action     string `json:"action"`
		} `json:"content"`
		ContentDigestHex string        `json:"content_digest_hex"`
		Address          sharedAddress `json:"address"`
		Participant      string        `json:"participant"`
		DecisionReason   string        `json:"decision_reason"`
		Pop              sharedPop     `json:"pop"`
		NowMs            uint64        `json:"now_ms"`
		SignatureHex     string        `json:"signature_hex"`
	} `json:"person_decisions"`
	Records []struct {
		Name      string `json:"name"`
		Because   string `json:"because"`
		Issuer    string `json:"issuer"`
		Tenant    string `json:"tenant"`
		SessionID string `json:"session_id"`
		Entries   []struct {
			Kind         string   `json:"kind"`
			Participant  string   `json:"participant"`
			ProposalID   string   `json:"proposal_id"`
			Value        string   `json:"value"`
			Reason       string   `json:"reason"`
			Confidence   *float64 `json:"confidence"`
			RationaleRef *string  `json:"rationale_ref"`
			VV           struct {
				sharedAddress
				Method               string `json:"method"`
				Principal            string `json:"principal"`
				ContentDigestHex     string `json:"content_digest_hex"`
				IssuedAtMs           uint64 `json:"issued_at_ms"`
				ExpiresAtMs          uint64 `json:"expires_at_ms"`
				SignatureHex         string `json:"signature_hex"`
				SignerCertificateHex string `json:"signer_certificate_hex"`
				AcceptedAtMs         uint64 `json:"accepted_at_ms"`
			} `json:"voter_verification"`
		} `json:"entries"`
	} `json:"records"`
}

func (a sharedAddress) record(p sharedPop, digest, signature []byte, acceptedAtMs uint64) *VoterVerification {
	return &VoterVerification{
		Method: VoterMethodPop, Principal: p.VoterAID, ContentDigest: digest,
		IssuedAtMs: p.IssuedAtMs, ExpiresAtMs: p.ExpiresAtMs, Signature: signature,
		Tenant: a.Tenant, Namespace: a.Namespace, SessionID: a.SessionID, OpenedAtMillis: a.OpenedAtMillis,
		Issuer: a.Issuer, Audience: a.Audience, AcceptedAtMs: acceptedAtMs,
	}
}

func TestSharedVotes(t *testing.T) {
	failure := map[string]string{
		"verifies":                     "",
		"signature_not_low_s":          VoterFailureBadSignature,
		"signature_not_64_bytes":       VoterFailureBadSignature,
		"signature_does_not_verify":    VoterFailureBadSignature,
		"outside_its_time":             VoterFailureMalformed,
		"session_is_not_the_decisions": VoterFailureWrongDecision,
		"addressed_elsewhere":          VoterFailureWrongIssuer,
		"one_key_two_spellings":        VoterFailureKeyInTwoSpellings,
		"one_key_two_participants":     VoterFailureKeyOfTwoParticipants,
	}
	var v sharedVotes
	readConformance(t, "votes/vectors.json", &v)
	if len(v.Votes) == 0 || len(v.VotesV2) == 0 || len(v.PersonDecisions) == 0 || len(v.Records) == 0 {
		t.Fatal("the file lost a list")
	}
	check := func(name, because string, entries []ExplanationEntry, issuer string, d VoterDecision) {
		t.Run(name, func(t *testing.T) {
			want, known := failure[because]
			if !known {
				t.Fatalf("no word for %q", because)
			}
			if got := CommitmentVotersFailure(entries, issuer, &d, VoterCheckOptions{PersonReader: true}); got != want {
				t.Fatalf("got %q, want %q (%s)", got, want, because)
			}
		})
	}
	for _, c := range append(v.Votes, v.VotesV2...) {
		e := c.Entry
		e.VoterVerification = c.Target.record(c.Pop, mustHex(t, c.ContentDigestHex), mustHex(t, c.SignatureHex), c.NowMs)
		check("vote/"+c.Name, c.Because, []ExplanationEntry{e}, c.Target.Issuer, VoterDecision{c.Target.Tenant, c.Target.SessionID})

		k := c.Content
		content := VoteContent{Mode: k.Mode, ProposalID: k.ProposalID, Content: k.Content, Participants: k.Participants, OnBehalfOf: k.OnBehalfOf}
		for _, x := range k.Context {
			content.Context = append(content.Context, VoteContext{CtxRef: x.CtxRef, ContentHash: x.ContentHash})
		}
		for name, value := range k.Features {
			content.Features = append(content.Features, [2]string{name, value})
		}
		if k.Policy != nil {
			content.Policy = &VotePolicyRef{PolicyVersion: k.Policy.PolicyVersion, RulesDigest: mustHex(t, k.Policy.RulesDigestHex)}
		}
		content.GateCase, content.Unit = k.stated(t)
		got, err := VoteContentDigest(content)
		if err != nil || hex.EncodeToString(got[:]) != c.ContentDigestHex {
			t.Fatalf("vote/%s: content digest %x (%v), want %s", c.Name, got, err, c.ContentDigestHex)
		}
	}
	for _, c := range v.PersonDecisions {
		a := c.Address
		a.Tenant, a.Namespace = c.Content.Tenant, c.Content.Namespace
		e := ExplanationEntry{
			Kind: PersonDecisionKind, Participant: c.Participant, Value: c.Content.Action, Reason: c.DecisionReason,
			VoterVerification: a.record(c.Pop, mustHex(t, c.ContentDigestHex), mustHex(t, c.SignatureHex), c.NowMs),
		}
		session := c.Content.DecisionID[strings.LastIndex(c.Content.DecisionID, ":")+1:]
		check("person/"+c.Name, c.Because, []ExplanationEntry{e}, a.Issuer, VoterDecision{a.Tenant, session})
	}
	derived := false
	for _, c := range v.Records {
		var entries []ExplanationEntry
		for _, e := range c.Entries {
			vv := e.VV.record(
				sharedPop{e.VV.Principal, e.VV.IssuedAtMs, e.VV.ExpiresAtMs},
				mustHex(t, e.VV.ContentDigestHex), mustHex(t, e.VV.SignatureHex), e.VV.AcceptedAtMs)
			vv.Method, vv.SignerCertificate = e.VV.Method, mustHex(t, e.VV.SignerCertificateHex)
			entries = append(entries, ExplanationEntry{
				Kind: e.Kind, Participant: e.Participant, ProposalID: e.ProposalID, Value: e.Value, Reason: e.Reason,
				Confidence: e.Confidence, RationaleRef: e.RationaleRef, VoterVerification: vv,
			})
		}
		d := VoterDecision{c.Tenant, c.SessionID}
		check("record/"+c.Name, c.Because, entries, c.Issuer, d)
		if c.Name == "one-key-two-spellings-two-people" {
			derived = true
			long, short := entries[0], entries[1]
			vv := *short.VoterVerification
			vv.Signature = long.VoterVerification.Signature
			forged := short
			forged.VoterVerification = &vv
			check("a bad signature comes before the spelling", "signature_does_not_verify", []ExplanationEntry{long, forged}, c.Issuer, d)
			check("a short spelling alone", "verifies", []ExplanationEntry{short}, c.Issuer, d)
		}
	}
	if !derived {
		t.Fatal("the file lost the record with two spellings")
	}
}

func TestSharedStatements(t *testing.T) {
	var v sharedVotes
	readConformance(t, "votes/vectors.json", &v)
	if len(v.Statements) == 0 || len(v.Sessions) == 0 {
		t.Fatal("the file lost a list")
	}
	for _, c := range v.Statements {
		got, err := VoteStatementDigest(c.stated(t))
		if (err != nil) != (c.Because == "nothing_stated") {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if err == nil && (hex.EncodeToString(got[:]) == c.StatementDigestHex) != (c.Answer == "good") {
			t.Fatalf("%s (%s): got %x", c.Name, c.Because, got)
		}
	}
	for _, c := range v.Sessions {
		if c.Open.GateCase == nil && c.Open.Unit == nil {
			continue // the answer hangs on the votes that are there: the runtime's to say
		}
		open, err := VoteStatementDigest(c.Open.stated(t))
		if err != nil {
			t.Fatal(err)
		}
		later, err := VoteStatementDigest(c.LaterCall.stated(t))
		if (err == nil && open == later) != (c.Answer == "good") {
			t.Fatalf("%s: open %x, later %x (%v)", c.Name, open, later, err)
		}
	}
	gateCase, err := lifecycle.GateCaseFromJSON("refunds", []byte(`{"amount":120}`))
	if err != nil {
		t.Fatal(err)
	}
	unit, err := lifecycle.BusinessEvent("r-17")
	if err != nil {
		t.Fatal(err)
	}
	event := "r-17"
	got, err := VoteStatementDigest(gateCase, unit)
	want, _ := VoteStatementDigest(votesCase{"refunds", []byte(`{"amount":120}`)}, votesUnit{Event: &event})
	if err != nil || got != want {
		t.Fatalf("the checked helpers state %x (%v), want %x", got, err, want)
	}
	// The members of a GateFields go in as they are: an unset one is a nil pointer.
	fields := lifecycle.GateFields{GateCase: &gateCase}
	alone, err := VoteContentDigest(VoteContent{GateCase: fields.GateCase, Unit: fields.Unit})
	if err != nil {
		t.Fatal(err)
	}
	if caseOnly, _ := VoteContentDigest(VoteContent{GateCase: gateCase}); alone != caseOnly {
		t.Fatal("an unset unit changed the digest")
	}
	fields.GateCase = nil
	neither, err := VoteContentDigest(VoteContent{GateCase: fields.GateCase, Unit: fields.Unit})
	if v1, _ := VoteContentDigest(VoteContent{}); err != nil || neither != v1 {
		t.Fatalf("two unset members are not version 1 (%v)", err)
	}
	if _, err := VoteStatementDigest(gateCase, lifecycle.GateUnit{}); err == nil {
		t.Fatal("a unit without a member was taken")
	}
}

func TestSharedSelections(t *testing.T) {
	// digest agrees, digest refused, the check's result, its reason
	type answer struct {
		sealed, refused bool
		result, reason  string
	}
	want := map[string]answer{
		"verifies":                        {true, false, SelectionVerified, ""},
		"selection_digest_does_not_match": {false, false, SelectionVerified, ""},
		"vote_is_for_another_content":     {true, false, SelectionContentLinkMismatch, ""},
		"statement_digest_not_32_bytes":   {false, true, SelectionMalformed, "statement_digest_not_32"},
		"nothing_stated":                  {false, true, SelectionMalformed, "statement_of_nothing"},
	}
	var v sharedVotes
	readConformance(t, "votes/vectors.json", &v)
	if len(v.Selections) == 0 {
		t.Fatal("the file lost a list")
	}
	for _, c := range v.Selections {
		block := c.Block.SelectionBlock
		block.RulesDigest = mustHex(t, c.Block.RulesDigestHex)
		if c.Block.StatementDigestHex != nil {
			block.StatementDigest = append([]byte{}, mustHex(t, *c.Block.StatementDigestHex)...)
		}
		if c.Because == "layout_does_not_fit" {
			// The version byte is in the sealed bytes, which this SDK does not read; as fields the block has one layout.
			if (mustHex(t, c.TrailerBodyHex)[4] == 2) != (block.StatementDigest == nil) {
				t.Fatalf("%s: the layout fits", c.Name)
			}
			continue
		}
		w, known := want[c.Because]
		if !known {
			t.Fatalf("no word for %q", c.Because)
		}
		var entries []ExplanationEntry
		for _, e := range c.Entries {
			entry := e.ExplanationEntry
			if e.VV != nil {
				entry.VoterVerification = &VoterVerification{Method: e.VV.Method, Principal: e.VV.Principal, ContentDigest: mustHex(t, e.VV.ContentDigestHex)}
			}
			entries = append(entries, entry)
		}
		d, err := SelectionBlockDigest(block)
		r := VerifySelection(block, entries, "Release the held payment")
		if got := (answer{err == nil && hex.EncodeToString(d[:]) == c.SelectionDigestHex, err != nil, r.Result, r.Reason}); got != w {
			t.Fatalf("%s: got %+v (%v), want %+v", c.Name, got, err, w)
		}
	}
}
