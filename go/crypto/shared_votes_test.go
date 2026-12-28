package crypto

import (
	"encoding/hex"
	"strings"
	"testing"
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

type sharedVotes struct {
	Votes []struct {
		Name             string           `json:"name"`
		Because          string           `json:"because"`
		Target           sharedAddress    `json:"target"`
		Entry            ExplanationEntry `json:"entry"`
		Pop              sharedPop        `json:"pop"`
		NowMs            uint64           `json:"now_ms"`
		ContentDigestHex string           `json:"content_digest_hex"`
		SignatureHex     string           `json:"signature_hex"`
		Content          struct {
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
	} `json:"votes"`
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
	if len(v.Votes) == 0 || len(v.PersonDecisions) == 0 || len(v.Records) == 0 {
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
	for _, c := range v.Votes {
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
