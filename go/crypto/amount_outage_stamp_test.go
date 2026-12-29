package crypto

// The decided amount, a person's decision in an outage and the rights stamp, replayed from the shared examples;
// then whole v8 proofs (conformance/v8/proof_cases.json), each with the one result every language gives it.

import (
	"encoding/hex"
	"encoding/json"
	"strconv"
	"testing"
)

func TestDecidedAmountVectors(t *testing.T) {
	var v struct {
		Currencies map[string]uint8 `json:"currencies"`
		Items      []struct {
			v8Outcome
			Body string `json:"body"`
		} `json:"items"`
	}
	readConformance(t, "v8/amount-vectors.json", &v)
	assertCount(t, "currencies", len(v.Currencies), 165)
	for code, want := range v.Currencies {
		if got, ok := CurrencyDecimals(code); !ok || got != want {
			t.Errorf("%s: %d %v, want %d", code, got, ok, want)
		}
	}
	assertCount(t, "items", len(v.Items), 65)
	for _, c := range v.Items {
		body, err := DecodeItems(unhexV8(t, &c.Body))
		items := []any{}
		for _, it := range body.Items {
			row := map[string]any{"type": it.Type, "kind": it.Kind}
			if d := it.DecidedAmount; d != nil {
				row["action"], row["amount"] = d.Action, nil
				if a := d.Amount; a != nil {
					row["amount"] = map[string]any{
						"number": strconv.FormatUint(a.Number, 10), "decimals": a.Decimals, "unit": a.Unit, "money": a.Money(),
					}
				}
			} else {
				row = itemV8(it)
			}
			items = append(items, row)
		}
		checkV8(t, c.v8Outcome, map[string]any{
			"items": items, "unknown_item": body.RefuseUnknown() != nil, "items_hash": hex.EncodeToString(body.Hash[:]),
			"critical_types": append([]uint32{}, body.CriticalTypes...),
		}, err, nil)
	}
}

func TestGateBodyV4Vectors(t *testing.T) {
	var v struct {
		Bodies []struct {
			v8Outcome
			Body string `json:"body"`
		} `json:"bodies"`
		Person []struct {
			v8Outcome
			CaseDigest string `json:"case_digest"`
			DecisionID string `json:"decision_id"`
			Action     string `json:"action"`
			Entry      struct {
				Participant, Reason, Principal, Signature, Tenant, Namespace, Issuer, Audience string
				ContentDigest                                                                  string `json:"content_digest"`
				IssuedAtMs                                                                     uint64 `json:"issued_at_ms"`
				ExpiresAtMs                                                                    uint64 `json:"expires_at_ms"`
			} `json:"entry"`
		} `json:"person"`
	}
	readConformance(t, "gate-v4/vectors.json", &v)
	assertCount(t, "bodies", len(v.Bodies), 51)
	for _, c := range v.Bodies {
		raw := unhexV8(t, &c.Body)
		g, err := DecodeGateBodyV4(raw)
		digest, _ := GateSealDigest(raw)
		checkV8(t, c.v8Outcome, map[string]any{
			"seal_kind": 7, "reason": g.Reason, "outage_since_ms": g.OutageSinceMs, "given_up_at_ms": g.GivenUpAtMs,
			"settings_confirmed_at_ms": g.SettingsConfirmedAtMs, "terms_rev": g.TermsRev, "domain": g.Domain,
			"settings_digest": hex.EncodeToString(g.SettingsDigest[:]), "case_digest": hex.EncodeToString(g.CaseDigest[:]),
			"expired_answer_digest": hexOrNil(g.ExpiredAnswerDigest), "gate_digest": hex.EncodeToString(digest[:]),
		}, err, nil)
	}
	assertCount(t, "person", len(v.Person), 8)
	for _, c := range v.Person {
		e := c.Entry
		content, err := PersonDecisionContent(e.Tenant, e.Namespace, c.DecisionID, [32]byte(unhexV8(t, &c.CaseDigest)), c.Action)
		if err != nil {
			t.Fatal(c.Name, err)
		}
		same := hex.EncodeToString(content[:]) == e.ContentDigest
		signed, err := PersonDecisionSigned(e.Issuer, e.Audience, e.Principal, e.Participant, content[:], e.IssuedAtMs, e.ExpiresAtMs, e.Reason)
		if err != nil {
			t.Fatal(c.Name, err)
		}
		good := PersonDecisionSignatureOK(e.Principal, signed, unhexV8(t, &e.Signature))
		if (same && good) != c.Accept || (c.Rule == "person_decision_content_mismatch") == same {
			t.Errorf("%s: same content %v, good signature %v, want %v %s", c.Name, same, good, c.Accept, c.Rule)
		}
		if c.Accept {
			checkV8(t, c.v8Outcome, map[string]any{"content": hex.EncodeToString(content[:]), "signed": hex.EncodeToString(signed)}, nil, nil)
		}
	}
}

func TestStampVectors(t *testing.T) {
	var v struct {
		ContextHash []struct {
			Name    string `json:"name"`
			Content string `json:"content"`
			CtxRef  string `json:"ctx_ref"`
		} `json:"context_hash"`
		StampState []struct {
			v8Outcome
			Contexts []string `json:"contexts"`
			Envelope *string  `json:"envelope"`
		} `json:"stamp_state"`
	}
	readConformance(t, "v8/stamp-vectors.json", &v)
	assertCount(t, "context_hash", len(v.ContextHash), 5)
	for _, c := range v.ContextHash {
		if got := ContextName(unhexV8(t, &c.Content)); got != c.CtxRef {
			t.Errorf("%s: %s, want %s", c.Name, got, c.CtxRef)
		}
	}
	assertCount(t, "stamp_state", len(v.StampState), 21)
	for _, c := range v.StampState {
		state, err := CompareStamp(c.Contexts, unhexV8(t, c.Envelope))
		checkV8(t, c.v8Outcome, state, err, nil)
	}
}

func TestV8ProofCases(t *testing.T) {
	var v struct {
		IssuerAID  string `json:"issuer_aid"`
		DecisionID string `json:"decision_id"`
		NowS       int64  `json:"now_s"`
		Stamp      string `json:"stamp"`
		Cases      []struct {
			Name   string          `json:"name"`
			Proof  json.RawMessage `json:"proof"`
			Expect string          `json:"expect"`
			Report json.RawMessage `json:"report"`
		} `json:"cases"`
	}
	readConformance(t, "v8/proof_cases.json", &v)
	assertCount(t, "proof cases", len(v.Cases), 8)
	for _, c := range v.Cases {
		r, err := VerifyCommitmentProof(v.IssuerAID, c.Proof, CommitmentProofOptions{DecisionID: &v.DecisionID, NowS: &v.NowS})
		got := map[string]any{"route": nil, "amount": nil, "outage": nil, "contexts": r.Contexts}
		if r.Route != "" {
			got["route"] = r.Route
		}
		if d := r.DecidedAmount; d != nil {
			got["amount"] = "none"
			if d.Amount != nil {
				got["amount"] = d.Amount.String()
			}
		}
		if o := r.Outage; o != nil {
			got["outage"] = map[string]any{"reason": o.Reason, "case_digest": hex.EncodeToString(o.CaseDigest[:])}
		}
		verified := c.Expect == "verified"
		checkV8(t, v8Outcome{Name: c.Name, Accept: verified, Result: c.Report, Rule: c.Expect}, got, err, nil)
		if !verified {
			continue
		}
		if (r.Participant != "") != (r.Route != "") {
			t.Errorf("%s: participant %q", c.Name, r.Participant)
		}
		want := StampLookElsewhere
		if r.Contexts != nil {
			want = StampNotInRecord
		}
		if state, err := CompareStamp(r.Contexts, unhexV8(t, &v.Stamp)); err != nil || state != want {
			t.Errorf("%s: %s %v, want %s", c.Name, state, err, want)
		}
	}
}
